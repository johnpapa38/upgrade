#include "upgrade.h"

// Classifies whether `pkg` is a core package whose upgrade warrants a reboot.
// Sets `*needs_full_out = 1` for kernel/firmware/microcode/initramfs/GPU-driver
// packages (full reboot required) or `0` for pure-userspace core packages where
// `systemctl soft-reboot` suffices.
int is_core_reboot_pkg(const char *pkg, int *needs_full_out) {
  if (needs_full_out)
    *needs_full_out = 0;
  if (!pkg || pkg[0] == '\0')
    return 0;

  static const char *const full_pkgs[] = {
      "linux",          "linux-lts",     "linux-zen",      "linux-hardened",
      "linux-cachyos",  "linux-rt",      "linux-rt-lts",   "linux-firmware",
      "amd-ucode",      "intel-ucode",   "nvidia",         "nvidia-lts",
      "nvidia-dkms",    "nvidia-open",   "nvidia-open-dkms", "cryptsetup",
      "mkinitcpio",     "dracut",        "booster",        "grub",
      "efibootmgr"};
  for (size_t i = 0; i < sizeof(full_pkgs) / sizeof(full_pkgs[0]); i++) {
    if (strcmp(pkg, full_pkgs[i]) == 0) {
      if (needs_full_out)
        *needs_full_out = 1;
      return 1;
    }
  }
  if (strncmp(pkg, "linux-firmware-", 15) == 0) {
    if (needs_full_out)
      *needs_full_out = 1;
    return 1;
  }

  static const char *const userspace_pkgs[] = {
      "systemd", "systemd-libs", "glibc",   "dbus",       "dbus-broker",
      "mesa",    "wayland",      "xorg-server", "openssl"};
  for (size_t i = 0; i < sizeof(userspace_pkgs) / sizeof(userspace_pkgs[0]);
       i++) {
    if (strcmp(pkg, userspace_pkgs[i]) == 0)
      return 1;
  }
  return 0;
}

static int has_any_pacman_kernel_tree(void) {
  DIR *d = opendir("/usr/lib/modules");
  if (!d)
    return 0;
  int found = 0;
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    if (ent->d_name[0] == '.')
      continue;
    char p[PATH_MAX];
    if (snprintf(p, sizeof(p), "/usr/lib/modules/%s/pkgbase", ent->d_name) <
            (int)sizeof(p) &&
        access(p, F_OK) == 0) {
      found = 1;
      break;
    }
  }
  closedir(d);
  return found;
}

static void append_reason(char *buf, size_t sz, const char *part) {
  if (!part || part[0] == '\0')
    return;
  size_t len = strlen(buf);
  if (len + 4 >= sz)
    return;
  snprintf(buf + len, sz - len, "%s%s", len > 0 ? "; " : "", part);
}

// Performs a comprehensive reboot assessment combining:
//   1. Running kernel module/vmlinuz/pkgbase integrity (including
//      kernel-modules-hook backup detection and leftover-dir handling)
//   2. Core packages upgraded/downgraded/reinstalled in pacman.log since boot
//   3. Sensitive core systemd units holding deleted libraries
//   4. Staged/pending LVFS firmware updates
void assess_reboot_status(struct reboot_status *out, int sensitive_core_stale,
                          int fw_pending) {
  memset(out, 0, sizeof(*out));
  out->sensitive_units_count = sensitive_core_stale;
  out->fw_pending = fw_pending;

  struct utsname uts;
  if (uname(&uts) != 0)
    return;
  snprintf(out->running_kernel, sizeof(out->running_kernel), "%.127s",
           uts.release);

  char mod_path[512], vml_path[512], pkgbase_path[512], backup_path[512];
  snprintf(mod_path, sizeof(mod_path), "/lib/modules/%s", uts.release);
  snprintf(vml_path, sizeof(vml_path), "/usr/lib/modules/%s/vmlinuz",
           uts.release);
  snprintf(pkgbase_path, sizeof(pkgbase_path), "/usr/lib/modules/%s/pkgbase",
           uts.release);
  snprintf(backup_path, sizeof(backup_path), "/usr/lib/modules/backup/%s",
           uts.release);

  if (access(mod_path, F_OK) != 0 || access(backup_path, F_OK) == 0) {
    out->kernel_updated = 1;
  } else if (has_any_pacman_kernel_tree() && access(pkgbase_path, F_OK) != 0 &&
             access(vml_path, F_OK) != 0) {
    // Leftover files (e.g. DKMS) kept the dir alive, but pacman replaced the
    // running kernel package.
    out->kernel_updated = 1;
  }

  if (out->kernel_updated) {
    out->level = REBOOT_REQUIRED;
    out->needs_full_reboot = 1;
    append_reason(out->reasons, sizeof(out->reasons), "running kernel updated");
  }

  time_t boot_ts = read_boot_time();
  struct str_vec hits = {NULL, 0, 0};
  if (boot_ts > 0) {
    FILE *fp = fopen("/var/log/pacman.log", "r");
    if (fp) {
      if (fseeko(fp, 0, SEEK_END) == 0) {
        off_t end = ftello(fp);
        const off_t max_tail = 4LL * 1024LL * 1024LL; // 4 MiB tail
        if (end > max_tail) {
          fseeko(fp, end - max_tail, SEEK_SET);
          char discard[512];
          if (!fgets(discard, sizeof(discard), fp)) {
            fclose(fp);
            fp = NULL;
          }
        } else {
          rewind(fp);
        }
      }
      if (fp) {
        char line[512];
        while (fgets(line, sizeof(line), fp)) {
          time_t ts = 0;
          if (parse_pacman_log_ts(line, &ts) != 0 || ts < boot_ts)
            continue;
          const char *alpm = strstr(line, "[ALPM] ");
          if (!alpm)
            continue;
          const char *act = alpm + 7;
          const char *pkg = NULL;
          if (strncmp(act, "upgraded ", 9) == 0)
            pkg = act + 9;
          else if (strncmp(act, "downgraded ", 11) == 0)
            pkg = act + 11;
          else if (strncmp(act, "reinstalled ", 12) == 0)
            pkg = act + 12;
          if (!pkg)
            continue;

          char name[128];
          size_t ni = 0;
          while (pkg[ni] != '\0' && pkg[ni] != ' ' && pkg[ni] != '\t' &&
                 ni + 1 < sizeof(name)) {
            name[ni] = pkg[ni];
            ni++;
          }
          name[ni] = '\0';
          int full = 0;
          if (is_core_reboot_pkg(name, &full)) {
            str_vec_add_unique(&hits, name);
            if (full)
              out->needs_full_reboot = 1;
          }
        }
        fclose(fp);
      }
    }
  }

  out->core_pkgs_count = (int)hits.count;
  if (hits.count > 0) {
    char list[320] = "core packages: ";
    size_t pos = strlen(list);
    for (size_t i = 0; i < hits.count; i++) {
      int w = snprintf(list + pos, sizeof(list) - pos, "%s%s",
                       i == 0 ? "" : ", ", hits.items[i]);
      if (w < 0 || pos + (size_t)w >= sizeof(list))
        break;
      pos += (size_t)w;
    }
    append_reason(out->reasons, sizeof(out->reasons), list);
    if (out->level < REBOOT_RECOMMENDED)
      out->level = REBOOT_RECOMMENDED;
  }
  str_vec_free(&hits);

  if (sensitive_core_stale > 0) {
    append_reason(out->reasons, sizeof(out->reasons),
                  "core session/dbus services hold stale libs");
    if (out->level < REBOOT_RECOMMENDED)
      out->level = REBOOT_RECOMMENDED;
  }
  if (fw_pending > 0) {
    out->needs_full_reboot = 1;
    append_reason(out->reasons, sizeof(out->reasons), "firmware update pending");
    if (out->level < REBOOT_RECOMMENDED)
      out->level = REBOOT_RECOMMENDED;
  }
}

void print_reboot_status(const struct reboot_status *st) {
  if (!st || st->running_kernel[0] == '\0')
    return;
  if (st->level == REBOOT_REQUIRED) {
    printf(CLR_RED "\n[!] KERNEL UPDATED: Running '%s', but its kernel/modules "
                   "were replaced on disk.\n"
                   "    Reboot required before hotplugging hardware or loading "
                   "new kernel modules.\n" CLR_RESET,
           st->running_kernel);
    if (st->core_pkgs_count > 0)
      printf(CLR_YELLOW "    Details: %s\n" CLR_RESET, st->reasons);
  } else if (st->level == REBOOT_RECOMMENDED) {
    printf(CLR_YELLOW "\n[!] Reboot recommended (%s).\n" CLR_RESET,
           st->reasons[0] ? st->reasons : "core updates");
    if (!st->needs_full_reboot) {
      printf(CLR_MAGENTA
             "    Userspace-only changes: `systemctl soft-reboot` (~3s) is "
             "sufficient.\n" CLR_RESET);
    }
  } else {
    printf(CLR_GREEN "\n[✓] Kernel modules intact (%s) — no immediate reboot "
                     "required.\n" CLR_RESET,
           st->running_kernel);
  }
}

void check_kernel_reboot(void) {
  struct reboot_status st;
  assess_reboot_status(&st, 0, 0);
  print_reboot_status(&st);
}

static void warn_active_sessions_and_inhibitors(void) {
  if (getenv("SSH_CONNECTION") || getenv("SSH_TTY")) {
    printf(CLR_YELLOW
           "    Notice: Active SSH session detected — rebooting will drop "
           "this connection.\n" CLR_RESET);
  }

  if (have_cmd("loginctl")) {
    char sbuf[2048];
    int rc = -1;
    if (capture_cmd_output_timeout(
            (char *const[]){"loginctl", "list-sessions", "--no-legend", NULL},
            sbuf, sizeof(sbuf), &rc, 5) > 0 &&
        rc == 0) {
      int sessions = 0;
      for (const char *p = sbuf; *p != '\0';) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > 0 && strspn(p, " \t\r") < len)
          sessions++;
        if (!nl)
          break;
        p = nl + 1;
      }
      if (sessions > 1) {
        printf(CLR_YELLOW
               "    Notice: %d active login sessions detected.\n" CLR_RESET,
               sessions);
      }
    }
  }

  if (have_cmd("systemd-inhibit")) {
    char ibuf[4096];
    int rc = -1;
    if (capture_cmd_output_timeout(
            (char *const[]){"systemd-inhibit", "--list", "--mode=block",
                            "--no-legend", NULL},
            ibuf, sizeof(ibuf), &rc, 5) > 0 &&
        rc == 0) {
      for (const char *p = ibuf; *p != '\0';) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[256];
        snprintf(line, sizeof(line), "%.*s",
                 len >= sizeof(line) ? (int)sizeof(line) - 1 : (int)len, p);
        if (strstr(line, "shutdown") && !strstr(line, "paczen")) {
          printf(CLR_YELLOW
                 "    Notice: External shutdown inhibitor active: %s\n"
                 CLR_RESET,
                 line);
          break;
        }
        if (!nl)
          break;
        p = nl + 1;
      }
    }
  }
}

static volatile sig_atomic_t g_countdown_interrupted = 0;

static void on_countdown_signal(int sig) {
  (void)sig;
  g_countdown_interrupted = 1;
}

// Displays a live countdown that any keypress (on TTY) or Ctrl+C aborts while
// always restoring terminal settings (termios ECHO/ICANON) even on SIGINT.
// Returns 1 to proceed with the action, 0 if cancelled.
static int run_cancellable_countdown(int seconds, const char *action_desc) {
  if (seconds <= 0)
    return 1;

  g_countdown_interrupted = 0;
  struct sigaction sa_cnt, old_int, old_term;
  memset(&sa_cnt, 0, sizeof(sa_cnt));
  sa_cnt.sa_handler = on_countdown_signal;
  sigemptyset(&sa_cnt.sa_mask);
  int have_int = (sigaction(SIGINT, &sa_cnt, &old_int) == 0);
  int have_term = (sigaction(SIGTERM, &sa_cnt, &old_term) == 0);

  int is_tty = isatty(STDIN_FILENO);
  struct termios old_tio, raw_tio;
  int have_tio = 0;
  if (is_tty && tcgetattr(STDIN_FILENO, &old_tio) == 0) {
    tcflush(STDIN_FILENO, TCIFLUSH);
    raw_tio = old_tio;
    raw_tio.c_lflag &= (tcflag_t) ~(ICANON | ECHO);
    raw_tio.c_cc[VMIN] = 0;
    raw_tio.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw_tio) == 0)
      have_tio = 1;
  }

  int cancelled = 0;
  for (int rem = seconds; rem > 0; rem--) {
    if (g_countdown_interrupted) {
      cancelled = 1;
      break;
    }
    if (is_tty) {
      printf("\r" CLR_YELLOW ":: %s in %2ds... (press any key or Ctrl+C to "
             "cancel) " CLR_RESET,
             action_desc, rem);
    } else {
      printf(CLR_YELLOW ":: %s in %ds...\n" CLR_RESET, action_desc, rem);
    }
    fflush(NULL);

    if (is_tty) {
      struct pollfd pf = {.fd = STDIN_FILENO, .events = POLLIN};
      int prc = poll(&pf, 1, 1000);
      if (g_countdown_interrupted) {
        cancelled = 1;
        break;
      }
      if (prc > 0 && (pf.revents & POLLIN)) {
        char ch[16];
        ssize_t r = read(STDIN_FILENO, ch, sizeof(ch));
        (void)r;
        cancelled = 1;
        break;
      } else if (prc < 0 && errno == EINTR) {
        cancelled = 1;
        break;
      }
    } else {
      struct timespec ts = {1, 0};
      if (nanosleep(&ts, NULL) != 0 || g_countdown_interrupted) {
        cancelled = 1;
        break;
      }
    }
  }

  if (have_tio)
    tcsetattr(STDIN_FILENO, TCSANOW, &old_tio);
  if (have_int)
    sigaction(SIGINT, &old_int, NULL);
  if (have_term)
    sigaction(SIGTERM, &old_term, NULL);
  if (is_tty)
    printf("\n");

  if (cancelled) {
    printf(CLR_CYAN ":: Reboot cancelled by user.\n" CLR_RESET);
    return 0;
  }
  return 1;
}

static int execute_reboot_action(int action, int schedule_min) {
  // Release our own inhibitor before requesting reboot so we don't block it.
  stop_sleep_inhibitor();
  fflush(NULL);

  if (action == 3) {
    if (schedule_min < 1)
      schedule_min = 5;
    char when[24];
    snprintf(when, sizeof(when), "+%d", schedule_min);
    printf(CLR_CYAN ":: Scheduling reboot in %d minute(s) (cancel with "
                    "`up --cancel-reboot`)...\n" CLR_RESET,
           schedule_min);
    int rc = (geteuid() == 0)
                 ? run_cmd((char *const[]){"shutdown", "-r", when,
                                           "paczen: system reboot scheduled",
                                           NULL})
                 : run_cmd((char *const[]){"sudo", "shutdown", "-r", when,
                                           "paczen: system reboot scheduled",
                                           NULL});
    return rc == 0 ? 0 : -1;
  }

  stop_sudo_keepalive();
  sync();

  if (action == 2) {
    printf(CLR_CYAN ":: Initiating systemd soft-reboot...\n" CLR_RESET);
    fflush(NULL);
    int rc = (geteuid() == 0)
                 ? run_cmd((char *const[]){"systemctl", "soft-reboot", NULL})
                 : run_cmd(
                       (char *const[]){"sudo", "systemctl", "soft-reboot",
                                       NULL});
    return rc == 0 ? 0 : -1;
  }

  printf(CLR_CYAN ":: Initiating system reboot...\n" CLR_RESET);
  fflush(NULL);
  int rc = (geteuid() == 0)
               ? run_cmd((char *const[]){"systemctl", "reboot", NULL})
               : run_cmd((char *const[]){"sudo", "systemctl", "reboot", NULL});
  return rc == 0 ? 0 : -1;
}

// Executes the configured reboot policy (`ask`, `auto`, `recommended`, `soft`,
// `schedule`, `never`) subject to hard safety gates.
int handle_reboot_control(const struct reboot_status *st,
                          const struct upgrade_cfg *cfg, int safety_ok) {
  if (!st || !cfg || st->level == REBOOT_NONE ||
      cfg->reboot == REBOOT_MODE_NEVER)
    return 0;

  if (access("/run/systemd/system", F_OK) != 0 || !have_cmd("systemctl"))
    return 0;

  if (!safety_ok) {
    printf(CLR_RED
           "\n[!] Reboot control BLOCKED: boot integrity, DKMS, or package DB "
           "checks reported errors.\n"
           "    Resolve the issues above before rebooting!\n" CLR_RESET);
    return -1;
  }

  int can_soft = (!st->kernel_updated && !st->needs_full_reboot);

  if (cfg->reboot == REBOOT_MODE_AUTO) {
    if (st->level < REBOOT_REQUIRED)
      return 0;
    warn_active_sessions_and_inhibitors();
    if (!run_cancellable_countdown(cfg->reboot_delay, "Rebooting"))
      return 0;
    return execute_reboot_action(1, cfg->reboot_schedule_min);
  }

  if (cfg->reboot == REBOOT_MODE_RECOMMENDED ||
      cfg->reboot == REBOOT_MODE_SOFT) {
    int action = can_soft ? 2 : 1;
    warn_active_sessions_and_inhibitors();
    if (!run_cancellable_countdown(cfg->reboot_delay,
                                   action == 2 ? "Soft-rebooting userspace"
                                               : "Rebooting"))
      return 0;
    return execute_reboot_action(action, cfg->reboot_schedule_min);
  }

  if (cfg->reboot == REBOOT_MODE_SCHEDULE) {
    warn_active_sessions_and_inhibitors();
    return execute_reboot_action(3, cfg->reboot_schedule_min);
  }

  // REBOOT_MODE_ASK: only prompt interactively on a TTY
  if (!isatty(STDIN_FILENO))
    return 0;

  tcflush(STDIN_FILENO, TCIFLUSH);
  warn_active_sessions_and_inhibitors();
  if (can_soft) {
    printf(CLR_CYAN
           "\n:: Reboot control: [s]oft-reboot (~3s) / [r]eboot / [t] in %dm "
           "/ [N] later: " CLR_RESET,
           cfg->reboot_schedule_min);
  } else {
    printf(CLR_CYAN
           "\n:: Reboot control: [r]eboot now / [t] in %dm / [N] later: "
           CLR_RESET,
           cfg->reboot_schedule_min);
  }
  fflush(NULL);

  char ans[32] = "";
  if (!fgets(ans, sizeof(ans), stdin))
    return 0;
  char c = (char)tolower((unsigned char)ans[0]);
  if (c == 'r' || c == 'y')
    return execute_reboot_action(1, cfg->reboot_schedule_min);
  if (c == 's' && can_soft)
    return execute_reboot_action(2, cfg->reboot_schedule_min);
  if (c == 't')
    return execute_reboot_action(3, cfg->reboot_schedule_min);
  return 0;
}

int cancel_scheduled_reboot(void) {
  if (!have_cmd("shutdown")) {
    fprintf(stderr, CLR_RED ":: Error: shutdown command not found.\n"
                            CLR_RESET);
    return -1;
  }
  int rc = (geteuid() == 0)
               ? run_cmd((char *const[]){"shutdown", "-c", NULL})
               : run_cmd((char *const[]){"sudo", "shutdown", "-c", NULL});
  if (rc == 0) {
    printf(CLR_GREEN "[✓] Cancelled any scheduled reboot.\n" CLR_RESET);
    return 0;
  }
  printf(CLR_YELLOW "[!] Could not cancel reboot (none scheduled or sudo "
                    "denied).\n" CLR_RESET);
  return -1;
}

static int is_sensitive_core_unit(const char *unit) {
  static const char *const core[] = {
      "dbus.service",         "dbus-broker.service", "systemd-logind.service",
      "display-manager.service", "gdm.service",      "sddm.service",
      "lightdm.service",      "ly.service",          "greetd.service"};
  for (size_t i = 0; i < sizeof(core) / sizeof(core[0]); i++) {
    if (strcmp(unit, core[i]) == 0)
      return 1;
  }
  return 0;
}

// Services that are unsafe to auto-restart silently (network/SSH drops, active
// desktop/audio sessions, or running VMs/containers).
static int is_disruptive_restart_unit(const char *unit) {
  static const char *const exact[] = {
      "sshd.service",           "NetworkManager.service",
      "systemd-networkd.service", "iwd.service",
      "wpa_supplicant.service", "tailscaled.service",
      "docker.service",         "containerd.service",
      "podman.service",         "libvirtd.service",
      "virtqemud.service",      "polkit.service",
      "pipewire.service",       "pipewire-pulse.service",
      "wireplumber.service",    "pulseaudio.service",
      "gnome-shell.service",    "plasma-kwin_wayland.service",
      "plasma-kwin_x11.service", "plasma-plasmashell.service",
      "waybar.service",         "hyprland.service",
      "sway.service",           "systemd-udevd.service",
      "systemd-journald.service", "getty@tty1.service"};
  for (size_t i = 0; i < sizeof(exact) / sizeof(exact[0]); i++) {
    if (strcmp(unit, exact[i]) == 0)
      return 1;
  }
  if (strncmp(unit, "xdg-desktop-portal", 18) == 0 ||
      strncmp(unit, "wg-quick@", 9) == 0 ||
      strncmp(unit, "openvpn-", 8) == 0 ||
      strncmp(unit, "getty@", 6) == 0 ||
      strncmp(unit, "plasma-", 7) == 0 ||
      strncmp(unit, "gnome-", 6) == 0 ||
      strncmp(unit, "org.gnome.", 10) == 0 ||
      strncmp(unit, "app-", 4) == 0 ||
      strncmp(unit, "dbus-:", 6) == 0)
    return 1;
  return 0;
}

// Parses /proc/<pid>/cgroup content to identify whether a process belongs to a
// restartable systemd service (system or --user). Returns 1 if a non-manager
// `.service` leaf was found, 0 for session/GUI scopes or non-systemd cgroups.
int parse_cgroup_unit(const char *cgroup_buf, char *unit_out, size_t unit_sz,
                      int *is_user_out) {
  if (unit_out && unit_sz > 0)
    unit_out[0] = '\0';
  if (is_user_out)
    *is_user_out = 0;
  if (!cgroup_buf || !unit_out || unit_sz == 0)
    return 0;

  for (const char *p = cgroup_buf; *p != '\0';) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    while (len > 0 && p[len - 1] == '\r')
      len--;

    const char *c1 = memchr(p, ':', len);
    const char *c2 = c1 ? memchr(c1 + 1, ':', (size_t)(p + len - (c1 + 1))) : NULL;
    if (c2 && c2[1] == '/') {
      const char *cg = c2 + 1;
      const char *end = p + len;

      int is_user = 0;
      const char *last_seg = cg;
      for (const char *q = cg; q < end; q++) {
        if (*q == '/') {
          // Check whether the previous component was user@<uid>.service
          size_t slen = (size_t)(q - last_seg);
          if (slen > 13 && strncmp(last_seg, "user@", 5) == 0 &&
              strncmp(q - 8, ".service", 8) == 0) {
            is_user = 1;
          }
          last_seg = q + 1;
        }
      }

      size_t llen = (size_t)(end - last_seg);
      if (llen > 8 && strncmp(end - 8, ".service", 8) == 0 &&
          !(llen > 13 && strncmp(last_seg, "user@", 5) == 0)) {
        if (llen >= unit_sz)
          llen = unit_sz - 1;
        memcpy(unit_out, last_seg, llen);
        unit_out[llen] = '\0';
        if (is_user_out)
          *is_user_out = is_user;
        return 1;
      }
    }

    if (!nl)
      break;
    p = nl + 1;
  }
  return 0;
}

// Scans /proc/<pid>/exe and /proc/<pid>/maps for processes that are still
// running a deleted package executable (/usr or /opt) or holding deleted
// /usr/lib/*.so shared libraries in RAM after an upgrade, deduplicating by
// systemd unit or comm. Populates `out` if non-NULL.
void check_stale_libs_detailed(struct stale_summary *out) {
  if (out)
    memset(out, 0, sizeof(*out));
  DIR *proc = opendir("/proc");
  if (!proc)
    return;

  struct dirent *ent;
  int stale_count = 0;
  pid_t self = getpid();
  pid_t parent = getppid();
  char seen_keys[128][160];
  int seen_count = 0;

  // Our own name, so the parent `up`/`upgrade` (started before the upgrade and
  // thus possibly mapping now-deleted libcurl/libalpm) isn't reported.
  char self_comm[64] = "";
  FILE *sf = fopen("/proc/self/comm", "r");
  if (sf) {
    if (fgets(self_comm, sizeof(self_comm), sf))
      self_comm[strcspn(self_comm, "\n")] = '\0';
    fclose(sf);
  }
  int is_upgrade_self =
      (strcmp(self_comm, "paczen") == 0 || strcmp(self_comm, "up") == 0 ||
       strcmp(self_comm, "upgrade") == 0);

  while ((ent = readdir(proc)) != NULL) {
    if (!isdigit((unsigned char)ent->d_name[0]))
      continue;

    pid_t pid = (pid_t)atoi(ent->d_name);
    if (pid <= 0 || pid == self || pid == parent)
      continue;

    char deleted_lib[256] = "";

    // 1. Check whether a packaged executable under /usr/ or /opt/ was replaced
    //    (ignore /memfd:, /tmp/, AppImages, and JIT scratch files).
    char exe_path[64], exe_buf[240];
    snprintf(exe_path, sizeof(exe_path), "/proc/%d/exe", (int)pid);
    ssize_t elen = readlink(exe_path, exe_buf, sizeof(exe_buf) - 1);
    if (elen > 10) {
      exe_buf[elen] = '\0';
      if (strcmp(exe_buf + elen - 10, " (deleted)") == 0 &&
          (strncmp(exe_buf, "/usr/", 5) == 0 ||
           strncmp(exe_buf, "/opt/", 5) == 0)) {
        exe_buf[elen - 10] = '\0';
        snprintf(deleted_lib, sizeof(deleted_lib), "[exe] %s", exe_buf);
      }
    }

    // 2. Otherwise inspect memory mappings for deleted shared libraries
    if (deleted_lib[0] == '\0') {
      char maps_path[64];
      snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int)pid);

      FILE *fp = fopen(maps_path, "r");
      if (!fp)
        continue;

      char line[1024];
      while (fgets(line, sizeof(line), fp)) {
        const char *usr_lib = strstr(line, "/usr/lib/");
        if (!usr_lib)
          usr_lib = strstr(line, "/lib/");
        if (usr_lib && strstr(usr_lib, ".so") && strstr(usr_lib, "(deleted)")) {
          snprintf(deleted_lib, sizeof(deleted_lib), "%s", usr_lib);
          deleted_lib[strcspn(deleted_lib, " \t\n")] = '\0';
          break;
        }
      }
      fclose(fp);
    }

    if (deleted_lib[0] != '\0') {
      char comm_path[64];
      char comm[64] = "unknown";
      snprintf(comm_path, sizeof(comm_path), "/proc/%d/comm", (int)pid);

      FILE *cf = fopen(comm_path, "r");
      if (cf) {
        if (fgets(comm, sizeof(comm), cf)) {
          comm[strcspn(comm, "\n")] = '\0';
        }
        fclose(cf);
      }

      if ((self_comm[0] != '\0' && strcmp(comm, self_comm) == 0) ||
          (is_upgrade_self &&
           (strcmp(comm, "paczen") == 0 || strcmp(comm, "up") == 0 ||
            strcmp(comm, "upgrade") == 0)))
        continue;

      char unit[128] = "";
      int is_user = 0;
      char cg_path[64], cg_buf[512] = "";
      snprintf(cg_path, sizeof(cg_path), "/proc/%d/cgroup", (int)pid);
      FILE *cgf = fopen(cg_path, "r");
      if (cgf) {
        size_t nr = fread(cg_buf, 1, sizeof(cg_buf) - 1, cgf);
        cg_buf[nr] = '\0';
        fclose(cgf);
      }
      int has_unit =
          parse_cgroup_unit(cg_buf, unit, sizeof(unit), &is_user);

      char dedup_key[160];
      if (has_unit)
        snprintf(dedup_key, sizeof(dedup_key), "svc:%c:%s",
                 is_user ? 'U' : 'S', unit);
      else
        snprintf(dedup_key, sizeof(dedup_key), "app:%s", comm);

      int already_seen = 0;
      for (int i = 0; i < seen_count; i++) {
        if (strcmp(seen_keys[i], dedup_key) == 0) {
          already_seen = 1;
          break;
        }
      }
      if (already_seen)
        continue;
      if (seen_count < 128)
        snprintf(seen_keys[seen_count++], sizeof(seen_keys[0]), "%s",
                 dedup_key);

      if (stale_count == 0) {
        printf(CLR_YELLOW "\n[!] Apps/services still running an older version "
                          "(restart when convenient):\n" CLR_RESET);
      }
      if (has_unit) {
        if (is_sensitive_core_unit(unit)) {
          printf("    - %-20s (%s — reboot recommended)\n", comm, unit);
          if (out)
            out->sensitive_core++;
        } else if (is_user) {
          printf("    - %-20s -> systemctl --user restart %s\n", comm, unit);
          if (out && !is_disruptive_restart_unit(unit))
            str_vec_add_unique(&out->safe_usr_units, unit);
        } else {
          printf("    - %-20s -> sudo systemctl restart %s\n", comm, unit);
          if (out && !is_disruptive_restart_unit(unit))
            str_vec_add_unique(&out->safe_sys_units, unit);
        }
      } else {
        printf("    - %s\n", comm);
      }
      stale_count++;
    }
  }
  closedir(proc);

  if (out)
    out->total = (size_t)stale_count;

  if (stale_count == 0) {
    printf(CLR_GREEN "[✓] All running apps are up to date.\n" CLR_RESET);
  }
}

void check_stale_libs(void) {
  struct stale_summary st;
  check_stale_libs_detailed(&st);
  str_vec_free(&st.safe_sys_units);
  str_vec_free(&st.safe_usr_units);
}

// Automatically restarts safe background systemd services (never touching
// dbus/logind/display managers, network/SSH, desktop/audio, or VMs/containers)
// that are still mapping deleted libraries after an upgrade.
void restart_safe_stale_services(const struct stale_summary *st) {
  if (!st || access("/run/systemd/system", F_OK) != 0 || !have_cmd("systemctl"))
    return;
  if (st->safe_sys_units.count == 0 && st->safe_usr_units.count == 0)
    return;

  size_t restarted = 0;
  for (size_t i = 0; i < st->safe_sys_units.count; i++) {
    const char *u = st->safe_sys_units.items[i];
    char dummy[128];
    int rc = -1;
    if (geteuid() == 0) {
      capture_cmd_output_timeout(
          (char *const[]){"systemctl", "try-restart", (char *)u, NULL}, dummy,
          sizeof(dummy), &rc, 15);
    } else {
      capture_cmd_output_timeout(
          (char *const[]){"sudo", "-n", "systemctl", "try-restart", (char *)u,
                          NULL},
          dummy, sizeof(dummy), &rc, 15);
    }
    if (rc == 0) {
      printf(CLR_GREEN "[✓] Auto-restarted stale system service: %s\n"
                       CLR_RESET,
             u);
      restarted++;
    }
  }

  // Only attempt --user restarts when running under the user's own session
  const char *xdg = getenv("XDG_RUNTIME_DIR");
  if (geteuid() != 0 && xdg && *xdg != '\0') {
    for (size_t i = 0; i < st->safe_usr_units.count; i++) {
      const char *u = st->safe_usr_units.items[i];
      char dummy[128];
      int rc = -1;
      capture_cmd_output_timeout(
          (char *const[]){"systemctl", "--user", "try-restart", (char *)u,
                          NULL},
          dummy, sizeof(dummy), &rc, 15);
      if (rc == 0) {
        printf(CLR_GREEN "[✓] Auto-restarted stale user service: %s\n"
                         CLR_RESET,
               u);
        restarted++;
      }
    }
  }
  (void)restarted;
}

// Quietly scans only the calling user's own processes and restarts safe stale
// `--user` services (called by the non-root parent after the root `--stale-libs`
// pass finishes).
void restart_safe_user_stale_services(void) {
  const char *xdg = getenv("XDG_RUNTIME_DIR");
  if (geteuid() == 0 || !xdg || *xdg == '\0' ||
      access("/run/systemd/system", F_OK) != 0 || !have_cmd("systemctl"))
    return;

  DIR *proc = opendir("/proc");
  if (!proc)
    return;

  uid_t me = getuid();
  pid_t self = getpid();
  struct str_vec units = {NULL, 0, 0};
  struct dirent *ent;
  while ((ent = readdir(proc)) != NULL) {
    if (!isdigit((unsigned char)ent->d_name[0]))
      continue;
    pid_t pid = (pid_t)atoi(ent->d_name);
    if (pid <= 0 || pid == self)
      continue;

    char pdir[64];
    struct stat pst;
    snprintf(pdir, sizeof(pdir), "/proc/%d", (int)pid);
    if (stat(pdir, &pst) != 0 || pst.st_uid != me)
      continue;

    int stale = 0;
    char exe_path[64], exe_buf[240];
    snprintf(exe_path, sizeof(exe_path), "/proc/%d/exe", (int)pid);
    ssize_t elen = readlink(exe_path, exe_buf, sizeof(exe_buf) - 1);
    if (elen > 10) {
      exe_buf[elen] = '\0';
      if (strcmp(exe_buf + elen - 10, " (deleted)") == 0 &&
          (strncmp(exe_buf, "/usr/", 5) == 0 ||
           strncmp(exe_buf, "/opt/", 5) == 0))
        stale = 1;
    }
    if (!stale) {
      char maps_path[64];
      snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int)pid);
      FILE *fp = fopen(maps_path, "r");
      if (fp) {
        char line[1024];
        while (fgets(line, sizeof(line), fp)) {
          const char *ul = strstr(line, "/usr/lib/");
          if (!ul)
            ul = strstr(line, "/lib/");
          if (ul && strstr(ul, ".so") && strstr(ul, "(deleted)")) {
            stale = 1;
            break;
          }
        }
        fclose(fp);
      }
    }
    if (!stale)
      continue;

    char cg_path[64], cg_buf[512] = "";
    snprintf(cg_path, sizeof(cg_path), "/proc/%d/cgroup", (int)pid);
    FILE *cgf = fopen(cg_path, "r");
    if (cgf) {
      size_t nr = fread(cg_buf, 1, sizeof(cg_buf) - 1, cgf);
      cg_buf[nr] = '\0';
      fclose(cgf);
    }
    char unit[128] = "";
    int is_user = 0;
    if (parse_cgroup_unit(cg_buf, unit, sizeof(unit), &is_user) && is_user &&
        !is_sensitive_core_unit(unit) && !is_disruptive_restart_unit(unit)) {
      str_vec_add_unique(&units, unit);
    }
  }
  closedir(proc);

  for (size_t i = 0; i < units.count; i++) {
    char dummy[128];
    int rc = -1;
    capture_cmd_output_timeout(
        (char *const[]){"systemctl", "--user", "try-restart", units.items[i],
                        NULL},
        dummy, sizeof(dummy), &rc, 15);
    if (rc == 0) {
      printf(CLR_GREEN "[✓] Auto-restarted stale user service: %s\n" CLR_RESET,
             units.items[i]);
    }
  }
  str_vec_free(&units);
}

static void norm_hex4(const char *raw, char out[5]) {
  const char *p = raw;
  if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
    p += 2;
  size_t i = 0;
  for (; i < 4 && isxdigit((unsigned char)p[i]); i++)
    out[i] = (char)tolower((unsigned char)p[i]);
  out[i] = '\0';
}

static const char *short_pci_vendor(const char *ven4) {
  if (strcmp(ven4, "1002") == 0)
    return "AMD";
  if (strcmp(ven4, "10de") == 0)
    return "NVIDIA";
  if (strcmp(ven4, "8086") == 0)
    return "Intel";
  if (strcmp(ven4, "1af4") == 0)
    return "VirtIO";
  if (strcmp(ven4, "15ad") == 0)
    return "VMware";
  if (strcmp(ven4, "1234") == 0)
    return "QEMU";
  return NULL;
}

static void lookup_pci_names(const char *ven4, const char *dev4, char *ven_out,
                             size_t ven_sz, char *dev_out, size_t dev_sz) {
  ven_out[0] = '\0';
  dev_out[0] = '\0';
  const char *sv = short_pci_vendor(ven4);
  if (sv)
    snprintf(ven_out, ven_sz, "%s", sv);

  FILE *fp = fopen("/usr/share/hwdata/pci.ids", "r");
  if (!fp)
    return;

  char line[512];
  int in_vendor = 0;
  while (fgets(line, sizeof(line), fp)) {
    if (line[0] == '#' || line[0] == '\n' || line[0] == '\r')
      continue;
    if (!in_vendor) {
      if (line[0] != '\t' && strncmp(line, ven4, 4) == 0 && line[4] == ' ') {
        in_vendor = 1;
        if (ven_out[0] == '\0') {
          const char *vn = line + 5;
          while (*vn == ' ')
            vn++;
          snprintf(ven_out, ven_sz, "%.*s", (int)(ven_sz - 1), vn);
          ven_out[strcspn(ven_out, "\r\n")] = '\0';
        }
      }
    } else {
      if (line[0] != '\t')
        break;
      if (line[1] != '\t' && strncmp(line + 1, dev4, 4) == 0 &&
          line[5] == ' ') {
        const char *dn = line + 6;
        while (*dn == ' ')
          dn++;
        snprintf(dev_out, dev_sz, "%.*s", (int)(dev_sz - 1), dn);
        dev_out[strcspn(dev_out, "\r\n")] = '\0';
        break;
      }
    }
  }
  fclose(fp);
}

static void detect_gpu_summary(char *out, size_t out_sz) {
  out[0] = '\0';
  DIR *d = opendir("/sys/class/drm");
  if (!d)
    return;

  size_t pos = 0;
  int gpu_cnt = 0;
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL && gpu_cnt < 2) {
    if (strncmp(ent->d_name, "card", 4) != 0 ||
        !isdigit((unsigned char)ent->d_name[4]) ||
        strchr(ent->d_name, '-') != NULL)
      continue;

    char vpath[PATH_MAX], dpath[PATH_MAX], drpath[PATH_MAX];
    char vraw[32] = "", draw[32] = "", drv[64] = "";
    snprintf(vpath, sizeof(vpath), "/sys/class/drm/%s/device/vendor",
             ent->d_name);
    snprintf(dpath, sizeof(dpath), "/sys/class/drm/%s/device/device",
             ent->d_name);
    snprintf(drpath, sizeof(drpath), "/sys/class/drm/%s/device/driver",
             ent->d_name);

    char linkbuf[PATH_MAX];
    ssize_t llen = readlink(drpath, linkbuf, sizeof(linkbuf) - 1);
    if (llen > 0) {
      linkbuf[llen] = '\0';
      const char *base = strrchr(linkbuf, '/');
      snprintf(drv, sizeof(drv), "%.63s", base ? base + 1 : linkbuf);
    }

    char ven4[5] = "", dev4[5] = "";
    if (read_small_file(vpath, vraw, sizeof(vraw)) == 0)
      norm_hex4(vraw, ven4);
    if (read_small_file(dpath, draw, sizeof(draw)) == 0)
      norm_hex4(draw, dev4);

    if (ven4[0] == '\0' && drv[0] == '\0')
      continue;

    char ven_name[96] = "", dev_name[160] = "";
    if (strlen(ven4) == 4 && strlen(dev4) == 4)
      lookup_pci_names(ven4, dev4, ven_name, sizeof(ven_name), dev_name,
                       sizeof(dev_name));

    char entry[352];
    if (ven_name[0] && dev_name[0] && drv[0])
      snprintf(entry, sizeof(entry), "%s %s (%s)", ven_name, dev_name, drv);
    else if (ven_name[0] && dev_name[0])
      snprintf(entry, sizeof(entry), "%s %s", ven_name, dev_name);
    else if (ven_name[0] && drv[0])
      snprintf(entry, sizeof(entry), "%s [%s] (%s)", ven_name, dev4, drv);
    else if (drv[0])
      snprintf(entry, sizeof(entry), "%s", drv);
    else
      continue;

    if (pos + 4 >= out_sz)
      break;
    int max_w = (int)(out_sz - pos - (gpu_cnt == 0 ? 1 : 3));
    int w = snprintf(out + pos, out_sz - pos, "%s%.*s", gpu_cnt == 0 ? "" : ", ",
                     max_w, entry);
    if (w > 0 && pos + (size_t)w < out_sz)
      pos += (size_t)w;
    gpu_cnt++;
  }
  closedir(d);
}

static size_t count_subdirs(const char *dir) {
  DIR *d = opendir(dir);
  if (!d)
    return 0;
  size_t n = 0;
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    if (ent->d_name[0] != '.')
      n++;
  }
  closedir(d);
  return n;
}

// Built-in native C system summary card (replaces external `fastfetch`)
void print_sys_summary(void) {
  struct utsname uts;
  if (uname(&uts) != 0)
    return;

  const char *user = "user";
  struct passwd *pw = getpwuid(getuid());
  if (pw && pw->pw_name && *pw->pw_name)
    user = pw->pw_name;

  // OS name from /etc/os-release
  char os_name[256] = "Arch Linux";
  FILE *os_fp = fopen("/etc/os-release", "r");
  if (os_fp) {
    char line[256];
    while (fgets(line, sizeof(line), os_fp)) {
      if (strncmp(line, "PRETTY_NAME=", 12) == 0) {
        char *v = line + 12;
        v[strcspn(v, "\r\n")] = '\0';
        if (*v == '"') {
          v++;
          size_t l = strlen(v);
          if (l > 0 && v[l - 1] == '"')
            v[l - 1] = '\0';
        }
        if (*v != '\0')
          snprintf(os_name, sizeof(os_name), "%s", v);
        break;
      }
    }
    fclose(os_fp);
  }

  // CPU model from /proc/cpuinfo
  char cpu_model[256] = "Unknown CPU";
  FILE *cpu_fp = fopen("/proc/cpuinfo", "r");
  if (cpu_fp) {
    char line[256];
    while (fgets(line, sizeof(line), cpu_fp)) {
      if (strncmp(line, "model name", 10) == 0 ||
          strncmp(line, "Model", 5) == 0) {
        char *colon = strchr(line, ':');
        if (colon) {
          colon++;
          while (*colon == ' ' || *colon == '\t')
            colon++;
          colon[strcspn(colon, "\r\n")] = '\0';
          if (*colon != '\0') {
            snprintf(cpu_model, sizeof(cpu_model), "%s", colon);
            break;
          }
        }
      }
    }
    fclose(cpu_fp);
  }
  long threads = sysconf(_SC_NPROCESSORS_ONLN);

  // Memory & swap usage from /proc/meminfo
  unsigned long long mem_total_kb = 0, mem_avail_kb = 0;
  unsigned long long swap_total_kb = 0, swap_free_kb = 0;
  FILE *mem_fp = fopen("/proc/meminfo", "r");
  if (mem_fp) {
    char line[128];
    while (fgets(line, sizeof(line), mem_fp)) {
      sscanf(line, "MemTotal: %llu kB", &mem_total_kb);
      sscanf(line, "MemAvailable: %llu kB", &mem_avail_kb);
      sscanf(line, "SwapTotal: %llu kB", &swap_total_kb);
      sscanf(line, "SwapFree: %llu kB", &swap_free_kb);
      if (mem_total_kb && mem_avail_kb && swap_total_kb && swap_free_kb)
        break;
    }
    fclose(mem_fp);
  }

  char gpu_info[256];
  detect_gpu_summary(gpu_info, sizeof(gpu_info));

  // Uptime & load average via sysinfo()
  struct sysinfo si;
  memset(&si, 0, sizeof(si));
  long up_s = (sysinfo(&si) == 0) ? si.uptime : 0;
  long days = up_s / 86400;
  long hrs = (up_s % 86400) / 3600;
  long mins = (up_s % 3600) / 60;
  double load1 = (double)si.loads[0] / (double)(1 << SI_LOAD_SHIFT);
  double load5 = (double)si.loads[1] / (double)(1 << SI_LOAD_SHIFT);

  // Package counts + installed size (pacman via libalpm + Flatpak app dirs)
  size_t pacman_pkgs = 0;
  off_t pacman_bytes = 0;
  alpm_errno_t err;
  alpm_handle_t *handle = alpm_initialize("/", "/var/lib/pacman", &err);
  if (handle) {
    for (alpm_list_t *i = alpm_db_get_pkgcache(alpm_get_localdb(handle));
         i != NULL; i = alpm_list_next(i)) {
      pacman_pkgs++;
      pacman_bytes += alpm_pkg_get_isize(i->data);
    }
    alpm_release(handle);
  }
  size_t flatpak_pkgs = count_subdirs("/var/lib/flatpak/app");
  const char *home = getenv("HOME");
  if (home && *home) {
    char ufp[PATH_MAX];
    if (snprintf(ufp, sizeof(ufp), "%s/.local/share/flatpak/app", home) <
        (int)sizeof(ufp))
      flatpak_pkgs += count_subdirs(ufp);
  }
  size_t snap_pkgs = 0;
  DIR *sd = opendir("/var/lib/snapd/snap");
  if (!sd)
    sd = opendir("/snap");
  if (sd) {
    struct dirent *sent;
    while ((sent = readdir(sd)) != NULL) {
      if (sent->d_name[0] != '.' && strcmp(sent->d_name, "bin") != 0 &&
          strcmp(sent->d_name, "README") != 0)
        snap_pkgs++;
    }
    closedir(sd);
  }

  printf("\n" CLR_CYAN "   %s@%s" CLR_RESET "\n   ", user, uts.nodename);
  size_t hlen = strlen(user) + 1 + strlen(uts.nodename);
  for (size_t i = 0; i < hlen && i < 60; i++)
    putchar('-');
  putchar('\n');

  printf("   " CLR_CYAN "%-10s" CLR_RESET " %s (%s)\n", "OS", os_name,
         uts.machine);
  printf("   " CLR_CYAN "%-10s" CLR_RESET " %s\n", "Kernel", uts.release);
  if (days > 0) {
    printf("   " CLR_CYAN "%-10s" CLR_RESET
           " %ldd %ldh %ldm (load %.2f, %.2f)\n",
           "Uptime", days, hrs, mins, load1, load5);
  } else {
    printf("   " CLR_CYAN "%-10s" CLR_RESET " %ldh %ldm (load %.2f, %.2f)\n",
           "Uptime", hrs, mins, load1, load5);
  }
  if (threads > 0)
    printf("   " CLR_CYAN "%-10s" CLR_RESET " %s (%ld threads)\n", "CPU",
           cpu_model, threads);
  else
    printf("   " CLR_CYAN "%-10s" CLR_RESET " %s\n", "CPU", cpu_model);

  if (gpu_info[0] != '\0')
    printf("   " CLR_CYAN "%-10s" CLR_RESET " %s\n", "GPU", gpu_info);

  if (mem_total_kb > 0) {
    if (mem_avail_kb > mem_total_kb)
      mem_avail_kb = mem_total_kb;
    double tot = (double)mem_total_kb / (1024.0 * 1024.0);
    double used = (double)(mem_total_kb - mem_avail_kb) / (1024.0 * 1024.0);
    printf("   " CLR_CYAN "%-10s" CLR_RESET " %.2f / %.2f GiB (%.0f%%)\n",
           "Memory", used, tot, (used / tot) * 100.0);
  }
  if (swap_total_kb > 0) {
    if (swap_free_kb > swap_total_kb)
      swap_free_kb = swap_total_kb;
    double stot = (double)swap_total_kb / (1024.0 * 1024.0);
    double sused = (double)(swap_total_kb - swap_free_kb) / (1024.0 * 1024.0);
    printf("   " CLR_CYAN "%-10s" CLR_RESET " %.2f / %.2f GiB (%.0f%%)\n",
           "Swap", sused, stot, (sused / stot) * 100.0);
  }

  struct statvfs vfs;
  if (statvfs("/", &vfs) == 0 && vfs.f_blocks > 0) {
    double tot = ((double)vfs.f_blocks * (double)vfs.f_frsize) /
                 (1024.0 * 1024.0 * 1024.0);
    double avail = ((double)vfs.f_bavail * (double)vfs.f_frsize) /
                   (1024.0 * 1024.0 * 1024.0);
    double used = tot - ((double)vfs.f_bfree * (double)vfs.f_frsize) /
                            (1024.0 * 1024.0 * 1024.0);
    printf("   " CLR_CYAN "%-10s" CLR_RESET
           " %.2f / %.2f GiB used (%.2f GiB free)\n",
           "Disk (/)", used, tot, avail);
  }

  double pkg_gib = (double)pacman_bytes / (1024.0 * 1024.0 * 1024.0);
  printf("   " CLR_CYAN "%-10s" CLR_RESET " %zu (pacman, %.2f GiB)",
         "Packages", pacman_pkgs, pkg_gib);
  if (flatpak_pkgs > 0)
    printf(", %zu (flatpak)", flatpak_pkgs);
  if (snap_pkgs > 0)
    printf(", %zu (snap)", snap_pkgs);
  putchar('\n');
}

off_t get_pacman_log_offset(void) {
  struct stat st;
  if (stat("/var/log/pacman.log", &st) != 0)
    return -1;
  return st.st_size;
}

static int is_notable_pkg(const char *pkg) {
  if (strcmp(pkg, "pacman") == 0)
    return 1;
  return is_core_reboot_pkg(pkg, NULL);
}

void parse_pacman_log_delta_buf(const char *buf, struct tx_summary *out) {
  memset(out, 0, sizeof(*out));
  if (!buf)
    return;

  struct str_vec notable_vec = {NULL, 0, 0};
  const char *p = buf;
  while (*p != '\0') {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    char line[512];
    if (len > 0) {
      snprintf(line, sizeof(line), "%.*s",
               len >= sizeof(line) ? (int)sizeof(line) - 1 : (int)len, p);
      const char *alpm = strstr(line, "[ALPM] ");
      if (alpm) {
        const char *act = alpm + 7;
        const char *pkg = NULL;
        if (strncmp(act, "upgraded ", 9) == 0) {
          out->upgraded++;
          pkg = act + 9;
        } else if (strncmp(act, "installed ", 10) == 0) {
          out->installed++;
          pkg = act + 10;
        } else if (strncmp(act, "removed ", 8) == 0) {
          out->removed++;
          pkg = act + 8;
        }
        if (pkg) {
          char name[128];
          size_t ni = 0;
          while (pkg[ni] != '\0' && pkg[ni] != ' ' && pkg[ni] != '\t' &&
                 ni + 1 < sizeof(name)) {
            name[ni] = pkg[ni];
            ni++;
          }
          name[ni] = '\0';
          if (name[0] != '\0' && is_notable_pkg(name))
            str_vec_add_unique(&notable_vec, name);
        }
      }
    }
    if (!nl)
      break;
    p = nl + 1;
  }

  size_t pos = 0;
  for (size_t i = 0; i < notable_vec.count; i++) {
    int w = snprintf(out->notable + pos, sizeof(out->notable) - pos, "%s%s",
                     i == 0 ? "" : ", ", notable_vec.items[i]);
    if (w < 0 || pos + (size_t)w >= sizeof(out->notable))
      break;
    pos += (size_t)w;
  }
  str_vec_free(&notable_vec);
}

void summarize_pacman_log_delta(off_t start_offset, struct tx_summary *out) {
  memset(out, 0, sizeof(*out));
  if (start_offset < 0)
    return;

  FILE *fp = fopen("/var/log/pacman.log", "r");
  if (!fp)
    return;
  if (fseeko(fp, start_offset, SEEK_SET) != 0) {
    fclose(fp);
    return;
  }

  size_t cap = 4096, used = 0;
  char *buf = malloc(cap);
  if (!buf) {
    fclose(fp);
    return;
  }
  size_t n;
  while ((n = fread(buf + used, 1, cap - used - 1, fp)) > 0) {
    used += n;
    if (cap - used <= 1) {
      if (cap >= 4U * 1024U * 1024U)
        break;
      char *tmp = realloc(buf, cap * 2);
      if (!tmp)
        break;
      buf = tmp;
      cap *= 2;
    }
  }
  buf[used] = '\0';
  fclose(fp);

  parse_pacman_log_delta_buf(buf, out);
  free(buf);

  if (out->upgraded + out->installed + out->removed > 0) {
    printf(CLR_GREEN "\n[✓] Transaction summary: %zu upgraded, %zu installed, "
                     "%zu removed.\n" CLR_RESET,
           out->upgraded, out->installed, out->removed);
    if (out->notable[0] != '\0')
      printf("    Notable core packages: %s\n", out->notable);
  }
}
