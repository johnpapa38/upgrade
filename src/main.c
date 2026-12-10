#include "upgrade.h"

static void usage(const char *prog) {
  printf(
      "Usage: %s [options]\n"
      "  (no args)              Update packages, clean caches, and check system health\n"
      "  -c, --check            Preview available updates and health (read-only)\n"
      "  -y, --yes              Skip interactive confirmations (News, low battery, orphans)\n"
      "  -r, --reboot[=MODE]    Control post-upgrade reboot (default: ask on TTY)\n"
      "                         MODE: ask | auto | recommended | soft | schedule | +MIN | never\n"
      "  --no-reboot            Never prompt or reboot after upgrade\n"
      "  --reboot-delay=SECS    Countdown seconds before auto-reboot (default: 15)\n"
      "  --cancel-reboot        Cancel a previously scheduled reboot (`shutdown -c`)\n"
      "  --self-update          Update paczen itself from the latest GitHub release\n"
      "  --no-self-update       Skip automatic self-update check on source installs\n"
      "  --firmware             Refresh and apply LVFS firmware updates (requires AC)\n"
      "  --refresh-mirrors      Force mirrorlist refresh via reflector\n"
      "  --restart-services     Auto-restart safe stale services (default: on)\n"
      "  --no-restart-services  Do not auto-restart stale services\n"
      "  --no-aur               Upgrade official repos only (skip yay/paru)\n"
      "  --no-flatpak           Skip Flatpak updates & cleanup\n"
      "  --no-snap              Skip Snap refresh\n"
      "  --no-orphans           Skip orphaned dependency removal\n"
      "  --no-clean             Skip pacman/AUR cache & journal cleanup\n"
      "  --no-snapshot          Skip pre-upgrade snapshot creation\n"
      "  --no-mirrors           Skip automatic reflector mirrorlist refresh\n"
      "  --no-notify            Disable desktop completion notification\n"
      "  --color=MODE           Color output: auto | always | never (honors NO_COLOR)\n"
      "  -v, --version          Show version\n"
      "  -h, --help             Show this help\n"
      "\nConfig files: /etc/paczen.conf and ~/.config/paczen.conf\n",
      prog);
}

// Runs `sudo <self_exe> <flag> [extra1] [extra2]`, returning 0 on exit 0,
// -2 on SIGINT/SIGTERM, or -1 otherwise, and storing the raw exit status in
// `*exit_code` if non-NULL.
static int run_self_as_root_ext(const char *self_exe, ssize_t self_len,
                                const char *flag, const char *extra1,
                                const char *extra2, enum color_mode color,
                                int *exit_code) {
  if (exit_code)
    *exit_code = -1;
  if (self_len <= 0 || (size_t)self_len >= PATH_MAX - 1 ||
      access(self_exe, X_OK) != 0)
    return -1;
  char *argv[8];
  int a = 0;
  argv[a++] = "sudo";
  argv[a++] = (char *)self_exe;
  if (color == COLOR_NEVER)
    argv[a++] = "--color=never";
  else if (color == COLOR_ALWAYS)
    argv[a++] = "--color=always";
  argv[a++] = (char *)flag;
  if (extra1)
    argv[a++] = (char *)extra1;
  if (extra2)
    argv[a++] = (char *)extra2;
  argv[a] = NULL;
  return run_cmd_status(argv, exit_code);
}

static int run_self_as_root(const char *self_exe, ssize_t self_len,
                            const char *flag, enum color_mode color) {
  return run_self_as_root_ext(self_exe, self_len, flag, NULL, NULL, color,
                              NULL);
}

static int upgrade_keyrings(const struct str_vec *keyrings) {
  if (!keyrings || keyrings->count == 0)
    return 0;
  char **argv = malloc((keyrings->count + 6) * sizeof(char *));
  if (!argv)
    return -1;
  size_t a = 0;
  argv[a++] = "sudo";
  argv[a++] = "pacman";
  argv[a++] = "-Sy";
  argv[a++] = "--needed";
  argv[a++] = "--noconfirm";
  for (size_t i = 0; i < keyrings->count; i++)
    argv[a++] = keyrings->items[i];
  argv[a] = NULL;
  int rc = run_cmd(argv);
  free(argv);
  return rc;
}

// Runs a package manager transaction. If it fails without leaving a lock behind,
// checks whether any installed `*-keyring` package actually has an update in
// the synced DBs before refreshing keyrings and retrying once (avoiding
// wasteful double-retries when an AUR PKGBUILD fails to compile).
static int run_pkg_tx(char *const cmd[], int already_refreshed_kr) {
  int rc = run_cmd(cmd);
  if (rc == -1 && !already_refreshed_kr &&
      access("/var/lib/pacman/db.lck", F_OK) != 0) {
    struct str_vec krs = {NULL, 0, 0};
    if (detect_pending_keyrings(&krs) > 0) {
      printf(CLR_YELLOW "\n:: Refreshing outdated keyring(s) and retrying...\n"
                        CLR_RESET);
      int krc = upgrade_keyrings(&krs);
      str_vec_free(&krs);
      if (krc == -2)
        return -2;
      rc = run_cmd(cmd);
    } else {
      str_vec_free(&krs);
    }
  }
  return rc;
}

static int run_cleanup_stage(const struct upgrade_cfg *cfg, int assume_yes,
                             const char *self_exe, ssize_t self_len,
                             int use_flatpak, int *step, int total_steps) {
  if (!cfg->skip_orphans) {
    print_step(step, total_steps, "Sweeping orphaned dependencies...");
    if (sweep_orphans(assume_yes) == -2)
      return -2;
  }

  if (!cfg->skip_clean) {
    print_step(step, total_steps,
               use_flatpak
                   ? "Cleaning caches (pacman/AUR, journal & Flatpak)..."
                   : "Cleaning caches (pacman/AUR & systemd journal)...");

    char keep_arg[32], jcap_arg[32];
    snprintf(keep_arg, sizeof(keep_arg), "--keep=%d", cfg->keep_cache_versions);
    snprintf(jcap_arg, sizeof(jcap_arg), "--journal-cap=%d",
             cfg->journal_cap_mib);

    int cache_rc =
        run_self_as_root_ext(self_exe, self_len, "--clean-cache", keep_arg,
                             jcap_arg, cfg->color, NULL);
    if (cache_rc == -2)
      return -2;
    if (cache_rc != 0) {
      (void)clean_pacman_cache(cfg->keep_cache_versions);
      clean_systemd_journal(0, cfg->journal_cap_mib);
    }
    clean_aur_cache(cfg->keep_cache_versions);
    if (use_flatpak) {
      char *const fp_sys_cln[] = {"sudo", "flatpak",  "uninstall",
                                  "--system", "--unused", "-y", NULL};
      char *const fp_usr_cln[] = {"flatpak", "uninstall", "--user", "--unused",
                                  "-y", NULL};
      if (run_cmd(fp_sys_cln) == -2 || run_cmd(fp_usr_cln) == -2)
        return -2;
    }
  }
  return 0;
}

int main(int argc, char *argv[]) {
  struct upgrade_cfg cfg;
  cfg_init_defaults(&cfg);
  load_user_config(&cfg);

  // Pre-scan --color= so even CLI argument error messages respect NO_COLOR,
  // non-TTY piping, and explicit --color=never/always.
  for (int i = 1; i < argc; i++) {
    if (strncmp(argv[i], "--color=", 8) == 0) {
      if (strcmp(argv[i] + 8, "auto") == 0)
        cfg.color = COLOR_AUTO;
      else if (strcmp(argv[i] + 8, "always") == 0)
        cfg.color = COLOR_ALWAYS;
      else if (strcmp(argv[i] + 8, "never") == 0)
        cfg.color = COLOR_NEVER;
    }
  }
  setup_color_output(cfg.color);

  int check_only = 0;
  int assume_yes = 0;
  int stale_libs_only = 0;
  int stale_libs_restart = 0;
  int clean_cache_only = 0;
  int scan_pacnew_only = 0;
  int boot_check_only = 0;
  int cancel_reboot_only = 0;
  int self_update_only = 0;

  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];
    if (strcmp(arg, "-c") == 0 || strcmp(arg, "--check") == 0) {
      check_only = 1;
    } else if (strcmp(arg, "-y") == 0 || strcmp(arg, "--yes") == 0) {
      assume_yes = 1;
    } else if (strcmp(arg, "-r") == 0 || strcmp(arg, "--reboot") == 0) {
      cfg.reboot = REBOOT_MODE_AUTO;
    } else if (strncmp(arg, "--reboot=", 9) == 0) {
      if (parse_reboot_mode_arg(arg + 9, &cfg) != 0) {
        fprintf(stderr, CLR_RED ":: Invalid --reboot mode '%s'\n" CLR_RESET,
                arg + 9);
        return EXIT_FAILURE;
      }
    } else if (strcmp(arg, "--no-reboot") == 0) {
      cfg.reboot = REBOOT_MODE_NEVER;
    } else if (strncmp(arg, "--reboot-delay=", 15) == 0) {
      char *end = NULL;
      long d = strtol(arg + 15, &end, 10);
      if (!end || *end != '\0' || d < 0 || d > 300) {
        fprintf(stderr,
                CLR_RED ":: Invalid --reboot-delay '%s' (expected 0-300)\n"
                        CLR_RESET,
                arg + 15);
        return EXIT_FAILURE;
      }
      cfg.reboot_delay = (int)d;
    } else if (strcmp(arg, "--cancel-reboot") == 0) {
      cancel_reboot_only = 1;
    } else if (strcmp(arg, "--self-update") == 0) {
      self_update_only = 1;
    } else if (strcmp(arg, "--no-self-update") == 0) {
      cfg.skip_self_update = 1;
    } else if (strcmp(arg, "--firmware") == 0) {
      cfg.apply_firmware = 1;
    } else if (strcmp(arg, "--no-firmware") == 0) {
      cfg.apply_firmware = 0;
    } else if (strcmp(arg, "--refresh-mirrors") == 0) {
      cfg.force_mirrors = 1;
      cfg.skip_mirrors = 0;
    } else if (strcmp(arg, "--restart-services") == 0) {
      cfg.restart_services = 1;
    } else if (strcmp(arg, "--no-restart-services") == 0) {
      cfg.restart_services = 0;
    } else if (strcmp(arg, "--no-aur") == 0) {
      cfg.skip_aur = 1;
    } else if (strcmp(arg, "--no-flatpak") == 0) {
      cfg.skip_flatpak = 1;
    } else if (strcmp(arg, "--no-snap") == 0) {
      cfg.skip_snap = 1;
    } else if (strcmp(arg, "--no-clean") == 0) {
      cfg.skip_clean = 1;
    } else if (strcmp(arg, "--no-orphans") == 0) {
      cfg.skip_orphans = 1;
    } else if (strcmp(arg, "--no-snapshot") == 0) {
      cfg.skip_snapshot = 1;
    } else if (strcmp(arg, "--no-mirrors") == 0) {
      cfg.skip_mirrors = 1;
    } else if (strcmp(arg, "--no-notify") == 0) {
      cfg.notify = 0;
    } else if (strncmp(arg, "--color=", 8) == 0) {
      if (strcmp(arg + 8, "auto") == 0)
        cfg.color = COLOR_AUTO;
      else if (strcmp(arg + 8, "always") == 0)
        cfg.color = COLOR_ALWAYS;
      else if (strcmp(arg + 8, "never") == 0)
        cfg.color = COLOR_NEVER;
      else {
        fprintf(stderr, CLR_RED ":: Invalid --color mode '%s'\n" CLR_RESET,
                arg + 8);
        return EXIT_FAILURE;
      }
    } else if (strcmp(arg, "--stale-libs") == 0) {
      stale_libs_only = 1;
    } else if (strcmp(arg, "--stale-libs-restart") == 0) {
      stale_libs_only = 1;
      stale_libs_restart = 1;
    } else if (strcmp(arg, "--clean-cache") == 0) {
      clean_cache_only = 1;
    } else if (strncmp(arg, "--keep=", 7) == 0) {
      long k = strtol(arg + 7, NULL, 10);
      if (k >= 0 && k <= 20)
        cfg.keep_cache_versions = (int)k;
    } else if (strncmp(arg, "--journal-cap=", 14) == 0) {
      long c = strtol(arg + 14, NULL, 10);
      if (c >= 50 && c <= 16384)
        cfg.journal_cap_mib = (int)c;
    } else if (strcmp(arg, "--scan-pacnew") == 0) {
      scan_pacnew_only = 1;
    } else if (strcmp(arg, "--boot-check") == 0) {
      boot_check_only = 1;
    } else if (strcmp(arg, "-v") == 0 || strcmp(arg, "--version") == 0) {
      printf("paczen %s\n", UPGRADE_VERSION);
      return EXIT_SUCCESS;
    } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
      usage(argv[0]);
      return EXIT_SUCCESS;
    } else {
      fprintf(stderr, CLR_RED ":: Unknown option '%s'\n\n" CLR_RESET, arg);
      usage(argv[0]);
      return EXIT_FAILURE;
    }
  }

  if (cancel_reboot_only)
    return cancel_scheduled_reboot() == 0 ? EXIT_SUCCESS : EXIT_FAILURE;

  if (check_only &&
      (clean_cache_only || boot_check_only || stale_libs_restart ||
       self_update_only)) {
    fprintf(stderr,
            CLR_RED ":: Error: --check cannot be combined with mutating "
                    "internal flags.\n" CLR_RESET);
    return EXIT_FAILURE;
  }

  if (stale_libs_only) {
    struct stale_summary st;
    check_stale_libs_detailed(&st);
    if (stale_libs_restart)
      restart_safe_stale_services(&st);
    int rc = (st.sensitive_core > 0) ? 10 : EXIT_SUCCESS;
    str_vec_free(&st.safe_sys_units);
    str_vec_free(&st.safe_usr_units);
    return rc;
  }
  if (clean_cache_only) {
    int rc = clean_pacman_cache(cfg.keep_cache_versions);
    clean_systemd_journal(0, cfg.journal_cap_mib);
    return rc == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (scan_pacnew_only) {
    (void)scan_pacnew_files();
    return EXIT_SUCCESS;
  }
  if (boot_check_only) {
    int problems = check_boot_integrity(0);
    if (problems == -2)
      return 128 + SIGINT;
    int bl_problems = check_bootloader_health(0);
    if (bl_problems == -2)
      return 128 + SIGINT;
    return (problems + bl_problems) > 0 ? 20 : EXIT_SUCCESS;
  }

  // Refuse to run full upgrade as root because yay/paru/makepkg must run as a
  // normal user and elevate via sudo only when needed.
  if (!check_only && geteuid() == 0) {
    fprintf(stderr,
            CLR_RED ":: Error: Run as normal user, not root.\n" CLR_RESET);
    return EXIT_FAILURE;
  }

  const char *aur_helper =
      cfg.skip_aur ? NULL
                   : (have_cmd("yay") ? "yay"
                                      : (have_cmd("paru") ? "paru" : NULL));
  int has_flatpak = have_cmd("flatpak");
  int has_snap = have_cmd("snap");
  int use_flatpak = has_flatpak && !cfg.skip_flatpak;
  int use_snap = has_snap && !cfg.skip_snap;

  char self_exe[PATH_MAX];
  ssize_t self_len = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
  if (self_len > 0 && (size_t)self_len < sizeof(self_exe) - 1)
    self_exe[self_len] = '\0';
  else
    self_len = -1;

  if (self_update_only) {
    if (check_network_online() != 0)
      return EXIT_FAILURE;
    int surc =
        self_update_paczen(self_len > 0 ? self_exe : NULL, 0, 1);
    return surc >= 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }

  int stale_lock = 0;
  if (!check_only) {
    int lock_rc = check_pacman_lock(0);
    if (lock_rc == -1)
      return EXIT_FAILURE;
    if (lock_rc == -2)
      stale_lock = 1;
    if (check_network_online() != 0)
      return EXIT_FAILURE;
  }

  struct str_vec pending_keyrings = {NULL, 0, 0};
  size_t fresh_news = 0;
  run_alpm_telemetry(check_only, aur_helper != NULL, &pending_keyrings,
                     &fresh_news);

  if (!check_only && fresh_news > 0 && !assume_yes && isatty(STDIN_FILENO)) {
    tcflush(STDIN_FILENO, TCIFLUSH);
    printf(CLR_YELLOW
           "\n:: %zu new Arch Linux News advisory(ies) posted since your last "
           "upgrade.\n"
           "   Continue with upgrade? [y/N]: " CLR_RESET,
           fresh_news);
    fflush(NULL);
    char ans[32] = "";
    if (!fgets(ans, sizeof(ans), stdin) ||
        (ans[0] != 'y' && ans[0] != 'Y')) {
      printf(":: Upgrade aborted.\n");
      str_vec_free(&pending_keyrings);
      return EXIT_FAILURE;
    }
  }

  if (check_only) {
    str_vec_free(&pending_keyrings);
    printf("\n");
    if (!cfg.skip_self_update && !is_paczen_pacman_managed())
      (void)self_update_paczen(self_len > 0 ? self_exe : NULL, 1, 0);
    check_pacman_lock(1);
    check_pacman_keyring();
    check_mirrorlist_health(1);
    (void)check_battery_preflight(1, assume_yes);
    if (use_flatpak)
      check_flatpak_updates();
    if (use_snap)
      check_snap_updates();
    if (!cfg.skip_snapshot)
      pre_upgrade_snapshot(1);
    (void)check_package_database();
    (void)check_dkms_status(1);
    check_arch_audit();
    check_rebuilds(aur_helper, 1);
    int fw_pending = check_firmware_updates();
    (void)check_boot_integrity(1);
    (void)check_bootloader_health(1);
    (void)scan_pacnew_files();
    check_shadowed_paths();
    clean_systemd_journal(1, cfg.journal_cap_mib);
    check_boot_mounts(1);
    (void)check_systemd_health();
    check_boot_coredumps();
    check_boot_performance();
    check_hardware_health(1);
    struct stale_summary st;
    check_stale_libs_detailed(&st);
    struct reboot_status rst;
    assess_reboot_status(&rst, (int)st.sensitive_core, fw_pending);
    print_reboot_status(&rst);
    str_vec_free(&st.safe_sys_units);
    str_vec_free(&st.safe_usr_units);
    return EXIT_SUCCESS;
  }

  // Pre-flight storage, battery & boot/ESP mount checks before touching packages
  printf("\n");
  check_pacman_keyring();
  if (!cfg.skip_mirrors)
    check_mirrorlist_health(0);
  if (check_battery_preflight(0, assume_yes) != 0) {
    str_vec_free(&pending_keyrings);
    return EXIT_FAILURE;
  }
  char cache_dir[PATH_MAX];
  get_pacman_cache_dir(cache_dir, sizeof(cache_dir));
  struct stat root_st, cache_st;
  int same_fs = (stat("/", &root_st) == 0 && stat(cache_dir, &cache_st) == 0 &&
                 root_st.st_dev == cache_st.st_dev);
  if (check_disk_space("/", cfg.min_free_gib) != 0 ||
      (!same_fs && check_disk_space(cache_dir, cfg.min_free_gib) != 0) ||
      check_boot_mounts(0) != 0) {
    str_vec_free(&pending_keyrings);
    return EXIT_FAILURE;
  }

  int use_firmware = cfg.apply_firmware && have_cmd("fwupdmgr");
  int total_steps = 4 + use_flatpak + use_snap + use_firmware +
                    (!cfg.skip_orphans) + (!cfg.skip_clean);
  int step = 0;

  if (!have_cmd("sudo")) {
    fprintf(stderr, CLR_RED ":: Error: sudo not found in PATH.\n" CLR_RESET);
    str_vec_free(&pending_keyrings);
    return EXIT_FAILURE;
  }
  if (acquire_sudo() != 0) {
    fprintf(stderr,
            CLR_RED ":: Error: Could not obtain sudo privileges.\n" CLR_RESET);
    str_vec_free(&pending_keyrings);
    return EXIT_FAILURE;
  }

  start_sleep_inhibitor();

  if (stale_lock && access("/var/lib/pacman/db.lck", F_OK) == 0) {
    // Re-check immediately before removal to prevent TOCTOU races
    char active_comm[64] = "";
    pid_t active_pid = 0;
    if (find_active_pkg_manager(active_comm, sizeof(active_comm),
                                &active_pid)) {
      fprintf(stderr,
              CLR_RED ":: Error: %s (PID %ld) acquired db.lck in the meantime "
                      "— aborting.\n" CLR_RESET,
              active_comm, (long)active_pid);
      str_vec_free(&pending_keyrings);
      return EXIT_FAILURE;
    }
    char *const rm_lck[] = {"sudo", "rm", "-f", "/var/lib/pacman/db.lck", NULL};
    if (run_cmd(rm_lck) != 0) {
      fprintf(stderr,
              CLR_RED ":: Error: Could not clear /var/lib/pacman/db.lck.\n"
                      CLR_RESET);
      str_vec_free(&pending_keyrings);
      return EXIT_FAILURE;
    }
  }

  if (!cfg.skip_mirrors) {
    int mirrors_rc = refresh_mirrors_if_needed(cfg.force_mirrors);
    if (mirrors_rc == -2) {
      str_vec_free(&pending_keyrings);
      return EXIT_FAILURE;
    }
  }

  if (!cfg.skip_snapshot)
    pre_upgrade_snapshot(0);

  off_t log_start_off = get_pacman_log_offset();
  struct timespec t_start, t_end;
  clock_gettime(CLOCK_MONOTONIC, &t_start);

  // If outdated keyring(s) were detected, upgrade them first so new packager
  // signatures don't fail the main transaction.
  int refreshed_kr = 0;
  if (pending_keyrings.count > 0) {
    printf(CLR_CYAN "\n:: Refreshing outdated keyring package(s) before main "
                    "transaction...\n" CLR_RESET);
    int krc = upgrade_keyrings(&pending_keyrings);
    if (krc == -2) {
      str_vec_free(&pending_keyrings);
      return EXIT_FAILURE;
    }
    refreshed_kr = 1;
  }
  str_vec_free(&pending_keyrings);

  // `--ask=4` (ALPM_QUESTION_CONFLICT_PKG) lets pacman/yay/paru swap replaced
  // packages atomically without ever prompting.
  char *const up_aur[] = {(char *)aur_helper, "-Syu", "--noconfirm", "--ask=4",
                          NULL};
  char *const up_pacman[] = {"sudo", "pacman", "-Syu", "--noconfirm",
                             "--ask=4", NULL};
  char *const fp_sys_up[] = {"sudo", "flatpak", "update", "--system", "-y",
                             NULL};
  char *const fp_usr_up[] = {"flatpak", "update", "--user", "-y", NULL};
  char *const snap_up[] = {"sudo", "snap", "refresh", NULL};

  int tx_rc = -1;
  if (aur_helper) {
    print_step(&step, total_steps,
               "Synchronizing & upgrading packages (Repo + AUR)...");
    tx_rc = run_pkg_tx(up_aur, refreshed_kr);
    if (tx_rc == -1 && access("/var/lib/pacman/db.lck", F_OK) != 0) {
      printf(CLR_YELLOW "\n:: AUR upgrade failed — updating official system "
                        "packages...\n" CLR_RESET);
      tx_rc = run_cmd(up_pacman);
    }
  } else {
    print_step(&step, total_steps, "Synchronizing & upgrading system packages...");
    tx_rc = run_pkg_tx(up_pacman, refreshed_kr);
  }
  if (tx_rc != 0) {
    fprintf(stderr, CLR_RED ":: Upgrade failed.\n" CLR_RESET);
    if (cfg.notify)
      notify_desktop("paczen: upgrade failed",
                     "Package transaction failed — check terminal output.", 1);
    return EXIT_FAILURE;
  }

  int health_warnings = 0;
  int safety_ok = 1;

  if (use_flatpak) {
    print_step(&step, total_steps, "Updating Flatpak apps & runtimes...");
    int sys_rc = run_cmd(fp_sys_up);
    int usr_rc = run_cmd(fp_usr_up);
    if (sys_rc == -2 || usr_rc == -2)
      return EXIT_FAILURE;
    if (sys_rc != 0 || usr_rc != 0) {
      fprintf(stderr,
              CLR_YELLOW ":: Warning: Flatpak update reported errors.\n"
                         CLR_RESET);
      health_warnings++;
    }
  }

  if (use_snap) {
    print_step(&step, total_steps, "Refreshing Snap packages...");
    int snap_rc = run_cmd(snap_up);
    if (snap_rc == -2)
      return EXIT_FAILURE;
    if (snap_rc != 0) {
      fprintf(stderr,
              CLR_YELLOW ":: Warning: snap refresh reported errors.\n"
                         CLR_RESET);
      health_warnings++;
    }
  }

  int fw_applied = 0;
  if (use_firmware) {
    print_step(&step, total_steps, "Refreshing & applying LVFS firmware...");
    int frc = apply_firmware_updates();
    if (frc == -2)
      return EXIT_FAILURE;
    if (frc > 0)
      fw_applied = 1;
  }

  // When installed from source (not tracked by pacman/AUR), automatically keep
  // paczen itself updated from GitHub Releases too.
  if (!cfg.skip_self_update && !is_paczen_pacman_managed()) {
    if (self_update_paczen(self_len > 0 ? self_exe : NULL, 0, 0) == -2)
      return EXIT_FAILURE;
  }

  print_step(&step, total_steps, "Verifying package database & rebuilds...");
  int db_rc = check_package_database();
  if (db_rc == -2)
    return EXIT_FAILURE;
  if (db_rc != 0) {
    safety_ok = 0;
    health_warnings++;
  }
  int dkms_rc = check_dkms_status(0);
  if (dkms_rc == -2)
    return EXIT_FAILURE;
  if (dkms_rc > 0) {
    safety_ok = 0;
    health_warnings++;
  }
  check_rebuilds(aur_helper, 0);
  check_arch_audit();
  int fw_pending = fw_applied ? 1 : check_firmware_updates();

  if (run_cleanup_stage(&cfg, assume_yes, self_exe, self_len, use_flatpak,
                        &step, total_steps) == -2) {
    return EXIT_FAILURE;
  }

  reload_systemd_daemons();

  print_step(&step, total_steps,
             "Scanning for unmerged .pacnew / .pacsave & shadowed paths...");
  int pacnew_rc = run_self_as_root(self_exe, self_len, "--scan-pacnew",
                                   cfg.color);
  if (pacnew_rc == -2)
    return EXIT_FAILURE;
  if (pacnew_rc != 0)
    (void)scan_pacnew_files();
  check_shadowed_paths();

  print_step(&step, total_steps,
             "Checking system, hardware, boot & running apps...");
  if (check_systemd_health() > 0)
    health_warnings++;
  check_boot_coredumps();
  check_boot_performance();
  check_hardware_health(0);

  print_sys_summary();

  int boot_exit = -1;
  int boot_rc = run_self_as_root_ext(self_exe, self_len, "--boot-check", NULL,
                                     NULL, cfg.color, &boot_exit);
  if (boot_rc == -2)
    return EXIT_FAILURE;
  if (boot_exit == 20) {
    safety_ok = 0;
    health_warnings++;
  } else if (boot_rc != 0) {
    int bp = check_boot_integrity(0);
    if (bp == -2)
      return EXIT_FAILURE;
    int blp = check_bootloader_health(0);
    if (blp == -2)
      return EXIT_FAILURE;
    if (bp + blp > 0) {
      safety_ok = 0;
      health_warnings++;
    }
  }

  if (access("/var/lib/pacman/db.lck", F_OK) == 0)
    safety_ok = 0;

  // Pre-assess kernel status so we skip restarting individual background
  // services if an automatic kernel reboot is about to happen anyway.
  struct reboot_status pre_rst;
  assess_reboot_status(&pre_rst, 0, fw_pending);
  int will_auto_reboot =
      safety_ok && pre_rst.kernel_updated &&
      (cfg.reboot == REBOOT_MODE_AUTO ||
       cfg.reboot == REBOOT_MODE_RECOMMENDED ||
       cfg.reboot == REBOOT_MODE_SOFT);
  int do_restart = cfg.restart_services && !will_auto_reboot;

  int stale_exit = -1;
  int stale_rc = run_self_as_root_ext(
      self_exe, self_len,
      do_restart ? "--stale-libs-restart" : "--stale-libs", NULL, NULL,
      cfg.color, &stale_exit);
  if (stale_rc == -2)
    return EXIT_FAILURE;
  int sensitive_core_stale = 0;
  if (stale_rc == -1 && stale_exit < 0) {
    struct stale_summary st;
    check_stale_libs_detailed(&st);
    if (do_restart)
      restart_safe_stale_services(&st);
    sensitive_core_stale = (int)st.sensitive_core;
    str_vec_free(&st.safe_sys_units);
    str_vec_free(&st.safe_usr_units);
  } else {
    if (stale_exit == 10)
      sensitive_core_stale = 1;
    if (do_restart)
      restart_safe_user_stale_services();
  }

  struct reboot_status rst;
  assess_reboot_status(&rst, sensitive_core_stale, fw_pending);
  print_reboot_status(&rst);

  struct tx_summary tx = {0};
  summarize_pacman_log_delta(log_start_off, &tx);

  clock_gettime(CLOCK_MONOTONIC, &t_end);
  double elapsed = (double)(t_end.tv_sec - t_start.tv_sec) +
                   (double)(t_end.tv_nsec - t_start.tv_nsec) / 1e9;
  printf(CLR_YELLOW "\n:: Done in %.2f seconds.\n" CLR_RESET, elapsed);

  if (cfg.notify) {
    char nbody[256];
    if (tx.upgraded + tx.installed + tx.removed > 0) {
      snprintf(nbody, sizeof(nbody),
               "%zu upgraded, %zu installed, %zu removed%s", tx.upgraded,
               tx.installed, tx.removed,
               rst.level == REBOOT_REQUIRED      ? " — reboot required"
               : rst.level == REBOOT_RECOMMENDED ? " — reboot recommended"
                                                 : "");
    } else {
      snprintf(nbody, sizeof(nbody), "System up to date%s",
               rst.level == REBOOT_REQUIRED      ? " — reboot required"
               : rst.level == REBOOT_RECOMMENDED ? " — reboot recommended"
                                                 : "");
    }
    notify_desktop("paczen: upgrade complete", nbody,
                   health_warnings > 0 || rst.level == REBOOT_REQUIRED);
  }

  stop_sleep_inhibitor();
  (void)handle_reboot_control(&rst, &cfg, safety_ok);

  return health_warnings > 0 ? 2 : EXIT_SUCCESS;
}
