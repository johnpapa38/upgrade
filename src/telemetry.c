#include "upgrade.h"

// Scans /proc/<pid>/comm for any running package manager / libalpm writer
// (excluding self, parent, and zombies). Returns 1 if an active writer was
// found, 0 otherwise.
int find_active_pkg_manager(char *comm_out, size_t comm_sz, pid_t *pid_out) {
  static const char *const writers[] = {
      "pacman",       "yay",         "paru",    "pamac",
      "pamac-daemon", "pamac-cli",   "pamac-manager", "packagekitd",
      "pacstrap",     "pikaur",      "trizen",  "aura",
      "octopi",       "pacman-key",  "checkupdates"};
  if (comm_out && comm_sz > 0)
    comm_out[0] = '\0';
  if (pid_out)
    *pid_out = 0;

  DIR *proc = opendir("/proc");
  if (!proc)
    return 0;

  pid_t self = getpid();
  pid_t parent = getppid();
  struct dirent *ent;
  while ((ent = readdir(proc)) != NULL) {
    if (!isdigit((unsigned char)ent->d_name[0]))
      continue;
    pid_t pid = (pid_t)strtol(ent->d_name, NULL, 10);
    if (pid <= 0 || pid == self || pid == parent)
      continue;

    char p[64], comm[64] = "";
    snprintf(p, sizeof(p), "/proc/%d/comm", (int)pid);
    if (read_small_file(p, comm, sizeof(comm)) != 0 || comm[0] == '\0')
      continue;

    int match = 0;
    for (size_t i = 0; i < sizeof(writers) / sizeof(writers[0]); i++) {
      if (strcmp(comm, writers[i]) == 0) {
        match = 1;
        break;
      }
    }
    if (!match)
      continue;

    // Ignore defunct/zombie processes
    snprintf(p, sizeof(p), "/proc/%d/stat", (int)pid);
    char stat_buf[256] = "";
    if (read_small_file(p, stat_buf, sizeof(stat_buf)) == 0) {
      const char *rp = strrchr(stat_buf, ')');
      if (rp && rp[1] == ' ' && rp[2] == 'Z')
        continue;
    }

    if (comm_out && comm_sz > 0)
      snprintf(comm_out, comm_sz, "%s", comm);
    if (pid_out)
      *pid_out = pid;
    closedir(proc);
    return 1;
  }
  closedir(proc);
  return 0;
}

// Inspects /var/lib/pacman/db.lck. Because libalpm creates db.lck as an empty
// 0-byte file (mode 0000), checks /proc for active package-manager processes
// (plus any optional PID inside db.lck) to distinguish an active transaction
// from a stale lock left behind by a crash or power loss.
// Returns 0 if unlocked, -1 if actively locked (or in check_only mode), or -2
// if stale and safe to auto-clear during a full upgrade.
int check_pacman_lock(int check_only) {
  if (access("/var/lib/pacman/db.lck", F_OK) != 0)
    return 0;

  char comm[64] = "";
  pid_t active_pid = 0;
  int alive = find_active_pkg_manager(comm, sizeof(comm), &active_pid);

  // Fallback: if a wrapper wrote a PID into db.lck, check that PID too
  if (!alive) {
    char pid_buf[32] = "";
    long lock_pid = 0;
    if (read_small_file("/var/lib/pacman/db.lck", pid_buf, sizeof(pid_buf)) ==
        0)
      lock_pid = strtol(pid_buf, NULL, 10);
    if (lock_pid > 0) {
      char proc_comm[64];
      snprintf(proc_comm, sizeof(proc_comm), "/proc/%ld/comm", lock_pid);
      if (read_small_file(proc_comm, comm, sizeof(comm)) == 0) {
        alive = 1;
        active_pid = (pid_t)lock_pid;
      } else if (kill((pid_t)lock_pid, 0) == 0 || errno == EPERM) {
        alive = 1;
        active_pid = (pid_t)lock_pid;
        snprintf(comm, sizeof(comm), "process");
      }
    }
  }

  FILE *out = check_only ? stdout : stderr;
  if (alive) {
    fprintf(out,
            CLR_RED "[!] Pacman database is locked by active %s (PID %ld).\n"
                    "    Wait for it to finish before upgrading.\n" CLR_RESET,
            comm[0] ? comm : "process", (long)active_pid);
    return -1;
  }

  if (!check_only) {
    printf(CLR_YELLOW "[!] Stale /var/lib/pacman/db.lck detected (no active "
                      "package manager found) — will clear automatically.\n"
                      CLR_RESET);
    return -2;
  }
  fprintf(out,
          CLR_RED "[!] Stale /var/lib/pacman/db.lck detected (no active "
                  "package manager found).\n"
                  "    Clear it with: sudo rm -f /var/lib/pacman/db.lck\n"
                  CLR_RESET);
  return -1;
}

// Verifies that the pacman GnuPG keyring is initialized and populated on disk.
void check_pacman_keyring(void) {
  struct stat st;
  if (stat("/etc/pacman.d/gnupg/pubring.gpg", &st) != 0 &&
      stat("/etc/pacman.d/gnupg/pubring.kbx", &st) != 0) {
    if (errno == EACCES)
      return; // Unprivileged user on restricted /etc/pacman.d/gnupg
    printf(CLR_RED "[!] Pacman GPG keyring is missing or uninitialized!\n"
                   "    Fix: sudo pacman-key --init && sudo pacman-key "
                   "--populate\n" CLR_RESET);
    return;
  }
  if (st.st_size < 64) {
    printf(CLR_YELLOW "[!] Pacman GPG public keyring appears empty (%lld B).\n"
                      "    Fix: sudo pacman-key --populate\n" CLR_RESET,
           (long long)st.st_size);
  }
}

// Extracts the origin (scheme://host[:port]) of the first active Server line
// in /etc/pacman.d/mirrorlist so connectivity checks succeed even if
// archlinux.org itself is temporarily unreachable/DDoS'd.
static int first_mirror_origin(char *out, size_t out_sz) {
  out[0] = '\0';
  FILE *fp = fopen("/etc/pacman.d/mirrorlist", "r");
  if (!fp)
    return -1;

  char line[1024];
  while (fgets(line, sizeof(line), fp)) {
    char *p = line;
    while (*p == ' ' || *p == '\t')
      p++;
    if (strncmp(p, "Server", 6) == 0 &&
        (p[6] == ' ' || p[6] == '\t' || p[6] == '=')) {
      char *v = conf_value(p);
      if (v && (strncmp(v, "https://", 8) == 0 || strncmp(v, "http://", 7) == 0)) {
        const char *scheme_end = strstr(v, "://") + 3;
        const char *slash = strchr(scheme_end, '/');
        size_t len = slash ? (size_t)(slash - v) : strlen(v);
        if (len > 0 && len < out_sz) {
          memcpy(out, v, len);
          out[len] = '\0';
          fclose(fp);
          return 0;
        }
      }
    }
  }
  fclose(fp);
  return -1;
}

// Fast connectivity check before starting a full upgrade so offline runs fail
// cleanly in one line instead of dumping dozens of mirror errors.
int check_network_online(void) {
  char mirror_probe[256] = "";
  const char *probes[3];
  int nprobes = 0;
  if (first_mirror_origin(mirror_probe, sizeof(mirror_probe)) == 0)
    probes[nprobes++] = mirror_probe;
  probes[nprobes++] = "https://archlinux.org";
  probes[nprobes++] = "https://geo.mirror.pkgbuild.com";

  curl_global_init(CURL_GLOBAL_DEFAULT);
  CURL *curl = curl_easy_init();
  if (!curl) {
    curl_global_cleanup();
    return 0;
  }

  curl_easy_setopt(curl, CURLOPT_CONNECT_ONLY, 1L);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 4L);
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 4L);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

  int online = 0;
  for (int i = 0; i < nprobes; i++) {
    curl_easy_setopt(curl, CURLOPT_URL, probes[i]);
    if (curl_easy_perform(curl) == CURLE_OK) {
      online = 1;
      break;
    }
  }

  curl_easy_cleanup(curl);
  curl_global_cleanup();

  if (!online) {
    fprintf(stderr,
            CLR_RED "[!] No internet connection detected — connect to Wi-Fi "
                    "or Ethernet and run 'up' again.\n" CLR_RESET);
    return -1;
  }
  return 0;
}

// Inspects /etc/pacman.d/mirrorlist, returning 0 on success or -1 (with
// `open_err` set to errno) if unreadable.
static int inspect_mirrorlist(size_t *active_out, long *age_days_out,
                              int *has_pacnew_out, int *open_err) {
  *active_out = 0;
  *age_days_out = -1;
  *has_pacnew_out = (access("/etc/pacman.d/mirrorlist.pacnew", F_OK) == 0);
  if (open_err)
    *open_err = 0;

  FILE *fp = fopen("/etc/pacman.d/mirrorlist", "r");
  if (!fp) {
    if (open_err)
      *open_err = errno;
    return -1;
  }

  char line[1024];
  while (fgets(line, sizeof(line), fp)) {
    char *p = line;
    while (*p == ' ' || *p == '\t')
      p++;
    if (strncmp(p, "Server", 6) == 0 &&
        (p[6] == ' ' || p[6] == '\t' || p[6] == '=') && conf_value(p) != NULL)
      (*active_out)++;
  }
  fclose(fp);

  struct stat st;
  if (stat("/etc/pacman.d/mirrorlist", &st) == 0) {
    time_t now = time(NULL);
    *age_days_out =
        (now > st.st_mtime) ? (long)((now - st.st_mtime) / 86400) : 0;
  }
  return 0;
}

// Audits /etc/pacman.d/mirrorlist (active servers, age, unmerged .pacnew)
// and local sync DB freshness in check mode.
void check_mirrorlist_health(int check_only) {
  size_t active_servers = 0;
  long age_days = -1;
  int has_pacnew = 0, open_err = 0;
  int ok = inspect_mirrorlist(&active_servers, &age_days, &has_pacnew,
                              &open_err);

  if (check_only && has_pacnew) {
    printf(CLR_YELLOW "[!] /etc/pacman.d/mirrorlist.pacnew exists "
                      "(mirrors refresh automatically on 'up').\n" CLR_RESET);
  }

  if (ok != 0) {
    if (open_err != EACCES) {
      printf(CLR_YELLOW "[!] Cannot open /etc/pacman.d/mirrorlist: %s\n"
                        CLR_RESET,
             strerror(open_err));
    }
    return;
  }

  if (active_servers == 0) {
    printf(CLR_RED "[!] Mirrorlist: 0 active 'Server =' entries in "
                   "/etc/pacman.d/mirrorlist!\n" CLR_RESET);
    return;
  }

  if (age_days >= 0) {
    if (age_days > 30) {
      printf(CLR_MAGENTA "[i] Mirrorlist: %zu active server(s), last updated "
                         "%ld day(s) ago%s.\n" CLR_RESET,
             active_servers, age_days,
             have_cmd("reflector") ? " (refreshed automatically on 'up')" : "");
    } else if (check_only) {
      printf(CLR_GREEN "[✓] Mirrorlist: %zu active server(s) (updated %ld "
                        "day(s) ago).\n" CLR_RESET,
             active_servers, age_days);
    }
  }

  if (check_only) {
    DIR *sd = opendir("/var/lib/pacman/sync");
    if (sd) {
      time_t newest_db = 0;
      struct dirent *ent;
      while ((ent = readdir(sd)) != NULL) {
        size_t len = strlen(ent->d_name);
        if (len < 4 || strcmp(ent->d_name + len - 3, ".db") != 0)
          continue;
        char p[PATH_MAX];
        struct stat dst;
        if (snprintf(p, sizeof(p), "/var/lib/pacman/sync/%s", ent->d_name) <
                (int)sizeof(p) &&
            stat(p, &dst) == 0 && dst.st_mtime > newest_db) {
          newest_db = dst.st_mtime;
        }
      }
      closedir(sd);
      if (newest_db > 0) {
        time_t now = time(NULL);
        long db_days = (now > newest_db) ? (long)((now - newest_db) / 86400) : 0;
        if (db_days > 14) {
          printf(CLR_MAGENTA "[i] System sync DBs in /var/lib/pacman/sync are "
                             "%ld day(s) old.\n" CLR_RESET,
                 db_days);
        }
      }
    }
  }
}

// Parses whitespace/quote-separated arguments from /etc/xdg/reflector/reflector.conf
// so user-configured country/age/protocol preferences are preserved.
static int load_reflector_conf_args(char *storage, size_t storage_sz,
                                    char *argv_out[], int max_args,
                                    int *has_save_out) {
  *has_save_out = 0;
  FILE *fp = fopen("/etc/xdg/reflector/reflector.conf", "r");
  if (!fp)
    return 0;

  int argc = 0;
  size_t pos = 0;
  char line[512];
  while (fgets(line, sizeof(line), fp) && argc < max_args) {
    char *p = line;
    while (*p == ' ' || *p == '\t')
      p++;
    if (*p == '\0' || *p == '#' || *p == '\n' || *p == '\r')
      continue;

    while (*p != '\0' && *p != '\n' && *p != '\r' && argc < max_args) {
      while (*p == ' ' || *p == '\t')
        p++;
      if (*p == '\0' || *p == '#' || *p == '\n' || *p == '\r')
        break;

      char quote = 0;
      if (*p == '"' || *p == '\'')
        quote = *p++;

      char *tok_start = storage + pos;
      while (*p != '\0' && *p != '\n' && *p != '\r') {
        if (quote) {
          if (*p == quote) {
            p++;
            break;
          }
        } else if (*p == ' ' || *p == '\t') {
          break;
        }
        if (pos + 1 < storage_sz)
          storage[pos++] = *p;
        p++;
      }
      if (pos < storage_sz)
        storage[pos++] = '\0';
      else if (storage_sz > 0)
        storage[storage_sz - 1] = '\0';
      if (tok_start < storage + storage_sz && tok_start[0] != '\0') {
        if (strcmp(tok_start, "--save") == 0 ||
            strncmp(tok_start, "--save=", 7) == 0)
          *has_save_out = 1;
        argv_out[argc++] = tok_start;
      }
    }
  }
  fclose(fp);
  return argc;
}

// Automatically refreshes /etc/pacman.d/mirrorlist via `reflector` (when
// installed) if `force` is set, 0 servers are active, mirrorlist is >30 days
// old, or mirrorlist.pacnew is waiting. Honors /etc/xdg/reflector/reflector.conf
// when present. Returns 1 if refreshed, 0 otherwise, or -2 if interrupted.
int refresh_mirrors_if_needed(int force) {
  if (!have_cmd("reflector"))
    return 0;

  size_t active_servers = 0;
  long age_days = 0;
  int has_pacnew = 0, open_err = 0;
  int ok = inspect_mirrorlist(&active_servers, &age_days, &has_pacnew,
                              &open_err);
  if (ok != 0 && open_err == EACCES && !force)
    return 0;

  if (!force && ok == 0 && active_servers > 0 && age_days <= 30 && !has_pacnew)
    return 0;

  char conf_buf[4096];
  char *conf_args[48];
  int has_save = 0;
  int conf_argc = load_reflector_conf_args(conf_buf, sizeof(conf_buf),
                                           conf_args, 48, &has_save);

  printf(CLR_CYAN ":: Refreshing Arch mirrors via reflector (%s)...\n" CLR_RESET,
         conf_argc > 0 ? "using /etc/xdg/reflector/reflector.conf"
                       : "fastest HTTPS servers");

  if (access("/etc/pacman.d/mirrorlist", F_OK) == 0) {
    char *const bak_cmd[] = {"sudo",
                             "cp",
                             "-f",
                             "/etc/pacman.d/mirrorlist",
                             "/etc/pacman.d/mirrorlist.bak",
                             NULL};
    if (run_cmd(bak_cmd) == -2)
      return -2;
  }

  int rrc = -1;
  if (conf_argc > 0) {
    char *argv[64];
    int a = 0;
    argv[a++] = "sudo";
    argv[a++] = "reflector";
    for (int i = 0; i < conf_argc && a < 60; i++)
      argv[a++] = conf_args[i];
    if (!has_save) {
      argv[a++] = "--save";
      argv[a++] = "/etc/pacman.d/mirrorlist";
    }
    argv[a] = NULL;
    rrc = run_cmd(argv);
  } else {
    char *const cmd[] = {"sudo",
                         "reflector",
                         "--protocol",
                         "https",
                         "--latest",
                         "15",
                         "--sort",
                         "rate",
                         "--connection-timeout",
                         "5",
                         "--download-timeout",
                         "5",
                         "--save",
                         "/etc/pacman.d/mirrorlist",
                         NULL};
    rrc = run_cmd(cmd);
  }

  if (rrc == 0) {
    if (has_pacnew) {
      char *const rm_pac[] = {"sudo", "rm", "-f",
                              "/etc/pacman.d/mirrorlist.pacnew", NULL};
      if (run_cmd(rm_pac) == -2)
        return -2;
    }
    printf(CLR_GREEN "[✓] Updated /etc/pacman.d/mirrorlist "
                     "(previous saved to mirrorlist.bak).\n" CLR_RESET);
    return 1;
  }
  if (rrc == -2)
    return -2;
  printf(CLR_YELLOW "[!] reflector could not refresh mirrors — keeping current "
                    "mirrorlist.\n" CLR_RESET);
  return 0;
}

// Queries the AUR RPC v5 multi-info endpoint for all foreign packages.
// Requests are sent in batches of 100 package names to stay well below
// AUR's HTTP URI length limit (~8 KB). Compares versions via alpm_pkg_vercmp()
// and flags foreign packages that no longer exist in the AUR.
static size_t audit_aur_packages(CURL *curl, struct foreign_pkg *pkgs,
                                 size_t count) {
  if (count == 0)
    return 0;

  const size_t batch_size = 100;
  // Hard cap on the request URI; a batch is flushed early once the next
  // escaped name would not fit, so no package is ever silently dropped.
  const size_t url_cap = 8000;
  char *url = malloc(url_cap);
  if (!url)
    return 0;

  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
  curl_easy_setopt(curl, CURLOPT_USERAGENT, "paczen-alpm/" UPGRADE_VERSION);
  curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, ""); // Enable gzip/deflate
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);

  size_t aur_updates = 0;

  for (size_t batch_start = 0; batch_start < count;) {
    size_t batch_end = batch_start;

    // Build the query URL:
    // https://aur.archlinux.org/rpc/v5/info?arg[]=pkg1&arg[]=pkg2...
    const size_t base_len = (size_t)snprintf(
        url, url_cap, "https://aur.archlinux.org/rpc/v5/info?");
    size_t url_len = base_len;

    while (batch_end < count && batch_end - batch_start < batch_size) {
      char *esc = curl_easy_escape(curl, pkgs[batch_end].name, 0);
      if (!esc) {
        batch_end++;
        continue;
      }
      int written = snprintf(url + url_len, url_cap - url_len, "%sarg[]=%s",
                             (url_len == base_len) ? "" : "&", esc);
      curl_free(esc);
      if (written < 0 || url_len + (size_t)written >= url_cap) {
        // Doesn't fit: undo the partial write and send this batch as-is;
        // the package will lead the next batch instead.
        url[url_len] = '\0';
        if (batch_end == batch_start)
          batch_end++; // Pathological single name larger than url_cap
        break;
      }
      url_len += (size_t)written;
      batch_end++;
    }

    struct mem_buf resp = {malloc(1), 0};
    if (!resp.data) {
      free(url);
      return aur_updates;
    }
    resp.data[0] = '\0';

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&resp);

    CURLcode res = curl_easy_perform(curl);
    if (res != CURLE_OK) {
      fprintf(stderr, CLR_RED ":: AUR RPC error: %s\n" CLR_RESET,
              curl_easy_strerror(res));
      free(resp.data);
      free(url);
      return aur_updates;
    }

    // Bail out if the RPC returned an error object or no "results" array,
    // so we don't falsely report every foreign package as missing from AUR.
    const char *cursor = strstr(resp.data, "\"results\":");
    if (!cursor || strstr(resp.data, "\"type\":\"error\"")) {
      fprintf(stderr, CLR_RED
              ":: AUR RPC returned an invalid or error response.\n" CLR_RESET);
      free(resp.data);
      free(url);
      return aur_updates;
    }

    // Walk the "results" array by tracking brace depth outside of JSON strings.
    // Each top-level '{ ... }' block inside "results" is one AUR package
    // object.
    const char *obj_start = NULL;
    int depth = 0;
    int in_str = 0;
    int in_array = 0;

    for (const char *p = cursor; *p != '\0'; p++) {
      if (in_str) {
        if (*p == '\\' && *(p + 1) != '\0')
          p++; // Skip escaped character (e.g. \\ or \") inside string
        else if (*p == '"')
          in_str = 0;
        continue;
      }
      if (*p == '"') {
        in_str = 1;
        continue;
      }
      if (*p == '[' && depth == 0) {
        in_array = 1;
        continue;
      }
      if (*p == ']' && depth == 0 && in_array)
        break;

      if (*p == '{') {
        if (depth == 0)
          obj_start = p;
        depth++;
      } else if (*p == '}') {
        depth--;
        if (depth == 0 && obj_start) {
          char pkg_name[128], aur_ver[128];
          if (extract_json_str(obj_start, p, "\"Name\":", pkg_name,
                               sizeof(pkg_name)) == 0 &&
              extract_json_str(obj_start, p, "\"Version\":", aur_ver,
                               sizeof(aur_ver)) == 0) {

            const char *ood = find_json_field(obj_start, p, "OutOfDate");
            int is_ood = (ood && ood < p && isdigit((unsigned char)*ood));

            // AUR uses a JSON null Maintainer field for orphaned packages.
            const char *maint = find_json_field(obj_start, p, "Maintainer");
            int is_orphaned =
                (maint && maint + 4 <= p && strncmp(maint, "null", 4) == 0 &&
                 (maint + 4 == p || !isalnum((unsigned char)maint[4])));

            for (size_t i = batch_start; i < batch_end; i++) {
              if (strcmp(pkgs[i].name, pkg_name) == 0) {
                pkgs[i].in_aur = 1;
                pkgs[i].out_of_date = (uint8_t)is_ood;
                pkgs[i].orphaned = (uint8_t)is_orphaned;
                if (!pkgs[i].ignored &&
                    alpm_pkg_vercmp(aur_ver, pkgs[i].ver) > 0) {
                  if (aur_updates == 0) {
                    printf(CLR_YELLOW "\n[!] Pending AUR Updates:\n" CLR_RESET);
                  }
                  printf("    %-28s %s -> " CLR_GREEN "%s" CLR_RESET "\n",
                         pkg_name, pkgs[i].ver, aur_ver);
                  aur_updates++;
                }
                break;
              }
            }
          }
          obj_start = NULL;
        }
      }
    }

    free(resp.data);
    batch_start = batch_end;
  }

  free(url);

  // Report installed AUR packages flagged out-of-date upstream
  size_t flagged_ood = 0;
  for (size_t i = 0; i < count; i++) {
    if (pkgs[i].in_aur && pkgs[i].out_of_date) {
      if (flagged_ood == 0) {
        printf(CLR_YELLOW "\n[!] Flagged Out-of-Date AUR Packages:" CLR_RESET);
      }
      printf(" %s", pkgs[i].name);
      flagged_ood++;
    }
  }
  if (flagged_ood > 0)
    printf("\n");

  // AUR packages with no maintainer can remain unpatched until someone adopts
  // them. This is a maintenance warning, not proof that the package is unsafe.
  size_t orphaned_aur = 0;
  for (size_t i = 0; i < count; i++) {
    if (pkgs[i].in_aur && pkgs[i].orphaned) {
      if (orphaned_aur == 0) {
        printf(CLR_YELLOW "\n[!] Orphaned AUR Packages (no maintainer):\n"
                          CLR_RESET);
      }
      printf("    - %-28s (%s)\n", pkgs[i].name, pkgs[i].ver);
      orphaned_aur++;
    }
  }

  // Any foreign package still marked in_aur == 0 was not returned by AUR RPC
  size_t unmaintained = 0;
  for (size_t i = 0; i < count; i++) {
    if (!pkgs[i].in_aur) {
      if (unmaintained == 0) {
        printf(CLR_MAGENTA "\n[?] Foreign packages NOT in AUR (dropped, "
                           "-debug, or local build):\n" CLR_RESET);
      }
      printf("    - %-28s (%s)\n", pkgs[i].name, pkgs[i].ver);
      unmaintained++;
    }
  }

  return aur_updates;
}

// Reads the tail of /var/log/pacman.log to find the UTC timestamp of the most
// recent upgrade/install transaction, or 0 if unavailable.
static time_t last_pacman_upgrade_time(void) {
  FILE *fp = fopen("/var/log/pacman.log", "r");
  if (!fp)
    return 0;

  if (fseek(fp, 0, SEEK_END) == 0) {
    long end = ftell(fp);
    if (end > 262144) {
      fseek(fp, end - 262144, SEEK_SET);
      char discard[512];
      if (!fgets(discard, sizeof(discard), fp)) {
        fclose(fp);
        return 0;
      }
    } else {
      rewind(fp);
    }
  }

  time_t last = 0;
  char line[1024];
  while (fgets(line, sizeof(line), fp)) {
    if (line[0] != '[')
      continue;
    if (!strstr(line, "[PACMAN] starting full system upgrade") &&
        !strstr(line, "[ALPM] upgraded ") && !strstr(line, "[ALPM] installed "))
      continue;

    time_t t = 0;
    if (parse_pacman_log_ts(line, &t) == 0)
      last = t;
  }
  fclose(fp);
  return last;
}

// Locale-independent parser for RSS RFC-2822 dates, e.g.:
// "Wed, 21 Oct 2026 13:58:42 +0000"
time_t parse_rfc2822_date(const char *s) {
  static const char *const months[12] = {"Jan", "Feb", "Mar", "Apr",
                                         "May", "Jun", "Jul", "Aug",
                                         "Sep", "Oct", "Nov", "Dec"};
  const char *comma = strchr(s, ',');
  if (comma)
    s = comma + 1;

  int d, y, H, M, S, tzh = 0, tzm = 0;
  char mon[4] = "", tzs = '+';
  int n = sscanf(s, " %d %3s %d %d:%d:%d %c%2d%2d", &d, mon, &y, &H, &M, &S,
                 &tzs, &tzh, &tzm);
  if (n < 6)
    return 0;

  int mi = -1;
  for (int i = 0; i < 12; i++) {
    if (strncmp(mon, months[i], 3) == 0) {
      mi = i;
      break;
    }
  }
  if (mi < 0)
    return 0;

  struct tm tm;
  memset(&tm, 0, sizeof(tm));
  tm.tm_year = y - 1900;
  tm.tm_mon = mi;
  tm.tm_mday = d;
  tm.tm_hour = H;
  tm.tm_min = M;
  tm.tm_sec = S;
  time_t t = timegm(&tm);
  if (t == (time_t)-1)
    return 0;
  long off = (long)tzh * 3600L + (long)tzm * 60L;
  return (tzs == '-') ? (t + off) : (t - off);
}

// Extracts text between `open_tag` and `close_tag` inside [start, end),
// stripping optional CDATA wrappers and decoding XML/numeric entities.
int extract_xml_tag(const char *start, const char *end, const char *open_tag,
                    const char *close_tag, char *out, size_t out_sz) {
  const char *a = strstr(start, open_tag);
  if (!a || a >= end)
    return -1;
  a += strlen(open_tag);
  const char *b = strstr(a, close_tag);
  if (!b || b > end)
    return -1;

  if (b - a >= 12 && strncmp(a, "<![CDATA[", 9) == 0 &&
      strncmp(b - 3, "]]>", 3) == 0) {
    a += 9;
    b -= 3;
  }

  size_t i = 0;
  while (a < b && i + 1 < out_sz) {
    if (*a == '&') {
      if (strncmp(a, "&amp;", 5) == 0) {
        out[i++] = '&';
        a += 5;
        continue;
      } else if (strncmp(a, "&lt;", 4) == 0) {
        out[i++] = '<';
        a += 4;
        continue;
      } else if (strncmp(a, "&gt;", 4) == 0) {
        out[i++] = '>';
        a += 4;
        continue;
      } else if (strncmp(a, "&quot;", 6) == 0) {
        out[i++] = '"';
        a += 6;
        continue;
      } else if (strncmp(a, "&apos;", 6) == 0) {
        out[i++] = '\'';
        a += 6;
        continue;
      } else if (a + 3 < b && a[1] == '#') {
        const char *semi = memchr(a + 2, ';', (size_t)(b - (a + 2)));
        if (semi && semi - a <= 10) {
          char *ep = NULL;
          unsigned long cp = 0;
          if (a[2] == 'x' || a[2] == 'X')
            cp = strtoul(a + 3, &ep, 16);
          else
            cp = strtoul(a + 2, &ep, 10);
          if (ep == semi) {
            if (cp >= 0x20 && cp <= 0x7E)
              out[i++] = (char)cp;
            else if (cp == 8211 || cp == 8212)
              out[i++] = '-';
            else if (cp == 8216 || cp == 8217)
              out[i++] = '\'';
            else if (cp == 8220 || cp == 8221)
              out[i++] = '"';
            else
              out[i++] = ' ';
            a = semi + 1;
            continue;
          }
        }
      }
    }
    out[i++] = *a++;
  }
  out[i] = '\0';
  return 0;
}

// Fetches the official Arch Linux News RSS feed and highlights any advisories
// published since the system's last pacman upgrade (or within the last 14 days
// if /var/log/pacman.log has no prior timestamp). Returns the count of fresh
// advisories found.
static size_t check_arch_news(CURL *curl) {
  time_t cutoff = last_pacman_upgrade_time();
  if (cutoff <= 0)
    cutoff = time(NULL) - 14 * 86400;

  struct mem_buf resp = {malloc(1), 0};
  if (!resp.data)
    return 0;
  resp.data[0] = '\0';

  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
  curl_easy_setopt(curl, CURLOPT_USERAGENT, "paczen-alpm/" UPGRADE_VERSION);
  curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 6L);
  curl_easy_setopt(curl, CURLOPT_URL, "https://archlinux.org/feeds/news/");
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&resp);

  if (curl_easy_perform(curl) != CURLE_OK) {
    free(resp.data);
    return 0; // Non-fatal if archlinux.org is unreachable
  }

  size_t fresh_news = 0;
  const char *p = resp.data;
  while ((p = strstr(p, "<item>")) != NULL) {
    const char *item_end = strstr(p, "</item>");
    if (!item_end)
      break;

    char title[256], link[256], pub[64];
    if (extract_xml_tag(p, item_end, "<title>", "</title>", title,
                        sizeof(title)) == 0 &&
        extract_xml_tag(p, item_end, "<link>", "</link>", link, sizeof(link)) ==
            0 &&
        extract_xml_tag(p, item_end, "<pubDate>", "</pubDate>", pub,
                        sizeof(pub)) == 0) {
      time_t pub_t = parse_rfc2822_date(pub);
      if (pub_t > cutoff) {
        if (fresh_news == 0) {
          printf(CLR_YELLOW
                 "\n[!] Arch Linux News since your last upgrade:\n" CLR_RESET);
        }
        printf("    - %s\n      %s\n", title, link);
        fresh_news++;
      }
    }
    p = item_end + 7;
  }

  if (fresh_news == 0) {
    printf(CLR_GREEN
           "[✓] Arch Linux News: no new advisories since last upgrade.\n"
           CLR_RESET);
  }
  free(resp.data);
  return fresh_news;
}

// Expands pacman's $repo / $arch placeholders in a Server URL template and
// registers the result as a mirror for `db`. Over-long URLs are skipped.
static void add_repo_server(alpm_db_t *db, const char *tmpl, const char *arch) {
  const char *repo = alpm_db_get_name(db);
  char url[1024];
  size_t o = 0;
  const char *s = tmpl;

  while (*s != '\0' && o + 1 < sizeof(url)) {
    const char *sub = NULL;
    if (strncmp(s, "$repo", 5) == 0)
      sub = repo;
    else if (strncmp(s, "$arch", 5) == 0)
      sub = arch;

    if (sub) {
      size_t n = strlen(sub);
      if (o + n >= sizeof(url))
        return;
      memcpy(url + o, sub, n);
      o += n;
      s += 5;
    } else {
      url[o++] = *s++;
    }
  }
  if (*s != '\0')
    return; // Truncated
  url[o] = '\0';
  alpm_db_add_server(db, url);
}

// Reads `Server = ...` lines from an Include'd mirrorlist (supporting glob
// patterns like `/etc/pacman.d/repos/*.conf`) into `db`.
static void add_servers_from_include(alpm_db_t *db, const char *pattern,
                                     const char *arch) {
  glob_t gl;
  if (glob(pattern, GLOB_NOCHECK, NULL, &gl) != 0)
    return;

  for (size_t gi = 0; gi < gl.gl_pathc; gi++) {
    FILE *fp = fopen(gl.gl_pathv[gi], "r");
    if (!fp)
      continue;

    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
      char *p = line;
      while (*p == ' ' || *p == '\t')
        p++;
      if (strncmp(p, "Server", 6) == 0 &&
          (p[6] == ' ' || p[6] == '\t' || p[6] == '=')) {
        char *v = conf_value(p);
        if (v)
          add_repo_server(db, v, arch);
      }
    }
    fclose(fp);
  }
  globfree(&gl);
}

static int conf_key_eq(const char *p, const char *key) {
  size_t k = strlen(key);
  return strncmp(p, key, k) == 0 &&
         (p[k] == ' ' || p[k] == '\t' || p[k] == '=');
}

// Dynamically parses /etc/pacman.conf to register all configured repositories
// into libalpm
static void register_pacman_repos(alpm_handle_t *handle) {
  FILE *fp = fopen("/etc/pacman.conf", "r");
  if (!fp) {
    // Fallback defaults if config unreadable
    const char *fallback[] = {"core", "extra", "multilib"};
    for (size_t i = 0; i < 3; i++)
      alpm_register_syncdb(handle, fallback[i], ALPM_SIG_USE_DEFAULT);
    return;
  }

  char line[512];
  alpm_db_t *cur_db = NULL; // Repo section currently being parsed

  // $arch for Server URLs; "Architecture = auto" resolves to uname -m
  struct utsname uts;
  char arch[sizeof(uts.machine)] = "x86_64";
  if (uname(&uts) == 0)
    snprintf(arch, sizeof(arch), "%s", uts.machine);

  while (fgets(line, sizeof(line), fp)) {
    // Trim leading whitespace
    char *p = line;
    while (*p == ' ' || *p == '\t')
      p++;

    // Look for section header [repository_name]
    if (*p == '[') {
      char *end = strchr(p, ']');
      if (end) {
        *end = '\0';
        char *repo_name = p + 1;
        cur_db = NULL;
        // Ignore the [options] block
        if (strcmp(repo_name, "options") != 0) {
          cur_db =
              alpm_register_syncdb(handle, repo_name, ALPM_SIG_USE_DEFAULT);
        }
      }
    } else if (cur_db && conf_key_eq(p, "Server")) {
      char *v = conf_value(p);
      if (v)
        add_repo_server(cur_db, v, arch);
    } else if (cur_db && conf_key_eq(p, "Include")) {
      char *v = conf_value(p);
      if (v)
        add_servers_from_include(cur_db, v, arch);
    } else if (conf_key_eq(p, "Architecture")) {
      // Only the first listed architecture is used for $arch expansion
      char *v = conf_value(p);
      if (v) {
        v[strcspn(v, " \t")] = '\0';
        if (strcmp(v, "auto") != 0)
          snprintf(arch, sizeof(arch), "%s", v);
      }
    } else if (conf_key_eq(p, "IgnorePkg") || conf_key_eq(p, "IgnoreGroup")) {
      // Register ignored packages/groups so telemetry matches pacman's behavior
      int is_group = conf_key_eq(p, "IgnoreGroup");
      char *eq = strchr(p, '=');
      if (eq) {
        char *tok = strtok(eq + 1, " \t\r\n");
        while (tok) {
          if (is_group)
            alpm_option_add_ignoregroup(handle, tok);
          else
            alpm_option_add_ignorepkg(handle, tok);
          tok = strtok(NULL, " \t\r\n");
        }
      }
    }
  }
  fclose(fp);
}

// Copies a system sync DB into the private dbpath if the private copy is
// missing or older, preserving mtime so libalpm's If-Modified-Since check
// skips re-downloading repos that haven't changed upstream.
static void seed_sync_db(const char *src, const char *dst) {
  struct stat ss, ds;
  if (stat(src, &ss) != 0)
    return;
  if (stat(dst, &ds) == 0 && ds.st_mtime >= ss.st_mtime)
    return;

  char part[PATH_MAX];
  if (snprintf(part, sizeof(part), "%s.paczen-tmp", dst) >= (int)sizeof(part))
    return;

  FILE *in = fopen(src, "rb");
  if (!in)
    return;
  FILE *out = fopen(part, "wb");
  if (!out) {
    fclose(in);
    return;
  }

  char buf[65536];
  size_t n;
  int ok = 1;
  while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
    if (fwrite(buf, 1, n, out) != n) {
      ok = 0;
      break;
    }
  }
  if (ferror(in))
    ok = 0;
  fclose(in);
  if (fclose(out) != 0)
    ok = 0;

  if (ok) {
    struct timespec times[2] = {ss.st_atim, ss.st_mtim};
    utimensat(AT_FDCWD, part, times, 0);
    if (rename(part, dst) == 0)
      return;
  }
  unlink(part);
}

// Prepares a private, user-owned dbpath (same trick as checkupdates):
//   ${TMPDIR:-/tmp}/paczen-db-<uid>/local -> /var/lib/pacman/local
//   ${TMPDIR:-/tmp}/paczen-db-<uid>/sync/  (seeded from /var/lib/pacman/sync)
// libalpm itself never checks the UID, so with a writable dbpath it can lock
// and refresh sync DBs without root while leaving the system DBs untouched.
// Returns 0 on success, -1 if the directory is unsafe or cannot be set up.
static int prepare_tmp_dbpath(char *out, size_t out_sz) {
  const char *tmp = getenv("TMPDIR");
  if (!tmp || tmp[0] != '/')
    tmp = "/tmp";

  uid_t uid = getuid();
  if (snprintf(out, out_sz, "%s/paczen-db-%u", tmp, (unsigned)uid) >=
      (int)out_sz)
    return -1;
  if (mkdir(out, 0700) != 0 && errno != EEXIST)
    return -1;

  // Refuse a pre-planted dir/symlink in a shared /tmp
  struct stat st;
  if (lstat(out, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != uid ||
      (st.st_mode & 077) != 0)
    return -1;

  char path[PATH_MAX], target[PATH_MAX];
  if (snprintf(path, sizeof(path), "%s/local", out) >= (int)sizeof(path))
    return -1;
  if (symlink("/var/lib/pacman/local", path) != 0 && errno != EEXIST)
    return -1;
  ssize_t tlen = readlink(path, target, sizeof(target) - 1);
  if (tlen < 0)
    return -1;
  target[tlen] = '\0';
  if (strcmp(target, "/var/lib/pacman/local") != 0)
    return -1;

  if (snprintf(path, sizeof(path), "%s/sync", out) >= (int)sizeof(path))
    return -1;
  if (mkdir(path, 0755) != 0 && errno != EEXIST)
    return -1;

  DIR *d = opendir("/var/lib/pacman/sync");
  if (d) {
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
      size_t len = strlen(ent->d_name);
      if (len < 4 || strcmp(ent->d_name + len - 3, ".db") != 0)
        continue;
      char src[PATH_MAX], dst[PATH_MAX];
      if (snprintf(src, sizeof(src), "/var/lib/pacman/sync/%s", ent->d_name) >=
              (int)sizeof(src) ||
          snprintf(dst, sizeof(dst), "%s/%s", path, ent->d_name) >=
              (int)sizeof(dst))
        continue;
      seed_sync_db(src, dst);
    }
    closedir(d);
  }
  return 0;
}

static int is_keyring_pkg(const char *name) {
  size_t len = strlen(name);
  return (len > 8 && strcmp(name + len - 8, "-keyring") == 0);
}

// Checks installed `*-keyring` packages against the system's sync DBs in
// /var/lib/pacman/sync and appends any that have a newer version available.
// Returns the number of outdated keyring packages found.
int detect_pending_keyrings(struct str_vec *out) {
  if (!out)
    return 0;
  alpm_errno_t err;
  alpm_handle_t *handle = alpm_initialize("/", "/var/lib/pacman", &err);
  if (!handle)
    return 0;
  register_pacman_repos(handle);
  alpm_db_t *localdb = alpm_get_localdb(handle);
  alpm_list_t *syncdbs = alpm_get_syncdbs(handle);

  int found = 0;
  for (alpm_list_t *i = alpm_db_get_pkgcache(localdb); i != NULL;
       i = alpm_list_next(i)) {
    alpm_pkg_t *lp = i->data;
    const char *name = alpm_pkg_get_name(lp);
    if (!is_keyring_pkg(name) || alpm_pkg_should_ignore(handle, lp))
      continue;
    for (alpm_list_t *j = syncdbs; j != NULL; j = alpm_list_next(j)) {
      alpm_pkg_t *sp = alpm_db_get_pkg(j->data, name);
      if (sp) {
        if (alpm_pkg_vercmp(alpm_pkg_get_version(sp), alpm_pkg_get_version(lp)) >
            0) {
          str_vec_add_unique(out, name);
          found++;
        }
        break;
      }
    }
  }
  alpm_release(handle);
  return found;
}

// In read-only check mode (`check_only == 1`), refreshes sync DBs into a
// private user-owned dbpath, compares repo + AUR versions, and checks Arch
// News. During a full upgrade (`check_only == 0`), avoids duplicating the
// sync DB download (and AUR RPC query when yay/paru is present) since step [1]
// immediately runs `-Syu`.
void run_alpm_telemetry(int check_only, int has_aur_helper,
                        struct str_vec *keyrings_out, size_t *fresh_news_out) {
  if (fresh_news_out)
    *fresh_news_out = 0;

  // Fast path for full upgrade when yay/paru will handle repo + AUR sync itself:
  // only check Arch Linux News before upgrading.
  if (!check_only && has_aur_helper) {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    CURL *curl = curl_easy_init();
    if (curl) {
      size_t fn = check_arch_news(curl);
      if (fresh_news_out)
        *fresh_news_out = fn;
      curl_easy_cleanup(curl);
    }
    curl_global_cleanup();
    return;
  }

  struct timespec t0, t1;
  clock_gettime(CLOCK_MONOTONIC, &t0);

  alpm_errno_t err;
  // Only download private sync DBs in `-c` check mode; full upgrade is about
  // to run `pacman -Syu` directly.
  char tmp_dbpath[PATH_MAX];
  int fresh =
      check_only && (prepare_tmp_dbpath(tmp_dbpath, sizeof(tmp_dbpath)) == 0);
  alpm_handle_t *handle =
      alpm_initialize("/", fresh ? tmp_dbpath : "/var/lib/pacman", &err);
  if (!handle && fresh) {
    fresh = 0;
    handle = alpm_initialize("/", "/var/lib/pacman", &err);
  }
  if (!handle) {
    fprintf(stderr, "Failed to initialize alpm: %s\n", alpm_strerror(err));
    return;
  }

  if (fresh) {
    // Display-only handle: skip DB signature checks, since root's
    // /etc/pacman.d/gnupg keyring isn't usable by an unprivileged gpgme.
    // The real `yay -Syu` (pacman as root) still verifies everything.
    alpm_option_set_default_siglevel(handle, 0);
    alpm_option_set_parallel_downloads(handle, 5);
  }

  // Auto-discover repositories from /etc/pacman.conf
  register_pacman_repos(handle);

  alpm_db_t *localdb = alpm_get_localdb(handle);
  alpm_list_t *syncdbs = alpm_get_syncdbs(handle);

  if (fresh) {
    printf(CLR_CYAN ":: Refreshing sync DBs into %s (no root needed)...\n"
                    CLR_RESET,
           tmp_dbpath);
    if (alpm_db_update(handle, syncdbs, 0) < 0) {
      fprintf(stderr,
              CLR_YELLOW ":: Warning: Could not refresh all sync DBs (%s); "
                         "using last downloaded copies.\n" CLR_RESET,
              alpm_strerror(alpm_errno(handle)));
    }
  }

  alpm_list_t *pkgcache = alpm_db_get_pkgcache(localdb);

  size_t total_pkgs = 0, foreign_count = 0, repo_updates = 0;
  off_t total_bytes = 0;

  size_t foreign_cap = 128;
  struct foreign_pkg *foreign =
      malloc(foreign_cap * sizeof(struct foreign_pkg));
  if (!foreign) {
    alpm_release(handle);
    return;
  }

  printf(CLR_CYAN
         ":: Auditing /var/lib/pacman via libalpm & AUR RPC v5...\n" CLR_RESET);

  for (alpm_list_t *i = pkgcache; i != NULL; i = alpm_list_next(i)) {
    alpm_pkg_t *local_pkg = i->data;
    const char *name = alpm_pkg_get_name(local_pkg);
    const char *local_ver = alpm_pkg_get_version(local_pkg);

    total_pkgs++;
    total_bytes += alpm_pkg_get_isize(local_pkg);

    // Check if the package exists in any configured official sync repository
    alpm_pkg_t *sync_pkg = NULL;
    for (alpm_list_t *j = syncdbs; j != NULL; j = alpm_list_next(j)) {
      sync_pkg = alpm_db_get_pkg(j->data, name);
      if (sync_pkg)
        break;
    }

    if (!sync_pkg) {
      // Not in any official repo -> foreign/AUR package
      if (foreign_count == foreign_cap) {
        size_t new_cap = foreign_cap * 2;
        struct foreign_pkg *tmp =
            realloc(foreign, new_cap * sizeof(struct foreign_pkg));
        if (!tmp) {
          free(foreign);
          alpm_release(handle);
          return;
        }
        foreign = tmp;
        foreign_cap = new_cap;
      }
      foreign[foreign_count].name = name;
      foreign[foreign_count].ver = local_ver;
      foreign[foreign_count].in_aur = 0;
      foreign[foreign_count].ignored =
          alpm_pkg_should_ignore(handle, local_pkg) ? 1 : 0;
      foreign[foreign_count].out_of_date = 0;
      foreign[foreign_count].orphaned = 0;
      foreign_count++;
    } else {
      const char *sync_ver = alpm_pkg_get_version(sync_pkg);
      if (alpm_pkg_vercmp(sync_ver, local_ver) > 0 &&
          !alpm_pkg_should_ignore(handle, local_pkg)) {
        if (is_keyring_pkg(name) && keyrings_out)
          str_vec_add_unique(keyrings_out, name);
        if (check_only) {
          if (repo_updates == 0) {
            printf(CLR_YELLOW "\n[!] Pending Repo Updates (%s):\n" CLR_RESET,
                   fresh ? "live sync DBs" : "cached in sync DBs");
          }
          printf("    %-28s %s -> " CLR_GREEN "%s" CLR_RESET "\n", name,
                 local_ver, sync_ver);
          repo_updates++;
        }
      }
    }
  }

  // Audit foreign packages against AUR RPC v5 and check Arch Linux News
  size_t aur_updates = 0;
  curl_global_init(CURL_GLOBAL_DEFAULT);
  CURL *curl = curl_easy_init();
  if (curl) {
    if (foreign_count > 0)
      aur_updates = audit_aur_packages(curl, foreign, foreign_count);
    size_t fn = check_arch_news(curl);
    if (fresh_news_out)
      *fresh_news_out = fn;
    curl_easy_cleanup(curl);
  }
  curl_global_cleanup();

  clock_gettime(CLOCK_MONOTONIC, &t1);
  double elapsed_ms = (double)(t1.tv_sec - t0.tv_sec) * 1000.0 +
                      (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
  double total_gib = (double)total_bytes / (1024.0 * 1024.0 * 1024.0);

  printf(CLR_CYAN "\n:: ALPM Telemetry Summary (%.1f ms):\n" CLR_RESET,
         elapsed_ms);
  printf("   Installed : %zu packages (%.2f GiB) | Foreign: %zu (%zu AUR "
         "updates)\n",
         total_pkgs, total_gib, foreign_count, aur_updates);
  if (check_only) {
    time_t last_up = last_pacman_upgrade_time();
    if (last_up > 0) {
      time_t now = time(NULL);
      long days = (now > last_up) ? (long)((now - last_up) / 86400) : 0;
      printf("   Last sync : %ld day(s) ago%s\n", days,
             days > 30 ? " (long gap — review Arch News before upgrading)"
                       : "");
    }
  }

  free(foreign);
  alpm_release(handle);
}

// ---- self-update from GitHub Releases ---------------------------------------

// Extracts and validates a clean version string (e.g. "3.5.0") from GitHub's
// `/releases/latest` JSON (`"tag_name": "v3.5.0"`), rejecting path traversal
// or shell metacharacters. Returns 0 on valid version, -1 otherwise.
int parse_github_release_tag(const char *json, char *ver_out, size_t ver_sz) {
  if (!ver_out || ver_sz == 0)
    return -1;
  ver_out[0] = '\0';
  if (!json)
    return -1;

  char raw[64] = "";
  if (extract_json_str(json, json + strlen(json), "tag_name", raw,
                       sizeof(raw)) != 0)
    return -1;

  const char *v = raw;
  if (*v == 'v' || *v == 'V')
    v++;
  size_t len = strlen(v);
  if (len == 0 || len >= 32 || len >= ver_sz || !isdigit((unsigned char)v[0]) ||
      strstr(v, "..") != NULL)
    return -1;

  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)v[i];
    if (!isalnum(c) && c != '.' && c != '-' && c != '_')
      return -1;
  }

  memcpy(ver_out, v, len + 1);
  return 0;
}

// Derives the installation PREFIX (e.g. "/usr/local" or "/home/user/.local")
// from `/proc/self/exe`. Defaults to "/usr/local".
int detect_self_prefix(const char *self_exe, char *prefix_out,
                       size_t prefix_sz) {
  if (!prefix_out || prefix_sz < 12)
    return -1;
  snprintf(prefix_out, prefix_sz, "/usr/local");
  if (!self_exe || self_exe[0] != '/')
    return 0;

  const char *slash = strrchr(self_exe, '/');
  if (!slash || slash == self_exe)
    return 0;

  size_t dir_len = (size_t)(slash - self_exe);
  if (dir_len >= 4 && strncmp(self_exe + dir_len - 4, "/bin", 4) == 0) {
    size_t plen = dir_len - 4;
    if (plen == 0) {
      snprintf(prefix_out, prefix_sz, "/usr");
      return 0;
    }
    if (plen < prefix_sz) {
      memcpy(prefix_out, self_exe, plen);
      prefix_out[plen] = '\0';
      return 0;
    }
  }
  return 0;
}

// Returns 1 if `paczen` (or legacy `arch-up`) is tracked in pacman's local DB.
int is_paczen_pacman_managed(void) {
  alpm_errno_t err;
  alpm_handle_t *handle = alpm_initialize("/", "/var/lib/pacman", &err);
  if (!handle)
    return 0;
  alpm_db_t *localdb = alpm_get_localdb(handle);
  int managed = (alpm_db_get_pkg(localdb, "paczen") != NULL ||
                 alpm_db_get_pkg(localdb, "arch-up") != NULL);
  alpm_release(handle);
  return managed;
}

static size_t file_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
  return fwrite(ptr, size, nmemb, (FILE *)userdata);
}

static int download_https_file(CURL *curl, const char *url, const char *dst) {
  FILE *fp = fopen(dst, "wb");
  if (!fp)
    return -1;
  curl_easy_reset(curl);
  curl_easy_setopt(curl, CURLOPT_URL, url);
  curl_easy_setopt(curl, CURLOPT_USERAGENT, "paczen-alpm/" UPGRADE_VERSION);
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
  curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 60L);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
  curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, file_write_cb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, fp);
  CURLcode res = curl_easy_perform(curl);
  if (fclose(fp) != 0 || res != CURLE_OK) {
    unlink(dst);
    return -1;
  }
  return 0;
}

static int run_cmd_in_dir(const char *dir, char *const argv[]) {
  fflush(NULL);
  struct sigaction sa_ign, old_int, old_quit;
  memset(&sa_ign, 0, sizeof(sa_ign));
  sa_ign.sa_handler = SIG_IGN;
  sigemptyset(&sa_ign.sa_mask);
  int have_int = (sigaction(SIGINT, &sa_ign, &old_int) == 0);
  int have_quit = (sigaction(SIGQUIT, &sa_ign, &old_quit) == 0);

  pid_t pid = fork();
  if (pid < 0) {
    if (have_int)
      sigaction(SIGINT, &old_int, NULL);
    if (have_quit)
      sigaction(SIGQUIT, &old_quit, NULL);
    return -1;
  }
  if (pid == 0) {
    if (have_int)
      sigaction(SIGINT, &old_int, NULL);
    if (have_quit)
      sigaction(SIGQUIT, &old_quit, NULL);
    if (chdir(dir) != 0)
      _exit(126);
    execvp(argv[0], argv);
    perror(argv[0]);
    _exit(127);
  }
  int status = 0;
  int wait_err = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      wait_err = 1;
      break;
    }
  }
  if (have_int)
    sigaction(SIGINT, &old_int, NULL);
  if (have_quit)
    sigaction(SIGQUIT, &old_quit, NULL);
  if (wait_err)
    return -1;
  if (WIFSIGNALED(status) &&
      (WTERMSIG(status) == SIGINT || WTERMSIG(status) == SIGTERM))
    return -2;
  if (WIFEXITED(status)) {
    if (WEXITSTATUS(status) == 0)
      return 0;
    if (WEXITSTATUS(status) == 128 + SIGINT ||
        WEXITSTATUS(status) == 128 + SIGTERM)
      return -2;
  }
  return -1;
}

static int write_verified_pkgbuild(const char *src_pkgbuild,
                                   const char *dst_pkgbuild, const char *ver,
                                   const char *sha256) {
  FILE *in = fopen(src_pkgbuild, "r");
  if (!in)
    return -1;
  FILE *out = fopen(dst_pkgbuild, "w");
  if (!out) {
    fclose(in);
    return -1;
  }
  char line[1024];
  int ok = 1;
  while (fgets(line, sizeof(line), in)) {
    if (strncmp(line, "pkgver=", 7) == 0) {
      if (fprintf(out, "pkgver=%s\n", ver) < 0)
        ok = 0;
    } else if (strncmp(line, "sha256sums=", 11) == 0) {
      if (fprintf(out, "sha256sums=('%s')\n", sha256) < 0)
        ok = 0;
    } else if (fputs(line, out) == EOF) {
      ok = 0;
    }
  }
  fclose(in);
  if (fclose(out) != 0)
    ok = 0;
  return ok ? 0 : -1;
}

// Checks GitHub Releases for a newer version of `paczen` and (unless
// `check_only`) builds and installs it automatically — via `makepkg -si` when
// pacman-managed, or `make install PREFIX=<prefix>` for source installs.
// Returns 1 if an update was found/applied, 0 if already up to date, -1 on
// error, or -2 if interrupted.
int self_update_paczen(const char *self_exe, int check_only, int explicit_cmd) {
  if (!check_only && geteuid() == 0) {
    if (explicit_cmd) {
      fprintf(stderr,
              CLR_RED ":: Error: Run --self-update as normal user, not root.\n"
                      CLR_RESET);
    }
    return -1;
  }

  curl_global_init(CURL_GLOBAL_DEFAULT);
  CURL *curl = curl_easy_init();
  if (!curl) {
    curl_global_cleanup();
    return explicit_cmd ? -1 : 0;
  }

  struct mem_buf resp = {malloc(1), 0};
  if (!resp.data) {
    curl_easy_cleanup(curl);
    curl_global_cleanup();
    return explicit_cmd ? -1 : 0;
  }
  resp.data[0] = '\0';

  curl_easy_setopt(curl, CURLOPT_URL,
                   "https://api.github.com/repos/johnpapa38/paczen/releases/latest");
  curl_easy_setopt(curl, CURLOPT_USERAGENT, "paczen-alpm/" UPGRADE_VERSION);
  curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 3L);
  curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, explicit_cmd ? 10L : 4L);
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 4L);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);

  CURLcode res = curl_easy_perform(curl);
  char latest_ver[32] = "";
  int tag_ok = (res == CURLE_OK &&
                parse_github_release_tag(resp.data, latest_ver,
                                         sizeof(latest_ver)) == 0);
  free(resp.data);

  if (!tag_ok) {
    curl_easy_cleanup(curl);
    curl_global_cleanup();
    if (explicit_cmd) {
      fprintf(stderr,
              CLR_RED ":: Error: Could not fetch latest paczen release from "
                      "GitHub.\n" CLR_RESET);
      return -1;
    }
    return 0;
  }

  if (alpm_pkg_vercmp(latest_ver, UPGRADE_VERSION) <= 0) {
    curl_easy_cleanup(curl);
    curl_global_cleanup();
    if (explicit_cmd) {
      printf(CLR_GREEN "[✓] paczen is already up to date (v%s).\n" CLR_RESET,
             UPGRADE_VERSION);
    }
    return 0;
  }

  if (check_only) {
    curl_easy_cleanup(curl);
    curl_global_cleanup();
    printf(CLR_YELLOW "[!] paczen self-update available: %s -> " CLR_GREEN
                      "%s" CLR_RESET CLR_YELLOW
                      " (run `up` or `paczen --self-update`).\n" CLR_RESET,
           UPGRADE_VERSION, latest_ver);
    return 1;
  }

  const char *tar_cmd = have_cmd("bsdtar") ? "bsdtar"
                                           : (have_cmd("tar") ? "tar" : NULL);
  if (!tar_cmd || !have_cmd("make") || (!have_cmd("cc") && !have_cmd("gcc"))) {
    curl_easy_cleanup(curl);
    curl_global_cleanup();
    printf(CLR_YELLOW "[!] paczen %s available, but build tools (make/cc/bsdtar)"
                      " are missing.\n" CLR_RESET,
           latest_ver);
    return explicit_cmd ? -1 : 0;
  }

  printf(CLR_CYAN "\n:: Self-updating paczen %s -> %s from GitHub...\n"
                  CLR_RESET,
         UPGRADE_VERSION, latest_ver);

  char tmp_tpl[] = "/tmp/paczen-selfup-XXXXXX";
  char *tmpdir = mkdtemp(tmp_tpl);
  if (!tmpdir) {
    curl_easy_cleanup(curl);
    curl_global_cleanup();
    return -1;
  }

  char tar_url[256], tar_path[PATH_MAX], src_dir[PATH_MAX], mk_path[PATH_MAX];
  snprintf(tar_url, sizeof(tar_url),
           "https://github.com/johnpapa38/paczen/archive/refs/tags/v%s.tar.gz",
           latest_ver);
  snprintf(tar_path, sizeof(tar_path), "%s/paczen-%s.tar.gz", tmpdir,
           latest_ver);
  snprintf(src_dir, sizeof(src_dir), "%s/paczen-%s", tmpdir, latest_ver);
  snprintf(mk_path, sizeof(mk_path), "%s/Makefile", src_dir);

  int dl_ok = (download_https_file(curl, tar_url, tar_path) == 0);
  curl_easy_cleanup(curl);
  curl_global_cleanup();

  int rc = -1;
  if (!dl_ok) {
    fprintf(stderr, CLR_RED ":: Error: Failed to download %s\n" CLR_RESET,
            tar_url);
    goto cleanup;
  }

  rc = run_cmd((char *const[]){(char *)tar_cmd, "-xzf", tar_path, "-C", tmpdir,
                               NULL});
  if (rc != 0 || access(mk_path, R_OK) != 0) {
    fprintf(stderr, CLR_RED ":: Error: Failed to extract release archive.\n"
                            CLR_RESET);
    if (rc != -2)
      rc = -1;
    goto cleanup;
  }

  if (is_paczen_pacman_managed() && have_cmd("makepkg") &&
      have_cmd("sha256sum")) {
    char sum_out[256] = "";
    int src_rc = -1;
    if (capture_cmd_output_timeout(
            (char *const[]){"sha256sum", tar_path, NULL}, sum_out,
            sizeof(sum_out), &src_rc, 10) > 64 &&
        src_rc == 0) {
      sum_out[64] = '\0';
      char src_pb[PATH_MAX], dst_pb[PATH_MAX];
      snprintf(src_pb, sizeof(src_pb), "%s/packaging/paczen/PKGBUILD", src_dir);
      snprintf(dst_pb, sizeof(dst_pb), "%s/PKGBUILD", tmpdir);
      if (write_verified_pkgbuild(src_pb, dst_pb, latest_ver, sum_out) == 0) {
        if (acquire_sudo() != 0) {
          rc = -1;
          goto cleanup;
        }
        rc = run_cmd_in_dir(
            tmpdir, (char *const[]){"makepkg", "-si", "--noconfirm", NULL});
        if (rc == 0) {
          printf(CLR_GREEN "[✓] Self-updated paczen %s -> %s (pacman package).\n"
                           CLR_RESET,
                 UPGRADE_VERSION, latest_ver);
        }
        goto cleanup;
      }
    }
  }

  rc = run_cmd((char *const[]){"make", "-C", src_dir, NULL});
  if (rc != 0) {
    fprintf(stderr, CLR_RED ":: Error: Failed to compile paczen %s.\n"
                            CLR_RESET,
            latest_ver);
    goto cleanup;
  }

  char prefix[PATH_MAX];
  detect_self_prefix(self_exe, prefix, sizeof(prefix));
  if (strcmp(prefix, "/usr") == 0)
    snprintf(prefix, sizeof(prefix), "/usr/local");

  char prefix_arg[PATH_MAX + 16];
  snprintf(prefix_arg, sizeof(prefix_arg), "PREFIX=%s", prefix);

  if (access(prefix, W_OK) == 0) {
    rc = run_cmd(
        (char *const[]){"make", "-C", src_dir, prefix_arg, "install", NULL});
  } else {
    if (acquire_sudo() != 0) {
      rc = -1;
      goto cleanup;
    }
    rc = run_cmd((char *const[]){"sudo", "make", "-C", src_dir, prefix_arg,
                                 "install", NULL});
  }

  if (rc == 0) {
    printf(CLR_GREEN "[✓] Self-updated paczen %s -> %s (%s/bin/paczen).\n"
                     CLR_RESET,
           UPGRADE_VERSION, latest_ver, prefix);
  }

cleanup:
  if (have_cmd("rm")) {
    char dummy[64];
    int rm_rc = 0;
    (void)capture_cmd_output_timeout(
        (char *const[]){"rm", "-rf", tmpdir, NULL}, dummy, sizeof(dummy),
        &rm_rc, 10);
  }
  return rc == 0 ? 1 : rc;
}
