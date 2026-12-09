#include "upgrade.h"

// Runs pacman's native local-database consistency audit (`pacman -Dkq`), which
// checks dependency satisfaction, package conflicts, required database files,
// and duplicate file ownership. Read-only and does not need root.
// Returns 0 on pass, -1 on problems/skip, -2 if interrupted.
int check_package_database(void) {
  if (!have_cmd("pacman")) {
    printf(CLR_YELLOW "[!] Package database check skipped: pacman not found.\n"
                      CLR_RESET);
    return -1;
  }

  if (access("/var/lib/pacman/db.lck", F_OK) == 0) {
    printf(CLR_YELLOW "[!] Package database check skipped: pacman database is "
                      "locked.\n" CLR_RESET);
    return -1;
  }

  char *const cmd[] = {"pacman", "-Dkq", NULL};
  int rc = run_cmd(cmd);
  if (rc == 0) {
    printf(CLR_GREEN "[✓] Local package database consistency check passed.\n"
                     CLR_RESET);
    return 0;
  } else if (rc == -2) {
    printf(CLR_YELLOW "[!] Package database check interrupted.\n" CLR_RESET);
    return -2;
  } else {
    printf(CLR_RED "[!] Package database check reported problems; review the "
                   "pacman output above.\n" CLR_RESET);
    return -1;
  }
}

static void count_dkms_lines(const char *buf, size_t *total_out,
                             size_t *broken_out) {
  size_t total = 0, broken = 0;
  const char *p = buf;
  while (*p != '\0') {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    if (len > 0) {
      total++;
      int ok = 0;
      for (size_t i = 0; i + 11 <= len; i++) {
        if (memcmp(p + i, ": installed", 11) == 0) {
          ok = 1;
          break;
        }
      }
      if (!ok)
        broken++;
    }
    if (!nl)
      break;
    p = nl + 1;
  }
  *total_out = total;
  *broken_out = broken;
}

// Audits registered DKMS kernel module builds (when `dkms` is installed) and,
// during full upgrades (`!check_only`), runs `dkms autoinstall` automatically
// if any module is unbuilt for an installed kernel.
// Returns 0 if healthy/unused, >0 broken module count, or -2 if interrupted.
int check_dkms_status(int check_only) {
  if (!have_cmd("dkms"))
    return 0;

  char buf[8192];
  int rc = -1;
  if (capture_cmd_output((char *const[]){"dkms", "status", NULL}, buf,
                         sizeof(buf), &rc) < 0)
    return 0;

  size_t total = 0, broken = 0;
  count_dkms_lines(buf, &total, &broken);
  if (total == 0 && rc == 0)
    return 0;

  if ((rc != 0 || broken > 0) && !check_only) {
    printf(CLR_YELLOW "[!] Incomplete DKMS module build(s) detected — running "
                      "dkms autoinstall...\n" CLR_RESET);
    int arc = (geteuid() == 0)
                  ? run_cmd((char *const[]){"dkms", "autoinstall", NULL})
                  : run_cmd((char *const[]){"sudo", "dkms", "autoinstall",
                                            NULL});
    if (arc == -2)
      return -2;
    if (arc == 0 &&
        capture_cmd_output((char *const[]){"dkms", "status", NULL}, buf,
                           sizeof(buf), &rc) >= 0) {
      count_dkms_lines(buf, &total, &broken);
    }
  }

  if (rc != 0 || broken > 0) {
    printf(CLR_YELLOW "[!] Incomplete or broken DKMS kernel module builds:\n"
                      CLR_RESET);
    print_indented_lines(buf);
    return (int)(broken > 0 ? broken : 1);
  } else {
    printf(CLR_GREEN "[✓] DKMS modules healthy (%zu installed).\n" CLR_RESET,
           total);
    return 0;
  }
}

// Packages with known CVEs for which a fixed version is already in the repos.
void check_arch_audit(void) {
  if (!have_cmd("arch-audit"))
    return;
  char buf[16384];
  int rc = -1;
  char *const cmd[] = {"arch-audit", "--upgradable", NULL};
  ssize_t n = capture_cmd_output(cmd, buf, sizeof(buf), &rc);
  if (n < 0 || (n == 0 && rc > 1)) {
    printf(CLR_YELLOW "[!] CVE audit failed (security tracker unreachable?).\n"
                      CLR_RESET);
    return;
  }
  if (n == 0 || buf[strspn(buf, " \t\r\n")] == '\0') {
    printf(CLR_GREEN "[✓] CVE audit: no vulnerable packages with a fix "
                     "available.\n" CLR_RESET);
    return;
  }
  printf(CLR_YELLOW "[!] Vulnerable packages with a fixed version "
                    "available:\n" CLR_RESET);
  print_capped_lines(buf, 12);
}

// Extracts unique package names from `checkrebuild` lines whose first column
// is `foreign` (e.g. "foreign\textremetuxracer" or "foreign  viber").
size_t parse_checkrebuild_foreign(const char *buf, struct str_vec *out) {
  if (!buf || !out)
    return 0;
  for (const char *p = buf; *p != '\0';) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    const char *end = p + len;
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r'))
      p++;
    if ((size_t)(end - p) > 7 && strncmp(p, "foreign", 7) == 0 &&
        (p[7] == ' ' || p[7] == '\t')) {
      const char *q = p + 7;
      while (q < end && (*q == ' ' || *q == '\t'))
        q++;
      char pkg[128];
      size_t pi = 0;
      while (q < end && *q != ' ' && *q != '\t' && *q != '\r' &&
             pi + 1 < sizeof(pkg)) {
        pkg[pi++] = *q++;
      }
      pkg[pi] = '\0';
      if (pkg[0] != '\0')
        str_vec_add_unique(out, pkg);
    }
    if (!nl)
      break;
    p = nl + 1;
  }
  return out->count;
}

// Extracts a semicolon-separated fingerprint of missing libraries reported by
// `checkrebuild -v` for `pkg` (under its `foreign` section). Returns 1 if any
// missing-library lines were found, 0 otherwise.
int parse_checkrebuild_missing_for_pkg(const char *vbuf, const char *pkg,
                                       char *out, size_t out_sz) {
  if (!out || out_sz == 0)
    return 0;
  out[0] = '\0';
  if (!vbuf || !pkg || pkg[0] == '\0')
    return 0;

  int in_target = 0;
  size_t pos = 0;

  for (const char *p = vbuf; *p != '\0';) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    while (len > 0 && p[len - 1] == '\r')
      len--;

    const char *s = p;
    const char *end = p + len;
    while (s < end && (*s == ' ' || *s == '\t'))
      s++;

    if (s < end) {
      size_t tlen = (size_t)(end - s);
      int is_ldd = (tlen >= 4 && strncmp(s, "ldd ", 4) == 0);
      int has_arrow = 0;
      for (const char *q = s; q + 3 < end; q++) {
        if (memcmp(q, " => ", 4) == 0) {
          has_arrow = 1;
          break;
        }
      }
      int has_not_found = 0;
      for (const char *q = s; q + 9 <= end; q++) {
        if (memcmp(q, "not found", 9) == 0) {
          has_not_found = 1;
          break;
        }
      }

      if (!is_ldd && !has_arrow && !has_not_found) {
        char col1[32] = "", col2[128] = "";
        size_t i1 = 0, i2 = 0;
        const char *q = s;
        while (q < end && *q != ' ' && *q != '\t' && i1 + 1 < sizeof(col1))
          col1[i1++] = *q++;
        col1[i1] = '\0';
        while (q < end && (*q == ' ' || *q == '\t'))
          q++;
        while (q < end && *q != ' ' && *q != '\t' && i2 + 1 < sizeof(col2))
          col2[i2++] = *q++;
        col2[i2] = '\0';
        in_target =
            (strcmp(col1, "foreign") == 0 && strcmp(col2, pkg) == 0);
      } else if (in_target && has_not_found) {
        char lib[160];
        const char *lib_end = end;
        for (const char *q = s; q + 3 < end; q++) {
          if (memcmp(q, " =>", 3) == 0) {
            lib_end = q;
            break;
          }
        }
        while (lib_end > s && (lib_end[-1] == ' ' || lib_end[-1] == '\t'))
          lib_end--;
        size_t llen = (size_t)(lib_end - s);
        if (llen >= sizeof(lib))
          llen = sizeof(lib) - 1;
        memcpy(lib, s, llen);
        lib[llen] = '\0';

        // Deduplicate against already appended libs
        int dup = 0;
        if (lib[0] != '\0') {
          const char *c = out;
          while (*c != '\0') {
            const char *semi = strchr(c, ';');
            size_t clen = semi ? (size_t)(semi - c) : strlen(c);
            if (clen == strlen(lib) && strncmp(c, lib, clen) == 0) {
              dup = 1;
              break;
            }
            if (!semi)
              break;
            c = semi + 1;
          }
        }
        if (lib[0] != '\0' && !dup) {
          int w = snprintf(out + pos, out_sz - pos, "%s%s", pos ? ";" : "", lib);
          if (w > 0 && pos + (size_t)w < out_sz)
            pos += (size_t)w;
        }
      }
    }

    if (!nl)
      break;
    p = nl + 1;
  }

  return pos > 0 ? 1 : 0;
}

struct rebuild_guard_entry {
  char pkg[128];
  char ver[128];
  char sig[512];
};

static int get_rebuild_state_path(char *out, size_t out_sz, int create_dirs) {
  const char *xdg = getenv("XDG_STATE_HOME");
  const char *home = getenv("HOME");
  char base[PATH_MAX];

  if (xdg && xdg[0] == '/') {
    if (snprintf(base, sizeof(base), "%s", xdg) >= (int)sizeof(base))
      return -1;
  } else if (home && home[0] == '/') {
    if (snprintf(base, sizeof(base), "%s/.local/state", home) >=
        (int)sizeof(base))
      return -1;
    if (create_dirs) {
      char local_dir[PATH_MAX];
      if (snprintf(local_dir, sizeof(local_dir), "%s/.local", home) <
          (int)sizeof(local_dir))
        mkdir(local_dir, 0755);
      mkdir(base, 0755);
    }
  } else {
    return -1;
  }

  char dir[PATH_MAX];
  if (snprintf(dir, sizeof(dir), "%s/upgrade", base) >= (int)sizeof(dir))
    return -1;
  if (create_dirs && mkdir(dir, 0755) != 0 && errno != EEXIST)
    return -1;
  if (snprintf(out, out_sz, "%s/unfixable-rebuilds", dir) >= (int)out_sz)
    return -1;
  return 0;
}

static size_t load_rebuild_guard(struct rebuild_guard_entry *entries,
                                 size_t max_entries) {
  char path[PATH_MAX];
  if (get_rebuild_state_path(path, sizeof(path), 0) != 0)
    return 0;
  FILE *fp = fopen(path, "r");
  if (!fp)
    return 0;

  size_t count = 0;
  char line[1024];
  while (count < max_entries && fgets(line, sizeof(line), fp)) {
    line[strcspn(line, "\r\n")] = '\0';
    char *t1 = strchr(line, '\t');
    char *t2 = t1 ? strchr(t1 + 1, '\t') : NULL;
    if (!t1 || !t2 || t1 == line || t2 == t1 + 1 || t2[1] == '\0')
      continue;
    *t1 = '\0';
    *t2 = '\0';
    snprintf(entries[count].pkg, sizeof(entries[0].pkg), "%.127s", line);
    snprintf(entries[count].ver, sizeof(entries[0].ver), "%.127s", t1 + 1);
    snprintf(entries[count].sig, sizeof(entries[0].sig), "%.511s", t2 + 1);
    count++;
  }
  fclose(fp);
  return count;
}

static void save_rebuild_guard(const struct rebuild_guard_entry *entries,
                               size_t count) {
  char path[PATH_MAX];
  if (get_rebuild_state_path(path, sizeof(path), count > 0) != 0)
    return;
  if (count == 0) {
    unlink(path);
    return;
  }
  char tmp[PATH_MAX];
  if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
    return;
  FILE *fp = fopen(tmp, "w");
  if (!fp)
    return;
  for (size_t i = 0; i < count; i++)
    fprintf(fp, "%s\t%s\t%s\n", entries[i].pkg, entries[i].ver, entries[i].sig);
  if (fclose(fp) == 0)
    rename(tmp, path);
  else
    unlink(tmp);
}

static void get_installed_pkg_ver(const char *pkg, char *ver_out,
                                  size_t ver_sz) {
  ver_out[0] = '\0';
  alpm_errno_t err;
  alpm_handle_t *handle = alpm_initialize("/", "/var/lib/pacman", &err);
  if (!handle)
    return;
  alpm_pkg_t *lp = alpm_db_get_pkg(alpm_get_localdb(handle), pkg);
  if (lp) {
    const char *v = alpm_pkg_get_version(lp);
    if (v)
      snprintf(ver_out, ver_sz, "%s", v);
  }
  alpm_release(handle);
}

// Collects non-foreign (official repo) lines from `checkrebuild` output so
// they are never silently hidden when foreign packages are handled separately.
static void parse_checkrebuild_nonforeign(const char *buf,
                                          struct str_vec *out) {
  for (const char *p = buf; *p != '\0';) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    const char *s = p;
    const char *end = p + len;
    while (s < end && (*s == ' ' || *s == '\t' || *s == '\r'))
      s++;
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r'))
      end--;
    if (s < end) {
      int is_foreign = ((size_t)(end - s) > 7 && strncmp(s, "foreign", 7) == 0 &&
                        (s[7] == ' ' || s[7] == '\t'));
      if (!is_foreign) {
        char line[256];
        size_t l = (size_t)(end - s);
        if (l >= sizeof(line))
          l = sizeof(line) - 1;
        memcpy(line, s, l);
        line[l] = '\0';
        str_vec_add_unique(out, line);
      }
    }
    if (!nl)
      break;
    p = nl + 1;
  }
}

static void print_nonforeign_rebuilds(const struct str_vec *nonforeign) {
  if (!nonforeign || nonforeign->count == 0)
    return;
  printf(CLR_YELLOW "[!] Official repo package(s) flagged by checkrebuild:\n"
                    CLR_RESET);
  for (size_t i = 0; i < nonforeign->count && i < 20; i++)
    printf("    %s\n", nonforeign->items[i]);
  if (nonforeign->count > 20)
    printf("    ... and %zu more\n", nonforeign->count - 20);
}

// AUR/foreign packages linked against libraries that were just bumped.
void check_rebuilds(const char *aur_helper, int check_only) {
  if (!have_cmd("checkrebuild"))
    return;
  char buf[8192];
  int rc = -1;
  char *const cmd[] = {"checkrebuild", NULL};
  ssize_t n = capture_cmd_output_timeout(cmd, buf, sizeof(buf), &rc, 60);
  if (n < 0 || (n == 0 && rc != 0)) {
    printf(CLR_YELLOW "[!] Library rebuild check failed or timed out "
                      "(checkrebuild rc=%d).\n" CLR_RESET,
           rc);
    return;
  }
  if (buf[strspn(buf, " \t\r\n")] == '\0') {
    if (!check_only)
      save_rebuild_guard(NULL, 0);
    printf(CLR_GREEN "[✓] No packages need a rebuild after library "
                     "updates.\n" CLR_RESET);
    return;
  }

  struct str_vec foreign_pkgs = {NULL, 0, 0};
  struct str_vec nonforeign = {NULL, 0, 0};
  parse_checkrebuild_foreign(buf, &foreign_pkgs);
  parse_checkrebuild_nonforeign(buf, &nonforeign);

  if (check_only || !aur_helper || foreign_pkgs.count == 0) {
    printf(CLR_YELLOW "[!] Packages needing a rebuild (linked against replaced "
                      "libraries):\n" CLR_RESET);
    print_capped_lines(buf, 20);
    str_vec_free(&foreign_pkgs);
    str_vec_free(&nonforeign);
    return;
  }

  const size_t vbuf_sz = 65536;
  char *vbuf = calloc(1, vbuf_sz);
  int vrc = -1;
  if (vbuf)
    capture_cmd_output_timeout((char *const[]){"checkrebuild", "-v", NULL}, vbuf,
                               vbuf_sz, &vrc, 60);

  struct rebuild_guard_entry guard[64];
  size_t guard_count = load_rebuild_guard(guard, 64);

  // Prune entries no longer flagged by checkrebuild
  struct rebuild_guard_entry next_guard[64];
  size_t next_count = 0;

  size_t to_rebuild = 0, skipped = 0;
  for (size_t i = 0; i < foreign_pkgs.count; i++) {
    const char *pkg = foreign_pkgs.items[i];
    char cur_ver[128], sig[512];
    get_installed_pkg_ver(pkg, cur_ver, sizeof(cur_ver));
    int has_sig =
        vbuf ? parse_checkrebuild_missing_for_pkg(vbuf, pkg, sig, sizeof(sig))
             : 0;

    int skip = 0;
    if (cur_ver[0] != '\0' && has_sig) {
      for (size_t g = 0; g < guard_count; g++) {
        if (strcmp(guard[g].pkg, pkg) == 0 &&
            strcmp(guard[g].ver, cur_ver) == 0 &&
            strcmp(guard[g].sig, sig) == 0) {
          skip = 1;
          break;
        }
      }
    }
    if (skip) {
      if (skipped == 0) {
        printf(CLR_YELLOW
               "[!] Skipping previously unfixable rebuild(s) "
               "(broken PKGBUILD depends or prebuilt binary):\n" CLR_RESET);
      }
      printf("    - %s (%s): missing %s\n", pkg, cur_ver, sig);
      if (next_count < 64) {
        snprintf(next_guard[next_count].pkg, sizeof(next_guard[0].pkg),
                 "%.127s", pkg);
        snprintf(next_guard[next_count].ver, sizeof(next_guard[0].ver),
                 "%.127s", cur_ver);
        snprintf(next_guard[next_count].sig, sizeof(next_guard[0].sig),
                 "%.511s", sig);
        next_count++;
      }
      skipped++;
    } else {
      to_rebuild++;
    }
  }
  free(vbuf);

  if (to_rebuild == 0) {
    print_nonforeign_rebuilds(&nonforeign);
    save_rebuild_guard(next_guard, next_count);
    str_vec_free(&foreign_pkgs);
    str_vec_free(&nonforeign);
    return;
  }

  printf(CLR_YELLOW "[!] %zu AUR package(s) need a rebuild — rebuilding "
                    "automatically...\n" CLR_RESET,
         to_rebuild);
  size_t failed = 0;
  struct str_vec rebuilt_ok = {NULL, 0, 0};
  for (size_t i = 0; i < foreign_pkgs.count; i++) {
    char *pkg = foreign_pkgs.items[i];
    int already_skipped = 0;
    for (size_t g = 0; g < next_count; g++) {
      if (strcmp(next_guard[g].pkg, pkg) == 0) {
        already_skipped = 1;
        break;
      }
    }
    if (already_skipped)
      continue;

    printf(CLR_CYAN ":: Rebuilding '%s'...\n" CLR_RESET, pkg);
    char *const rcmd[] = {(char *)aur_helper, "-S", "--noconfirm",
                          "--rebuild", pkg, NULL};
    int rrc = run_cmd(rcmd);
    if (rrc == 0) {
      str_vec_add_unique(&rebuilt_ok, pkg);
      continue;
    }
    if (rrc == -2) {
      str_vec_free(&rebuilt_ok);
      str_vec_free(&foreign_pkgs);
      str_vec_free(&nonforeign);
      return;
    }

    failed++;
    printf(CLR_YELLOW "[!] '%s' failed to rebuild — inspect or remove "
                      "manually with `%s -Rns %s`.\n" CLR_RESET,
           pkg, aur_helper, pkg);
  }

  if (rebuilt_ok.count > 0) {
    char *after_vbuf = calloc(1, vbuf_sz);
    int avrc = -1;
    ssize_t avn =
        after_vbuf
            ? capture_cmd_output_timeout(
                  (char *const[]){"checkrebuild", "-v", NULL}, after_vbuf,
                  vbuf_sz, &avrc, 60)
            : -1;
    size_t still_broken = 0;
    for (size_t i = 0; i < rebuilt_ok.count; i++) {
      const char *pkg = rebuilt_ok.items[i];
      char cur_ver[128], sig[512];
      get_installed_pkg_ver(pkg, cur_ver, sizeof(cur_ver));
      if (avn > 0 &&
          parse_checkrebuild_missing_for_pkg(after_vbuf, pkg, sig,
                                             sizeof(sig)) &&
          cur_ver[0] != '\0') {
        still_broken++;
        if (next_count < 64) {
          snprintf(next_guard[next_count].pkg, sizeof(next_guard[0].pkg),
                   "%.127s", pkg);
          snprintf(next_guard[next_count].ver, sizeof(next_guard[0].ver),
                   "%.127s", cur_ver);
          snprintf(next_guard[next_count].sig, sizeof(next_guard[0].sig),
                   "%.511s", sig);
          next_count++;
        }
      }
    }
    if (still_broken > 0) {
      printf(CLR_YELLOW
             "[!] Still flagged after rebuilding (likely missing runtime "
             "depends in PKGBUILD or prebuilt binary — skipping future "
             "rebuilds until fixed):\n" CLR_RESET);
      print_capped_lines(after_vbuf, 20);
    } else if (failed == 0 && skipped == 0 && nonforeign.count == 0) {
      printf(CLR_GREEN "[✓] Rebuilt all flagged AUR package(s).\n" CLR_RESET);
    }
    free(after_vbuf);
  }
  if (failed > 0) {
    printf(CLR_YELLOW "[!] %zu AUR package(s) still need manual rebuild or "
                      "removal.\n" CLR_RESET,
           failed);
  }
  print_nonforeign_rebuilds(&nonforeign);

  save_rebuild_guard(next_guard, next_count);
  str_vec_free(&rebuilt_ok);
  str_vec_free(&foreign_pkgs);
  str_vec_free(&nonforeign);
}

// Counts devices in `fwupdmgr get-updates --json` that have a non-empty
// `"Releases": [ { ... } ]` array (ignoring `"Releases": []` and strings).
int count_fwupd_pending_json(const char *json) {
  if (!json)
    return 0;
  int count = 0;
  int in_str = 0;
  for (const char *p = json; *p != '\0'; p++) {
    if (in_str) {
      if (*p == '\\' && p[1] != '\0')
        p++;
      else if (*p == '"')
        in_str = 0;
      continue;
    }
    if (*p == '"') {
      if (strncmp(p, "\"Releases\"", 10) == 0) {
        const char *q = p + 10;
        while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')
          q++;
        if (*q == ':') {
          q++;
          while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')
            q++;
          if (*q == '[') {
            q++;
            while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')
              q++;
            if (*q == '{')
              count++;
          }
          p = q;
          continue;
        }
      }
      in_str = 1;
    }
  }
  return count;
}

// Checks cached LVFS metadata (if fwupd is installed) for pending device
// firmware updates without blocking on network downloads. Returns pending count.
int check_firmware_updates(void) {
  if (!have_cmd("fwupdmgr"))
    return 0;

  const size_t cap = 131072;
  char *buf = malloc(cap);
  if (!buf)
    return 0;
  int rc = -1;
  char *const cmd[] = {"fwupdmgr", "get-updates", "--json", NULL};
  ssize_t n = capture_cmd_output_timeout(cmd, buf, cap, &rc, 15);
  if (n < 0) {
    free(buf);
    return 0;
  }

  // fwupdmgr exits with code 2 when no updates are available.
  const char *obj = strchr(buf, '{');
  if (!obj) {
    if (rc == 2) {
      printf(CLR_GREEN "[✓] Firmware: no pending LVFS device updates.\n"
                       CLR_RESET);
    }
    free(buf);
    return 0;
  }

  int count = count_fwupd_pending_json(obj);
  free(buf);

  if (count > 0) {
    printf(CLR_YELLOW "[!] Firmware: %d device(s) have LVFS updates available "
                      "(run `up --firmware` or `fwupdmgr update`).\n" CLR_RESET,
           count);
  } else {
    printf(CLR_GREEN "[✓] Firmware: no pending LVFS device updates.\n"
                     CLR_RESET);
  }
  return count;
}

// Opt-in LVFS firmware refresh & update (`--firmware`). Refuses to flash
// firmware while discharging on battery power. Returns 1 if updates applied,
// 0 otherwise, or -2 if interrupted.
int apply_firmware_updates(void) {
  if (!have_cmd("fwupdmgr")) {
    printf(CLR_YELLOW "[!] Firmware update skipped: fwupdmgr not installed.\n"
                      CLR_RESET);
    return 0;
  }
  if (!is_on_ac_power()) {
    printf(CLR_YELLOW "[!] Firmware update skipped: system is running on "
                      "battery power (plug in AC first).\n" CLR_RESET);
    return 0;
  }

  printf(CLR_CYAN ":: Refreshing LVFS firmware metadata...\n" CLR_RESET);
  char *const ref_cmd[] = {"sudo", "fwupdmgr", "refresh", "--force", NULL};
  int rrc = run_cmd(ref_cmd);
  if (rrc == -2)
    return -2;

  int pending = check_firmware_updates();
  if (pending <= 0)
    return 0;

  printf(CLR_CYAN ":: Applying %d pending LVFS firmware update(s)...\n"
                  CLR_RESET,
         pending);
  char *const up_cmd[] = {"sudo", "fwupdmgr", "update", "--no-reboot-check",
                          "-y",   NULL};
  int urc = run_cmd(up_cmd);
  if (urc == -2)
    return -2;
  if (urc == 0) {
    printf(CLR_GREEN "[✓] Firmware update staged/applied (reboot may be "
                     "required to finalize).\n" CLR_RESET);
    return 1;
  }
  printf(CLR_YELLOW "[!] fwupdmgr update exited with warnings (review output "
                    "above).\n" CLR_RESET);
  return 0;
}

// Previews pending Flatpak system and user updates in check mode.
void check_flatpak_updates(void) {
  if (!have_cmd("flatpak"))
    return;

  char list_buf[16384];
  int list_rc = -1;
  char *const list_cmd[] = {"flatpak", "list", "--columns=application", NULL};
  if (capture_cmd_output_timeout(list_cmd, list_buf, sizeof(list_buf), &list_rc,
                                 15) <= 0 ||
      list_buf[strspn(list_buf, " \t\r\n")] == '\0') {
    return; // No Flatpak apps or runtimes installed
  }

  char sys_buf[16384], usr_buf[16384];
  int sys_rc = -1, usr_rc = -1;
  char *const sys_cmd[] = {"flatpak", "remote-ls", "--updates", "--system",
                           "--columns=application,version,branch", NULL};
  char *const usr_cmd[] = {"flatpak", "remote-ls", "--updates", "--user",
                           "--columns=application,version,branch", NULL};
  ssize_t sn =
      capture_cmd_output_timeout(sys_cmd, sys_buf, sizeof(sys_buf), &sys_rc, 20);
  ssize_t un =
      capture_cmd_output_timeout(usr_cmd, usr_buf, sizeof(usr_buf), &usr_rc, 20);

  if ((sn < 0 || sys_rc != 0) && (un < 0 || usr_rc != 0)) {
    printf(CLR_YELLOW "[!] Flatpak: could not check remotes for updates "
                      "(offline or remote error).\n" CLR_RESET);
    return;
  }

  int has_sys =
      (sn > 0 && sys_rc == 0 && sys_buf[strspn(sys_buf, " \t\r\n")] != '\0');
  int has_usr =
      (un > 0 && usr_rc == 0 && usr_buf[strspn(usr_buf, " \t\r\n")] != '\0');
  if (!has_sys && !has_usr) {
    printf(CLR_GREEN "[✓] Flatpak: all apps & runtimes up to date.\n"
                     CLR_RESET);
    return;
  }

  printf(CLR_YELLOW "[!] Pending Flatpak Updates:\n" CLR_RESET);
  if (has_sys)
    print_capped_lines(sys_buf, 15);
  if (has_usr)
    print_capped_lines(usr_buf, 15);
}

// Previews pending Snap package updates in check mode.
void check_snap_updates(void) {
  if (!have_cmd("snap"))
    return;

  char buf[16384];
  int rc = -1;
  char *const cmd[] = {"snap", "refresh", "--list", NULL};
  ssize_t n = capture_cmd_output(cmd, buf, sizeof(buf), &rc);
  if (n < 0 || rc != 0)
    return;

  size_t non_empty_lines = 0;
  for (const char *p = buf; *p != '\0';) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    if (len > 0 && strspn(p, " \t\r") < len)
      non_empty_lines++;
    if (!nl)
      break;
    p = nl + 1;
  }

  if (non_empty_lines < 2) {
    printf(CLR_GREEN "[✓] Snap: all packages up to date.\n" CLR_RESET);
    return;
  }

  printf(CLR_YELLOW "[!] Pending Snap Updates:\n" CLR_RESET);
  print_capped_lines(buf, 15);
}

// Returns 1 if UKI filename `fname` (ending in `.efi`) specifically matches
// `kver` or `pkgbase` without false-matching e.g. `arch-linux-lts.efi` for
// `pkgbase = "linux"`.
int uki_name_matches_kernel(const char *fname, const char *pkgbase,
                            const char *kver) {
  size_t len = strlen(fname);
  if (len <= 4 || strcmp(fname + len - 4, ".efi") != 0)
    return 0;

  if (kver && kver[0] != '\0' && strstr(fname, kver) != NULL)
    return 1;

  if (!pkgbase || pkgbase[0] == '\0')
    return 0;

  size_t plen = strlen(pkgbase);
  const char *p = fname;
  while ((p = strstr(p, pkgbase)) != NULL) {
    int left_ok = (p == fname || p[-1] == '-' || p[-1] == '_');
    const char *after = p + plen;
    int right_ok =
        (strcmp(after, ".efi") == 0 ||
         strcmp(after, "-fallback.efi") == 0 ||
         strcmp(after, "_fallback.efi") == 0 ||
         ((after[0] == '-' || after[0] == '_') &&
          isdigit((unsigned char)after[1])));
    if (left_ok && right_ok)
      return 1;
    p += 1;
  }
  return 0;
}

static int dir_has_uki_for_kernel(const char *esp_dir, const char *pkgbase,
                                  const char *kver, int *saw_eacces) {
  char uki_dir[PATH_MAX];
  if (snprintf(uki_dir, sizeof(uki_dir), "%s/EFI/Linux", esp_dir) >=
      (int)sizeof(uki_dir))
    return 0;
  DIR *d = opendir(uki_dir);
  if (!d) {
    if (errno == EACCES && saw_eacces)
      *saw_eacces = 1;
    return 0;
  }

  int found = 0;
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    if (!uki_name_matches_kernel(ent->d_name, pkgbase, kver))
      continue;
    char p[PATH_MAX];
    struct stat st;
    if (snprintf(p, sizeof(p), "%s/%s", uki_dir, ent->d_name) < (int)sizeof(p) &&
        stat(p, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
      found = 1;
      break;
    }
  }
  closedir(d);
  return found;
}

static int file_nonempty(const char *path) {
  struct stat st;
  return (stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0);
}

static void check_bls_type1_images(const char *esp_dir, const char *machine_id,
                                   const char *kver, int *has_vmlinuz,
                                   int *has_initramfs, int *saw_eacces) {
  if (!machine_id || machine_id[0] == '\0')
    return;
  char dir[PATH_MAX];
  if (snprintf(dir, sizeof(dir), "%s/%s/%s", esp_dir, machine_id, kver) >=
      (int)sizeof(dir))
    return;
  DIR *d = opendir(dir);
  if (!d) {
    if (errno == EACCES && saw_eacces)
      *saw_eacces = 1;
    return;
  }
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    if (ent->d_name[0] == '.')
      continue;
    char p[PATH_MAX];
    if (snprintf(p, sizeof(p), "%s/%s", dir, ent->d_name) >= (int)sizeof(p) ||
        !file_nonempty(p))
      continue;
    if (strcmp(ent->d_name, "linux") == 0 ||
        strncmp(ent->d_name, "vmlinuz", 7) == 0)
      *has_vmlinuz = 1;
    else if (strncmp(ent->d_name, "initrd", 6) == 0 ||
             strncmp(ent->d_name, "initramfs", 9) == 0)
      *has_initramfs = 1;
  }
  closedir(d);
}

static void check_esp_boot_images(const char *pkgbase, const char *kver,
                                  int *has_vmlinuz, int *has_initramfs,
                                  int *has_uki, int *saw_eacces) {
  static const char *const esps[3] = {"/boot", "/efi", "/boot/efi"};
  *has_vmlinuz = 0;
  *has_initramfs = 0;
  *has_uki = 0;
  *saw_eacces = 0;

  char machine_id[64] = "";
  read_small_file("/etc/machine-id", machine_id, sizeof(machine_id));

  for (int i = 0; i < 3; i++) {
    struct stat est;
    if (stat(esps[i], &est) != 0)
      continue;
    if (access(esps[i], R_OK | X_OK) != 0 && errno == EACCES) {
      *saw_eacces = 1;
      continue;
    }

    char p[PATH_MAX];
    if (snprintf(p, sizeof(p), "%s/vmlinuz-%s", esps[i], pkgbase) <
            (int)sizeof(p) &&
        file_nonempty(p)) {
      *has_vmlinuz = 1;
    }
    if ((snprintf(p, sizeof(p), "%s/initramfs-%s.img", esps[i], pkgbase) <
             (int)sizeof(p) &&
         file_nonempty(p)) ||
        (snprintf(p, sizeof(p), "%s/initramfs-%s.img", esps[i], kver) <
             (int)sizeof(p) &&
         file_nonempty(p)) ||
        (snprintf(p, sizeof(p), "%s/booster-%s.img", esps[i], pkgbase) <
             (int)sizeof(p) &&
         file_nonempty(p))) {
      *has_initramfs = 1;
    }
    check_bls_type1_images(esps[i], machine_id, kver, has_vmlinuz,
                           has_initramfs, saw_eacces);
    if (dir_has_uki_for_kernel(esps[i], pkgbase, kver, saw_eacces))
      *has_uki = 1;
  }
}

static const char *initramfs_regen_hint(void) {
  if (have_cmd("reinstall-kernels"))
    return "sudo reinstall-kernels";
  if (have_cmd("dracut-rebuild"))
    return "sudo dracut-rebuild";
  if (have_cmd("mkinitcpio"))
    return "sudo mkinitcpio -P";
  if (have_cmd("dracut"))
    return "sudo dracut --regenerate-all --force";
  if (have_cmd("booster"))
    return "sudo /usr/lib/booster/regenerate_images";
  return "your initramfs generator";
}

// Verifies that installed kernels under /usr/lib/modules/* have intact
// modules.dep.bin and (when /boot or ESP is readable) non-empty initramfs or
// UKI boot images so a failed mkinitcpio/dracut/booster hook is caught (and
// regenerated when `!check_only`) before rebooting.
// Returns 0 if healthy, >0 problem count, or -2 if interrupted.
int check_boot_integrity(int check_only) {
  DIR *md = opendir("/usr/lib/modules");
  if (!md)
    return 0;

  int checked = 0, problems = 0, repaired_initramfs = 0;
  struct dirent *ent;

  while ((ent = readdir(md)) != NULL) {
    if (ent->d_name[0] == '.')
      continue;
    char kdir[PATH_MAX];
    if (snprintf(kdir, sizeof(kdir), "/usr/lib/modules/%s", ent->d_name) >=
        (int)sizeof(kdir))
      continue;
    struct stat kst;
    if (stat(kdir, &kst) != 0 || !S_ISDIR(kst.st_mode))
      continue;

    char pkgbase_path[PATH_MAX], pkgbase[64] = "";
    snprintf(pkgbase_path, sizeof(pkgbase_path), "/usr/lib/modules/%.255s/pkgbase",
             ent->d_name);
    if (read_small_file(pkgbase_path, pkgbase, sizeof(pkgbase)) != 0)
      continue; // Not a pacman-managed kernel tree (e.g. empty leftover dir)

    checked++;
    char dep_path[PATH_MAX];
    struct stat dst;
    snprintf(dep_path, sizeof(dep_path), "/usr/lib/modules/%.255s/modules.dep.bin",
             ent->d_name);
    if (stat(dep_path, &dst) != 0 || dst.st_size <= 0) {
      if (!check_only && have_cmd("depmod")) {
        printf(CLR_YELLOW "[!] Boot integrity (%s, %s): missing modules.dep.bin "
                          "— running depmod...\n" CLR_RESET,
               ent->d_name, pkgbase);
        int drc = (geteuid() == 0)
                      ? run_cmd((char *const[]){"depmod", ent->d_name, NULL})
                      : run_cmd((char *const[]){"sudo", "depmod", ent->d_name,
                                                NULL});
        if (drc == -2) {
          closedir(md);
          return -2;
        }
      }
      if (stat(dep_path, &dst) != 0 || dst.st_size <= 0) {
        printf(CLR_RED "[!] Boot integrity (%s, %s): missing/empty "
                       "modules.dep.bin — run `sudo depmod %s`!\n" CLR_RESET,
               ent->d_name, pkgbase, ent->d_name);
        problems++;
        continue;
      }
    }

    int saw_eacces = 0;
    int has_vmlinuz = 0, has_initramfs = 0, has_uki = 0;
    check_esp_boot_images(pkgbase, ent->d_name, &has_vmlinuz, &has_initramfs,
                          &has_uki, &saw_eacces);

    if (!has_initramfs && !has_uki && !saw_eacces && !check_only &&
        !repaired_initramfs) {
      int rrc = -1;
      if (have_cmd("reinstall-kernels")) {
        printf(CLR_YELLOW "[!] Boot integrity (%s, %s): missing boot image — "
                          "running reinstall-kernels...\n" CLR_RESET,
               ent->d_name, pkgbase);
        rrc = (geteuid() == 0)
                  ? run_cmd((char *const[]){"reinstall-kernels", NULL})
                  : run_cmd((char *const[]){"sudo", "reinstall-kernels", NULL});
      } else if (have_cmd("dracut-rebuild")) {
        printf(CLR_YELLOW "[!] Boot integrity (%s, %s): missing boot image — "
                          "running dracut-rebuild...\n" CLR_RESET,
               ent->d_name, pkgbase);
        rrc = (geteuid() == 0)
                  ? run_cmd((char *const[]){"dracut-rebuild", NULL})
                  : run_cmd((char *const[]){"sudo", "dracut-rebuild", NULL});
      } else if (have_cmd("mkinitcpio")) {
        printf(CLR_YELLOW "[!] Boot integrity (%s, %s): missing boot image — "
                          "running mkinitcpio -P...\n" CLR_RESET,
               ent->d_name, pkgbase);
        rrc = (geteuid() == 0)
                  ? run_cmd((char *const[]){"mkinitcpio", "-P", NULL})
                  : run_cmd((char *const[]){"sudo", "mkinitcpio", "-P", NULL});
      } else if (have_cmd("dracut")) {
        printf(CLR_YELLOW "[!] Boot integrity (%s, %s): missing boot image — "
                          "running dracut --regenerate-all...\n" CLR_RESET,
               ent->d_name, pkgbase);
        rrc = (geteuid() == 0)
                  ? run_cmd((char *const[]){"dracut", "--regenerate-all",
                                            "--force", NULL})
                  : run_cmd((char *const[]){"sudo", "dracut",
                                            "--regenerate-all", "--force",
                                            NULL});
      } else if (access("/usr/lib/booster/regenerate_images", X_OK) == 0) {
        printf(CLR_YELLOW "[!] Boot integrity (%s, %s): missing boot image — "
                          "running booster regenerate_images...\n" CLR_RESET,
               ent->d_name, pkgbase);
        rrc = (geteuid() == 0)
                  ? run_cmd((char *const[]){"/usr/lib/booster/regenerate_images",
                                            NULL})
                  : run_cmd((char *const[]){"sudo",
                                            "/usr/lib/booster/regenerate_images",
                                            NULL});
      }
      if (rrc == -2) {
        closedir(md);
        return -2;
      }
      repaired_initramfs = 1;
      check_esp_boot_images(pkgbase, ent->d_name, &has_vmlinuz, &has_initramfs,
                            &has_uki, &saw_eacces);
    }

    if (has_vmlinuz && !has_initramfs && !has_uki) {
      printf(CLR_RED "[!] Boot integrity (%s, %s): kernel present without "
                     "initramfs/UKI — run `%s` before rebooting!\n" CLR_RESET,
             ent->d_name, pkgbase, initramfs_regen_hint());
      problems++;
    } else if (!has_vmlinuz && !has_initramfs && !has_uki && !saw_eacces) {
      printf(CLR_RED "[!] Boot integrity (%s, %s): no kernel/initramfs/UKI "
                     "found in /boot or ESP — run `%s` or reinstall %s before "
                     "rebooting!\n" CLR_RESET,
             ent->d_name, pkgbase, initramfs_regen_hint(), pkgbase);
      problems++;
    } else if (has_initramfs || has_uki) {
      printf(CLR_GREEN "[✓] Boot integrity (%s, %s): modules.dep.bin & %s "
                       "verified.\n" CLR_RESET,
             ent->d_name, pkgbase, has_uki ? "UKI" : "initramfs");
    } else if (saw_eacces) {
      printf(CLR_GREEN "[✓] Kernel modules intact (%s, %s).\n" CLR_RESET,
             ent->d_name, pkgbase);
    }
  }
  closedir(md);

  if (checked == 0) {
    printf(CLR_MAGENTA "[i] Boot integrity: no pacman kernel pkgbase trees "
                       "found under /usr/lib/modules.\n" CLR_RESET);
  } else if (problems > 0) {
    printf(CLR_RED "    Verify your bootloader/initramfs before rebooting.\n"
                   CLR_RESET);
  }
  return problems;
}

// Extracts kernel version `<kver>` from a BLS Type #1 entry's `linux` path
// (e.g. "/<machine-id>/7.3.6-arch1-2/linux") or `version` field (stripping
// "-fallback"). Returns 1 on valid kver, 0 otherwise.
int extract_bls_entry_kver(const char *machine_id, const char *linux_path,
                           const char *version, char *kver_out,
                           size_t kver_sz) {
  if (!kver_out || kver_sz == 0)
    return 0;
  kver_out[0] = '\0';

  if (machine_id && machine_id[0] != '\0' && linux_path &&
      linux_path[0] == '/') {
    size_t mlen = strlen(machine_id);
    if (strncmp(linux_path + 1, machine_id, mlen) == 0 &&
        linux_path[1 + mlen] == '/') {
      const char *seg = linux_path + 2 + mlen;
      const char *slash = strchr(seg, '/');
      size_t slen = slash ? (size_t)(slash - seg) : strlen(seg);
      if (slen > 0 && slen < kver_sz && !(slen == 1 && seg[0] == '.') &&
          !(slen == 2 && seg[0] == '.' && seg[1] == '.')) {
        memcpy(kver_out, seg, slen);
        kver_out[slen] = '\0';
        return 1;
      }
    }
  }

  if (version && version[0] != '\0' && strchr(version, '/') == NULL &&
      strcmp(version, ".") != 0 && strcmp(version, "..") != 0) {
    size_t vlen = strlen(version);
    if (vlen > 9 && strcmp(version + vlen - 9, "-fallback") == 0)
      vlen -= 9;
    if (vlen > 0 && vlen < kver_sz) {
      memcpy(kver_out, version, vlen);
      kver_out[vlen] = '\0';
      return 1;
    }
  }
  return 0;
}

// Parses the active `default <pattern>` value from systemd-boot's loader.conf
// (last `default` line wins). Returns 1 if found, 0 otherwise.
int parse_loader_conf_default(const char *buf, char *out, size_t out_sz) {
  if (!out || out_sz == 0)
    return 0;
  out[0] = '\0';
  if (!buf)
    return 0;

  int found = 0;
  for (const char *p = buf; *p != '\0';) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    const char *s = p;
    const char *end = p + len;
    while (s < end && (*s == ' ' || *s == '\t'))
      s++;
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r'))
      end--;
    if ((size_t)(end - s) > 7 && strncmp(s, "default", 7) == 0 &&
        (s[7] == ' ' || s[7] == '\t')) {
      const char *v = s + 7;
      while (v < end && (*v == ' ' || *v == '\t'))
        v++;
      // Strip optional surrounding quotes
      if (end - v >= 2 && (*v == '"' || *v == '\'') && end[-1] == *v) {
        v++;
        end--;
      }
      size_t vlen = (size_t)(end - v);
      if (vlen > 0 && vlen < out_sz) {
        memcpy(out, v, vlen);
        out[vlen] = '\0';
        found = 1;
      }
    }
    if (!nl)
      break;
    p = nl + 1;
  }
  return found;
}

static int kernel_modules_installed(const char *kver) {
  if (!kver || kver[0] == '\0' || strchr(kver, '/') != NULL)
    return 0;
  char p[PATH_MAX];
  if (snprintf(p, sizeof(p), "/usr/lib/modules/%s/pkgbase", kver) <
          (int)sizeof(p) &&
      access(p, F_OK) == 0)
    return 1;
  if (snprintf(p, sizeof(p), "/usr/lib/modules/%s/vmlinuz", kver) <
          (int)sizeof(p) &&
      access(p, F_OK) == 0)
    return 1;
  return 0;
}

static int has_any_installed_kernel(void) {
  DIR *d = opendir("/usr/lib/modules");
  if (!d)
    return 0;
  int found = 0;
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    if (ent->d_name[0] == '.')
      continue;
    if (kernel_modules_installed(ent->d_name)) {
      found = 1;
      break;
    }
  }
  closedir(d);
  return found;
}

static int remove_dir_shallow(const char *dir) {
  DIR *d = opendir(dir);
  if (!d)
    return -1;
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
      continue;
    char p[PATH_MAX];
    if (snprintf(p, sizeof(p), "%s/%s", dir, ent->d_name) < (int)sizeof(p))
      (void)unlink(p);
  }
  closedir(d);
  return rmdir(dir);
}

static int pattern_matches_entry_name(const char *pattern, const char *name) {
  if (fnmatch(pattern, name, 0) == 0)
    return 1;
  // systemd-boot also allows omitting the trailing ".conf" in loader.conf
  size_t nlen = strlen(name);
  if (nlen > 5 && strcmp(name + nlen - 5, ".conf") == 0) {
    char stem[256];
    if (nlen - 5 < sizeof(stem)) {
      memcpy(stem, name, nlen - 5);
      stem[nlen - 5] = '\0';
      if (fnmatch(pattern, stem, 0) == 0)
        return 1;
    }
  }
  return 0;
}

static int loader_default_matches_esp(const char *esp, const char *pattern) {
  if (!pattern || pattern[0] == '\0')
    return 1;
  if (pattern[0] == '@' || strncmp(pattern, "auto-", 5) == 0)
    return 1; // Special systemd-boot tokens (@saved, @current, auto-*)

  static const char *const subdirs[2] = {"loader/entries", "EFI/Linux"};
  for (int i = 0; i < 2; i++) {
    char dir[PATH_MAX];
    if (snprintf(dir, sizeof(dir), "%s/%s", esp, subdirs[i]) >=
        (int)sizeof(dir))
      continue;
    DIR *d = opendir(dir);
    if (!d)
      continue;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
      if (ent->d_name[0] == '.')
        continue;
      if (pattern_matches_entry_name(pattern, ent->d_name)) {
        closedir(d);
        return 1;
      }
    }
    closedir(d);
  }
  return 0;
}

static int strip_dead_loader_default(const char *esp, const char *dead_val) {
  char lpath[PATH_MAX], bpath[PATH_MAX], tpath[PATH_MAX];
  if (snprintf(lpath, sizeof(lpath), "%s/loader/loader.conf", esp) >=
          (int)sizeof(lpath) ||
      snprintf(bpath, sizeof(bpath), "%s/loader/loader.conf.bak", esp) >=
          (int)sizeof(bpath) ||
      snprintf(tpath, sizeof(tpath), "%s/loader/loader.conf.upgrade-tmp", esp) >=
          (int)sizeof(tpath))
    return -1;

  FILE *in = fopen(lpath, "r");
  if (!in)
    return -1;

  // Save backup first
  FILE *bak = fopen(bpath, "w");
  FILE *tmp = fopen(tpath, "w");
  if (!tmp) {
    fclose(in);
    if (bak)
      fclose(bak);
    return -1;
  }

  char line[1024];
  int ok = 1;
  while (fgets(line, sizeof(line), in)) {
    if (bak)
      fputs(line, bak);
    char val[256] = "";
    if (parse_loader_conf_default(line, val, sizeof(val)) &&
        strcmp(val, dead_val) == 0)
      continue; // Omit stale default directive
    if (fputs(line, tmp) == EOF) {
      ok = 0;
      break;
    }
  }
  fclose(in);
  if (bak)
    fclose(bak);
  if (fclose(tmp) != 0)
    ok = 0;

  if (ok && rename(tpath, lpath) == 0)
    return 0;
  unlink(tpath);
  return -1;
}

static int read_bootctl_json(char *buf, size_t cap) {
  int rc = -1;
  ssize_t n;
  if (geteuid() == 0) {
    n = capture_cmd_output_timeout(
        (char *const[]){"bootctl", "list", "--json=short", "--no-pager", NULL},
        buf, cap, &rc, 10);
  } else {
    n = capture_cmd_output_timeout(
        (char *const[]){"sudo", "-n", "bootctl", "list", "--json=short",
                        "--no-pager", NULL},
        buf, cap, &rc, 10);
  }
  return (n > 0 && rc == 0 && buf[0] == '[') ? 0 : -1;
}

// Audits systemd-boot on the ESP via `bootctl`:
//   1. Keeps systemd-boot EFI binary synced (`bootctl update --graceful`)
//   2. Detects orphaned BLS Type #1 entries for removed kernels (e.g. when a
//      buggy remove hook left an old kernel on /efi) and prunes them via
//      `kernel-install remove` during full upgrades
//   3. Detects stale `default <id>` lines in loader.conf matching no entry on
//      the ESP and removes them cleanly (with a .bak backup)
//   4. Verifies that the final `(default)` boot entry points to an installed
//      kernel with intact images on disk — returning >0 problems (blocking
//      auto-reboot) if the bootloader would boot a removed/broken kernel!
int check_bootloader_health(int check_only) {
  if (access("/run/systemd/system", F_OK) != 0 || !have_cmd("bootctl"))
    return 0;

  char buf[4096];
  int rc = -1;
  if (geteuid() == 0) {
    capture_cmd_output_timeout((char *const[]){"bootctl", "is-installed", NULL},
                               buf, sizeof(buf), &rc, 10);
  } else {
    capture_cmd_output_timeout(
        (char *const[]){"sudo", "-n", "bootctl", "is-installed", NULL}, buf,
        sizeof(buf), &rc, 10);
  }
  if (rc != 0 || strncmp(buf, "yes", 3) != 0)
    return 0;

  if (!check_only) {
    int urc = -1;
    char uout[4096];
    if (geteuid() == 0) {
      capture_cmd_output_timeout(
          (char *const[]){"bootctl", "update", "--graceful", NULL}, uout,
          sizeof(uout), &urc, 15);
    } else {
      capture_cmd_output_timeout(
          (char *const[]){"sudo", "-n", "bootctl", "update", "--graceful",
                          NULL},
          uout, sizeof(uout), &urc, 15);
    }
    if (urc == 0 && strstr(uout, "Copied ")) {
      printf(CLR_GREEN "[✓] Bootloader: updated systemd-boot on ESP.\n"
                       CLR_RESET);
    }
  }

  // Locate ESP mount point via `bootctl -p`
  char esp[PATH_MAX] = "";
  int prc = -1;
  if (geteuid() == 0) {
    capture_cmd_output_timeout((char *const[]){"bootctl", "-p", NULL}, esp,
                               sizeof(esp), &prc, 5);
  } else {
    capture_cmd_output_timeout(
        (char *const[]){"sudo", "-n", "bootctl", "-p", NULL}, esp, sizeof(esp),
        &prc, 5);
  }
  esp[strcspn(esp, "\r\n")] = '\0';

  char machine_id[64] = "";
  read_small_file("/etc/machine-id", machine_id, sizeof(machine_id));

  const size_t jcap = 65536;
  char *jbuf = malloc(jcap);
  if (!jbuf)
    return 0;

  if (read_bootctl_json(jbuf, jcap) != 0) {
    if (check_only) {
      printf(CLR_GREEN "[✓] Bootloader: systemd-boot installed on ESP.\n"
                       CLR_RESET);
    }
    free(jbuf);
    return 0;
  }

  int problems = 0;
  int have_valid_kernel = has_any_installed_kernel();

  // Pass 1: Find orphaned BLS Type #1 entries belonging to this machine-id
  // whose kernel modules were removed from /usr/lib/modules/.
  struct str_vec ghost_kvers = {NULL, 0, 0};
  struct str_vec ghost_confs = {NULL, 0, 0};
  const char *obj_start = NULL;
  int depth = 0, in_str = 0;
  for (const char *p = jbuf; *p != '\0'; p++) {
    if (in_str) {
      if (*p == '\\' && p[1] != '\0')
        p++;
      else if (*p == '"')
        in_str = 0;
      continue;
    }
    if (*p == '"') {
      in_str = 1;
      continue;
    }
    if (*p == '{') {
      if (depth == 0)
        obj_start = p;
      depth++;
    } else if (*p == '}') {
      depth--;
      if (depth == 0 && obj_start) {
        char etype[32] = "", emid[64] = "", elinux[256] = "", ever[128] = "";
        char epath[PATH_MAX] = "";
        extract_json_str(obj_start, p, "type", etype, sizeof(etype));
        extract_json_str(obj_start, p, "machineId", emid, sizeof(emid));
        extract_json_str(obj_start, p, "linux", elinux, sizeof(elinux));
        extract_json_str(obj_start, p, "version", ever, sizeof(ever));
        extract_json_str(obj_start, p, "path", epath, sizeof(epath));

        // Ignore absent/efivar-only entries and entries for other OS installs
        if (strcmp(etype, "type1") == 0 && machine_id[0] != '\0' &&
            strcmp(emid, machine_id) == 0 && esp[0] != '\0' &&
            strncmp(epath, esp, strlen(esp)) == 0) {
          char kver[128] = "";
          if (extract_bls_entry_kver(machine_id, elinux, ever, kver,
                                     sizeof(kver)) &&
              !kernel_modules_installed(kver)) {
            str_vec_add_unique(&ghost_kvers, kver);
            str_vec_add_unique(&ghost_confs, epath);
          }
        }
        obj_start = NULL;
      }
    }
  }

  int mutated = 0;
  if (ghost_kvers.count > 0) {
    if (check_only || !have_valid_kernel) {
      for (size_t i = 0; i < ghost_kvers.count; i++) {
        printf(CLR_YELLOW "[!] Bootloader: orphaned systemd-boot entry for "
                          "removed kernel '%s' (fix: `sudo kernel-install "
                          "remove %s`).\n" CLR_RESET,
               ghost_kvers.items[i], ghost_kvers.items[i]);
      }
      if (!have_valid_kernel)
        problems++;
    } else {
      for (size_t i = 0; i < ghost_kvers.count; i++) {
        const char *gk = ghost_kvers.items[i];
        printf(CLR_YELLOW "[!] Bootloader: orphaned systemd-boot entry for "
                          "removed kernel '%s' — cleaning up...\n" CLR_RESET,
               gk);
        if (have_cmd("kernel-install")) {
          int krc =
              (geteuid() == 0)
                  ? run_cmd((char *const[]){"kernel-install", "remove",
                                            (char *)gk, NULL})
                  : run_cmd((char *const[]){"sudo", "kernel-install", "remove",
                                            (char *)gk, NULL});
          if (krc == -2) {
            str_vec_free(&ghost_kvers);
            str_vec_free(&ghost_confs);
            free(jbuf);
            return -2;
          }
          mutated = 1;
        }
        // Clean up any leftover ESP dir `<esp>/<machine-id>/<kver>`
        if (esp[0] != '\0' && machine_id[0] != '\0' && geteuid() == 0) {
          char kdir[PATH_MAX];
          if (snprintf(kdir, sizeof(kdir), "%s/%s/%s", esp, machine_id, gk) <
                  (int)sizeof(kdir) &&
              access(kdir, F_OK) == 0) {
            if (remove_dir_shallow(kdir) == 0)
              mutated = 1;
          }
        }
      }
      // Clean up any surviving .conf files for the removed kernels
      if (geteuid() == 0) {
        for (size_t i = 0; i < ghost_confs.count; i++) {
          if (access(ghost_confs.items[i], F_OK) == 0 &&
              unlink(ghost_confs.items[i]) == 0)
            mutated = 1;
        }
      }
      printf(CLR_GREEN "[✓] Bootloader: pruned %zu orphaned kernel boot "
                       "entry/entries from ESP.\n" CLR_RESET,
             ghost_kvers.count);
    }
  }
  str_vec_free(&ghost_kvers);
  str_vec_free(&ghost_confs);

  // Pass 2: Audit `<esp>/loader/loader.conf` for a stale `default` directive
  if (esp[0] != '\0') {
    char lpath[PATH_MAX];
    if (snprintf(lpath, sizeof(lpath), "%s/loader/loader.conf", esp) <
        (int)sizeof(lpath)) {
      FILE *lf = fopen(lpath, "r");
      if (lf) {
        char lbuf[4096];
        size_t nr = fread(lbuf, 1, sizeof(lbuf) - 1, lf);
        lbuf[nr] = '\0';
        fclose(lf);

        char def_val[256] = "";
        if (parse_loader_conf_default(lbuf, def_val, sizeof(def_val)) &&
            !loader_default_matches_esp(esp, def_val)) {
          if (check_only || geteuid() != 0) {
            printf(CLR_YELLOW "[!] Bootloader: %s sets 'default %s', which "
                              "matches no boot entry on ESP!\n" CLR_RESET,
                   lpath, def_val);
          } else if (strip_dead_loader_default(esp, def_val) == 0) {
            printf(CLR_GREEN "[✓] Bootloader: removed stale 'default %s' from "
                             "%s (backup saved to loader.conf.bak).\n"
                             CLR_RESET,
                   def_val, lpath);
            mutated = 1;
          } else {
            printf(CLR_RED "[!] Bootloader: could not clean stale 'default %s' "
                           "in %s!\n" CLR_RESET,
                   def_val, lpath);
            problems++;
          }
        }
      }
    }
  }

  // Pass 3: Re-read `bootctl list --json=short` if we repaired anything, then
  // verify the actual `(default)` boot entry points to an installed kernel.
  if (mutated)
    (void)read_bootctl_json(jbuf, jcap);

  int found_default = 0;
  int default_bad = 0;
  char def_title[160] = "", def_id[160] = "", def_kver[128] = "";
  obj_start = NULL;
  depth = 0;
  in_str = 0;
  for (const char *p = jbuf; *p != '\0'; p++) {
    if (in_str) {
      if (*p == '\\' && p[1] != '\0')
        p++;
      else if (*p == '"')
        in_str = 0;
      continue;
    }
    if (*p == '"') {
      in_str = 1;
      continue;
    }
    if (*p == '{') {
      if (depth == 0)
        obj_start = p;
      depth++;
    } else if (*p == '}') {
      depth--;
      if (depth == 0 && obj_start) {
        const char *df = find_json_field(obj_start, p, "isDefault");
        if (df && df + 4 <= p && strncmp(df, "true", 4) == 0) {
          found_default = 1;
          char etype[32] = "", emid[64] = "", elinux[256] = "", ever[128] = "";
          char eroot[256] = "";
          extract_json_str(obj_start, p, "type", etype, sizeof(etype));
          extract_json_str(obj_start, p, "showTitle", def_title,
                           sizeof(def_title));
          extract_json_str(obj_start, p, "id", def_id, sizeof(def_id));
          extract_json_str(obj_start, p, "machineId", emid, sizeof(emid));
          extract_json_str(obj_start, p, "linux", elinux, sizeof(elinux));
          extract_json_str(obj_start, p, "version", ever, sizeof(ever));
          extract_json_str(obj_start, p, "root", eroot, sizeof(eroot));

          if (strcmp(etype, "type1") == 0 && machine_id[0] != '\0' &&
              strcmp(emid, machine_id) == 0) {
            if (extract_bls_entry_kver(machine_id, elinux, ever, def_kver,
                                       sizeof(def_kver)) &&
                !kernel_modules_installed(def_kver)) {
              default_bad = 1;
            }
            if (eroot[0] == '/' && elinux[0] == '/') {
              char img[PATH_MAX];
              if (snprintf(img, sizeof(img), "%s%s", eroot, elinux) <
                      (int)sizeof(img) &&
                  !file_nonempty(img)) {
                default_bad = 1;
              }
            }
          }
          break;
        }
        obj_start = NULL;
      }
    }
  }

  free(jbuf);

  if (found_default && default_bad) {
    printf(CLR_RED
           "[!] Bootloader: default entry '%s' (%s) points to REMOVED/MISSING "
           "kernel '%s'!\n"
           "    Fix before rebooting (`sudo kernel-install remove %s` and "
           "check `sudo bootctl list`).\n" CLR_RESET,
           def_title[0] ? def_title : def_id, def_id,
           def_kver[0] ? def_kver : "unknown",
           def_kver[0] ? def_kver : "<old-kver>");
    problems++;
  } else if (found_default) {
    printf(CLR_GREEN "[✓] Bootloader: systemd-boot default verified -> %s.\n"
                     CLR_RESET,
           def_title[0] ? def_title : def_id);
  } else {
    printf(CLR_GREEN "[✓] Bootloader: systemd-boot installed on ESP.\n"
                     CLR_RESET);
  }
  return problems;
}

static void walk_etc_pacfiles(const char *dir, int depth, struct str_vec *out) {
  if (depth > 12)
    return;
  DIR *d = opendir(dir);
  if (!d)
    return;

  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
      continue;
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name) >=
        (int)sizeof(path))
      continue;

    struct stat st;
    if (lstat(path, &st) != 0)
      continue;
    if (S_ISDIR(st.st_mode)) {
      walk_etc_pacfiles(path, depth + 1, out);
    } else if (S_ISREG(st.st_mode)) {
      size_t n = strlen(ent->d_name);
      if ((n > 7 && strcmp(ent->d_name + n - 7, ".pacnew") == 0) ||
          (n > 8 && strcmp(ent->d_name + n - 8, ".pacsave") == 0) ||
          (n > 8 && strcmp(ent->d_name + n - 8, ".pacorig") == 0)) {
        str_vec_add_unique(out, path);
      }
    }
  }
  closedir(d);
}

static void collect_pacnew_files(struct str_vec *found) {
  alpm_errno_t err;
  alpm_handle_t *handle = alpm_initialize("/", "/var/lib/pacman", &err);
  if (handle) {
    alpm_db_t *localdb = alpm_get_localdb(handle);
    static const char *const exts[3] = {".pacnew", ".pacsave", ".pacorig"};

    for (alpm_list_t *i = alpm_db_get_pkgcache(localdb); i != NULL;
         i = alpm_list_next(i)) {
      for (alpm_list_t *b = alpm_pkg_get_backup(i->data); b != NULL;
           b = alpm_list_next(b)) {
        const alpm_backup_t *bk = b->data;
        if (!bk || !bk->name)
          continue;
        for (int e = 0; e < 3; e++) {
          char path[PATH_MAX];
          if (snprintf(path, sizeof(path), "/%s%s", bk->name, exts[e]) <
              (int)sizeof(path)) {
            struct stat st;
            if (lstat(path, &st) == 0 && S_ISREG(st.st_mode))
              str_vec_add_unique(found, path);
          }
        }
      }
    }
    alpm_release(handle);
  }

  walk_etc_pacfiles("/etc", 0, found);
  if (found->count > 1)
    qsort(found->items, found->count, sizeof(char *), cmp_cstr_ptr);
}

// Native replacement for `pacdiff -o`: checks every installed package's backup
// array via libalpm AND walks /etc for .pacsave files from removed packages.
size_t scan_pacnew_files(void) {
  struct str_vec found = {NULL, 0, 0};
  collect_pacnew_files(&found);

  if (found.count == 0) {
    printf(CLR_GREEN "[✓] No unmerged .pacnew / .pacsave files.\n" CLR_RESET);
  } else {
    printf(CLR_YELLOW "[!] Unmerged config files requiring review (%zu):\n"
                      CLR_RESET,
           found.count);
    for (size_t i = 0; i < found.count; i++)
      printf("    - %s\n", found.items[i]);
  }
  size_t count = found.count;
  str_vec_free(&found);
  return count;
}

static void walk_dangling_systemd_links(const char *dir, int depth,
                                        struct str_vec *out) {
  if (depth > 2)
    return;
  DIR *d = opendir(dir);
  if (!d)
    return;

  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    if (ent->d_name[0] == '.')
      continue;
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name) >=
        (int)sizeof(path))
      continue;

    struct stat lst, st;
    if (lstat(path, &lst) != 0)
      continue;
    if (S_ISDIR(lst.st_mode)) {
      walk_dangling_systemd_links(path, depth + 1, out);
    } else if (S_ISLNK(lst.st_mode)) {
      if (stat(path, &st) != 0 && errno == ENOENT) {
        char target[PATH_MAX];
        ssize_t tlen = readlink(path, target, sizeof(target) - 1);
        char msg[PATH_MAX * 2 + 16];
        if (tlen > 0) {
          target[tlen] = '\0';
          snprintf(msg, sizeof(msg), "%s -> %s", path, target);
        } else {
          snprintf(msg, sizeof(msg), "%s", path);
        }
        str_vec_add_unique(out, msg);
      }
    }
  }
  closedir(d);
}

static int path_precedes_usr_bin(const char *dir) {
  const char *path = getenv("PATH");
  if (!path || !*path)
    return strcmp(dir, "/usr/local/bin") == 0;
  size_t dlen = strlen(dir);
  const char *p = path;
  for (;;) {
    const char *colon = strchr(p, ':');
    size_t len = colon ? (size_t)(colon - p) : strlen(p);
    while (len > 1 && p[len - 1] == '/')
      len--;
    if (len == dlen && strncmp(p, dir, len) == 0)
      return 1;
    if (len == 8 && strncmp(p, "/usr/bin", 8) == 0)
      return 0;
    if (!colon)
      return 0;
    p = colon + 1;
  }
}

// Audits four common configuration drift traps on Arch Linux:
//   1. Unmanaged binaries in /usr/local/bin or ~/.local/bin shadowing /usr/bin
//      packages (so pacman upgrades /usr/bin/<pkg> while PATH runs the old copy)
//   2. Broken symlinks in /usr/local/bin or ~/.local/bin pointing to deleted
//      targets
//   3. Full unit copies in /etc/systemd/system/*.service masking package units
//      in /usr/lib/systemd/system/ while pointing at /usr/local or missing bins
//   4. Dangling .wants/.requires symlinks left behind by removed services
void check_shadowed_paths(void) {
  struct str_vec shadowed_bins = {NULL, 0, 0};
  struct str_vec broken_bin_links = {NULL, 0, 0};
  const char *home = getenv("HOME");
  char user_bin[PATH_MAX] = "";
  if (home && home[0] == '/')
    snprintf(user_bin, sizeof(user_bin), "%s/.local/bin", home);

  const char *bin_dirs[2] = {"/usr/local/bin",
                             user_bin[0] ? user_bin : NULL};
  for (int d_idx = 0; d_idx < 2; d_idx++) {
    if (!bin_dirs[d_idx])
      continue;
    int precedes = path_precedes_usr_bin(bin_dirs[d_idx]);
    DIR *d = opendir(bin_dirs[d_idx]);
    if (!d)
      continue;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
      if (ent->d_name[0] == '.')
        continue;
      char cand[PATH_MAX], sys_bin[PATH_MAX];
      if (snprintf(cand, sizeof(cand), "%s/%s", bin_dirs[d_idx], ent->d_name) >=
              (int)sizeof(cand) ||
          snprintf(sys_bin, sizeof(sys_bin), "/usr/bin/%s", ent->d_name) >=
              (int)sizeof(sys_bin))
        continue;

      struct stat lst, st, sys_st;
      if (lstat(cand, &lst) == 0 && S_ISLNK(lst.st_mode) &&
          stat(cand, &st) != 0 && errno == ENOENT) {
        char target[PATH_MAX];
        ssize_t tlen = readlink(cand, target, sizeof(target) - 1);
        char msg[PATH_MAX * 2 + 16];
        if (tlen > 0) {
          target[tlen] = '\0';
          snprintf(msg, sizeof(msg), "%s -> %s", cand, target);
        } else {
          snprintf(msg, sizeof(msg), "%s", cand);
        }
        str_vec_add_unique(&broken_bin_links, msg);
        continue;
      }

      if (!precedes)
        continue;

      if (stat(cand, &st) != 0 || !S_ISREG(st.st_mode) ||
          stat(sys_bin, &sys_st) != 0 || !S_ISREG(sys_st.st_mode) ||
          access(cand, X_OK) != 0 || access(sys_bin, X_OK) != 0)
        continue;

      char real_cand[PATH_MAX], real_sys[PATH_MAX];
      if (realpath(cand, real_cand) && realpath(sys_bin, real_sys) &&
          strcmp(real_cand, real_sys) == 0)
        continue;

      char msg[PATH_MAX * 2 + 32];
      snprintf(msg, sizeof(msg), "%s  (shadows %s)", cand, sys_bin);
      str_vec_add_unique(&shadowed_bins, msg);
    }
    closedir(d);
  }

  struct str_vec shadowed_units = {NULL, 0, 0};
  DIR *etc_sd = opendir("/etc/systemd/system");
  if (etc_sd) {
    struct dirent *ent;
    while ((ent = readdir(etc_sd)) != NULL) {
      size_t nlen = strlen(ent->d_name);
      if (nlen <= 8 || strcmp(ent->d_name + nlen - 8, ".service") != 0)
        continue;

      char etc_path[PATH_MAX], lib_path[PATH_MAX];
      if (snprintf(etc_path, sizeof(etc_path), "/etc/systemd/system/%s",
                   ent->d_name) >= (int)sizeof(etc_path) ||
          snprintf(lib_path, sizeof(lib_path), "/usr/lib/systemd/system/%s",
                   ent->d_name) >= (int)sizeof(lib_path))
        continue;

      struct stat lst;
      if (lstat(etc_path, &lst) != 0 || !S_ISREG(lst.st_mode) ||
          access(lib_path, F_OK) != 0)
        continue;

      FILE *fp = fopen(etc_path, "r");
      if (!fp)
        continue;
      char line[512];
      while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p == ' ' || *p == '\t')
          p++;
        if (strncmp(p, "ExecStart=", 10) == 0) {
          char *v = p + 10;
          while (*v == ' ' || *v == '\t' || *v == '-' || *v == '@' ||
                 *v == '+' || *v == '!' || *v == '"')
            v++;
          char exe[256];
          size_t ei = 0;
          while (*v != '\0' && *v != ' ' && *v != '\t' && *v != '"' &&
                 *v != '\r' && *v != '\n' && ei + 1 < sizeof(exe))
            exe[ei++] = *v++;
          exe[ei] = '\0';

          if (strncmp(exe, "/usr/local/", 11) == 0 ||
              (exe[0] == '/' && access(exe, F_OK) != 0)) {
            char msg[PATH_MAX * 2 + 320];
            snprintf(msg, sizeof(msg), "%s (runs %s%s, masks %s)", etc_path,
                     exe, (access(exe, F_OK) != 0) ? " [MISSING]" : "",
                     lib_path);
            str_vec_add_unique(&shadowed_units, msg);
            break;
          }
        }
      }
      fclose(fp);
    }
    closedir(etc_sd);
  }

  struct str_vec dangling_links = {NULL, 0, 0};
  walk_dangling_systemd_links("/etc/systemd/system", 0, &dangling_links);
  if (home && home[0] == '/') {
    char user_sd[PATH_MAX];
    if (snprintf(user_sd, sizeof(user_sd), "%s/.config/systemd/user", home) <
        (int)sizeof(user_sd))
      walk_dangling_systemd_links(user_sd, 0, &dangling_links);
  }

  if (shadowed_bins.count > 0) {
    qsort(shadowed_bins.items, shadowed_bins.count, sizeof(char *),
          cmp_cstr_ptr);
    printf(CLR_YELLOW "[!] Unmanaged binaries in PATH shadowing /usr/bin "
                      "packages (%zu):\n" CLR_RESET,
           shadowed_bins.count);
    for (size_t i = 0; i < shadowed_bins.count; i++) {
      printf("    - %s\n", shadowed_bins.items[i]);
      free(shadowed_bins.items[i]);
    }
  }
  free(shadowed_bins.items);

  if (broken_bin_links.count > 0) {
    qsort(broken_bin_links.items, broken_bin_links.count, sizeof(char *),
          cmp_cstr_ptr);
    printf(CLR_YELLOW "[!] Broken symlinks in PATH bin directories (%zu):\n"
                      CLR_RESET,
           broken_bin_links.count);
    for (size_t i = 0; i < broken_bin_links.count; i++) {
      printf("    - %s\n", broken_bin_links.items[i]);
      free(broken_bin_links.items[i]);
    }
  }
  free(broken_bin_links.items);

  if (shadowed_units.count > 0) {
    qsort(shadowed_units.items, shadowed_units.count, sizeof(char *),
          cmp_cstr_ptr);
    printf(CLR_YELLOW "[!] Custom /etc/systemd/system units masking package "
                      "units (%zu):\n" CLR_RESET,
           shadowed_units.count);
    for (size_t i = 0; i < shadowed_units.count; i++) {
      printf("    - %s\n", shadowed_units.items[i]);
      free(shadowed_units.items[i]);
    }
  }
  free(shadowed_units.items);

  if (dangling_links.count > 0) {
    qsort(dangling_links.items, dangling_links.count, sizeof(char *),
          cmp_cstr_ptr);
    printf(CLR_YELLOW "[!] Dangling systemd unit symlinks (%zu):\n" CLR_RESET,
           dangling_links.count);
    for (size_t i = 0; i < dangling_links.count; i++) {
      printf("    - %s\n", dangling_links.items[i]);
      free(dangling_links.items[i]);
    }
  }
  free(dangling_links.items);
}

// Creates (or, with check_only, just reports) a rollback point before the
// upgrade. Never aborts the upgrade: a failed snapshot only warns.
void pre_upgrade_snapshot(int check_only) {
  if (access("/usr/share/libalpm/hooks/05-snap-pac-pre.hook", F_OK) == 0 ||
      access("/etc/pacman.d/hooks/05-snap-pac-pre.hook", F_OK) == 0) {
    printf(CLR_GREEN "[✓] Snapshots: snap-pac will take pre/post snapshots "
                     "around the transaction.\n" CLR_RESET);
    return;
  }

  if (access("/usr/share/libalpm/hooks/00-timeshift-autosnap.hook", F_OK) ==
          0 ||
      access("/etc/pacman.d/hooks/00-timeshift-autosnap.hook", F_OK) == 0) {
    printf(CLR_GREEN "[✓] Snapshots: timeshift-autosnap ALPM hook will take a "
                     "pre-upgrade snapshot.\n" CLR_RESET);
    return;
  }

  if (have_cmd("snapper") && access("/etc/snapper/configs/root", F_OK) == 0) {
    if (check_only) {
      printf(CLR_GREEN "[✓] Snapshots: snapper 'root' config present — a "
                       "pre-upgrade snapshot will be taken.\n" CLR_RESET);
      return;
    }
    printf(CLR_CYAN ":: Creating pre-upgrade snapper snapshot...\n" CLR_RESET);
    char *const cmd[] = {"sudo",    "snapper",   "--config",
                         "root",    "create",    "--type",
                         "single",  "--cleanup-algorithm", "number",
                         "--description", "upgrade: pre-upgrade", NULL};
    if (run_cmd(cmd) != 0)
      printf(CLR_YELLOW "[!] Snapshot failed — continuing without a rollback "
                        "point.\n" CLR_RESET);
    return;
  }

  if (have_cmd("timeshift") &&
      access("/etc/timeshift/timeshift.json", F_OK) == 0) {
    if (check_only) {
      printf(CLR_GREEN "[✓] Snapshots: Timeshift config present — a "
                       "pre-upgrade snapshot will be taken.\n" CLR_RESET);
      return;
    }
    printf(CLR_CYAN ":: Creating pre-upgrade Timeshift snapshot...\n" CLR_RESET);
    char *const cmd[] = {"sudo",     "timeshift", "--create",
                         "--comments", "upgrade: pre-upgrade", "--scripted",
                         NULL};
    if (run_cmd(cmd) != 0)
      printf(CLR_YELLOW "[!] Timeshift snapshot failed — continuing.\n"
                        CLR_RESET);
    return;
  }
}
