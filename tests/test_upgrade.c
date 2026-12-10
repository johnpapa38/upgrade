#include "upgrade.h"
#include <assert.h>

static void test_conf_value(void) {
  char l1[] = "KeepDir = /var/cache/pacman/pkg  \n";
  char *v1 = conf_value(l1);
  assert(v1 != NULL && strcmp(v1, "/var/cache/pacman/pkg") == 0);

  char l2[] = "EmptyVal =   \t\r\n";
  assert(conf_value(l2) == NULL);

  char l3[] = "NoEqualsHere";
  assert(conf_value(l3) == NULL);
}

static void test_csv_and_tokens(void) {
  assert(has_csv_opt("rw,relatime,errors=remount-ro", "rw") == 1);
  assert(has_csv_opt("rw,relatime,errors=remount-ro", "ro") == 0);
  assert(has_csv_opt("ro", "ro") == 1);
  assert(has_csv_opt("rw,ro,noauto", "noauto") == 1);

  const char *s = "  5   Reallocated_Sector_Ct   0x0033   100   100   010";
  const char *p = skip_tokens(s, 3);
  long long val = 0;
  assert(parse_first_int(p, &val) == 1 && val == 100);

  long long num = 0;
  assert(parse_first_int("Data Units Read: 12,345,678 [6.32 TB]", &num) == 1);
  assert(num == 12345678);
  assert(parse_first_int("no digits here", &num) == 0);
}

static void test_json_and_line_helpers(void) {
  const char *la = line_after("    Temperature:   42 Celsius", "Temperature:");
  assert(la != NULL && strstr(la, "42") != NULL);
  assert(line_after("  Temp: 42", "Temperature:") == NULL);

  const char *json =
      "{\"Name\":\"foo-bar\",\"Desc\":\"hello \\\"world\\\"\",\"Version\":\"1:2.0-1\"}";
  char out[64];
  assert(extract_json_str(json, json + strlen(json), "\"Name\":", out,
                          sizeof(out)) == 0);
  assert(strcmp(out, "foo-bar") == 0);

  assert(extract_json_str(json, json + strlen(json), "\"Desc\":", out,
                          sizeof(out)) == 0);
  assert(strcmp(out, "hello \"world\"") == 0);

  assert(extract_json_str(json, json + strlen(json), "\"Missing\":", out,
                          sizeof(out)) == -1);

  // Adversarial JSON: nested keys & spoofed keys inside string values must NOT
  // fool top-level lookup.
  const char *tricky =
      "{\"Meta\":{\"Name\":\"decoy\",\"Maintainer\":null},"
      "\"Description\":\"mentions \\\"Name\\\": \\\"fake\\\" and "
      "\\\"OutOfDate\\\": 999 and \\\"Maintainer\\\": null\","
      "\"Name\":\"real-pkg\",\"OutOfDate\":null,\"Maintainer\":\"john\","
      "\"Note\":\"line1\\nline2\\tok\"}";
  const char *tend = tricky + strlen(tricky);
  assert(extract_json_str(tricky, tend, "Name", out, sizeof(out)) == 0);
  assert(strcmp(out, "real-pkg") == 0);
  assert(extract_json_str(tricky, tend, "Maintainer", out, sizeof(out)) == 0);
  assert(strcmp(out, "john") == 0);
  const char *ood = find_json_field(tricky, tend, "OutOfDate");
  assert(ood != NULL && strncmp(ood, "null", 4) == 0);
  assert(extract_json_str(tricky, tend, "Note", out, sizeof(out)) == 0);
  assert(strcmp(out, "line1\nline2\tok") == 0);
}

static void test_pacman_log_ts(void) {
  time_t t1 = 0, t2 = 0;
  assert(parse_pacman_log_ts("[2026-11-13T13:21:24+0200] [ALPM] upgraded linux",
                             &t1) == 0);
  assert(parse_pacman_log_ts("[2026-11-13T11:21:24+0000] [ALPM] upgraded linux",
                             &t2) == 0);
  assert(t1 == t2);

  time_t t3 = 0;
  assert(parse_pacman_log_ts("[2026-11-13T06:21:24-0500] [ALPM] upgraded linux",
                             &t3) == 0);
  assert(t3 == t2);

  assert(parse_pacman_log_ts("not a timestamp", &t1) == -1);
  assert(parse_pacman_log_ts("[2026-13-01T00:00:00+0000]", &t1) == -1);
  assert(parse_pacman_log_ts("[2026-11-13T25:00:00+0000]", &t1) == -1);
  assert(parse_pacman_log_ts("[2026-11-13T12:60:00+0000]", &t1) == -1);
  assert(parse_pacman_log_ts("[2026-11-13T12:00:00+2500]", &t1) == -1);
}

static void test_str_vec(void) {
  struct str_vec v = {NULL, 0, 0};
  str_vec_add_unique(&v, "alpha");
  str_vec_add_unique(&v, "beta");
  str_vec_add_unique(&v, "alpha");
  assert(v.count == 2);
  assert(strcmp(v.items[0], "alpha") == 0);
  assert(strcmp(v.items[1], "beta") == 0);
  str_vec_free(&v);
  assert(v.items == NULL && v.count == 0 && v.cap == 0);
}

static void test_tx_delta(void) {
  const char *log_delta =
      "[2026-11-13T13:21:22+0200] [ALPM] upgraded llvm (23.1-1 -> 23.2-1)\n"
      "[2026-11-13T13:21:24+0200] [ALPM] upgraded linux (7.2-1 -> 7.3-1)\n"
      "[2026-11-13T13:21:25+0200] [ALPM] upgraded systemd (258-1 -> 259-1)\n"
      "[2026-11-13T13:21:25+0200] [ALPM] upgraded linux (7.3-1 -> 7.3-2)\n"
      "[2026-11-13T13:21:26+0200] [ALPM] installed libfoo (1.0-1)\n"
      "[2026-11-13T13:21:27+0200] [ALPM] removed oldpkg (0.9-1)\n";

  struct tx_summary tx;
  parse_pacman_log_delta_buf(log_delta, &tx);
  assert(tx.upgraded == 4);
  assert(tx.installed == 1);
  assert(tx.removed == 1);
  assert(strcmp(tx.notable, "linux, systemd") == 0);
}

static void test_parse_checkrebuild_foreign(void) {
  const char *sample = "foreign\textremetuxracer\n"
                       "repo\tsomepkg\n"
                       "foreign     viber  \n"
                       "  foreign\tmkvtoolnix-git\r\n"
                       "foreign\textremetuxracer\n"
                       "other\tignored\n";
  struct str_vec out = {NULL, 0, 0};
  size_t n = parse_checkrebuild_foreign(sample, &out);
  assert(n == 3 && out.count == 3);
  assert(strcmp(out.items[0], "extremetuxracer") == 0);
  assert(strcmp(out.items[1], "viber") == 0);
  assert(strcmp(out.items[2], "mkvtoolnix-git") == 0);
  str_vec_free(&out);

  struct str_vec empty = {NULL, 0, 0};
  assert(parse_checkrebuild_foreign("", &empty) == 0);
  assert(parse_checkrebuild_foreign("repo\tonlyrepo\n", &empty) == 0);
  str_vec_free(&empty);
}

static void test_checkrebuild_missing_for_pkg(void) {
  const char *vbuf =
      "foreign\tmkvtoolnix-git\n"
      "\n"
      "ldd /usr/bin/mkvtoolnix-gui\n"
      "\n"
      "\tlibcmark.so.0.31.2 => not found\n"
      "\tlibcmark.so.0.31.2 => not found\n"
      "foreign\tother-pkg\n"
      "\tlibfoo.so.1 => not found\n";
  char sig[256];
  assert(parse_checkrebuild_missing_for_pkg(vbuf, "mkvtoolnix-git", sig,
                                            sizeof(sig)) == 1);
  assert(strcmp(sig, "libcmark.so.0.31.2") == 0);

  assert(parse_checkrebuild_missing_for_pkg(vbuf, "other-pkg", sig,
                                            sizeof(sig)) == 1);
  assert(strcmp(sig, "libfoo.so.1") == 0);

  assert(parse_checkrebuild_missing_for_pkg(vbuf, "clean-pkg", sig,
                                            sizeof(sig)) == 0);
  assert(sig[0] == '\0');
}

static void test_cache_dir_buf(void) {
  char dir[PATH_MAX];
  parse_pacman_cache_dir_buf(
      "# CacheDir = /ignored/path\nCacheDir = /mnt/pkgcache/ \n", dir,
      sizeof(dir));
  assert(strcmp(dir, "/mnt/pkgcache") == 0);

  parse_pacman_cache_dir_buf("[options]\nColor\n", dir, sizeof(dir));
  assert(strcmp(dir, "/var/cache/pacman/pkg") == 0);
}

static void test_xml_and_rfc2822(void) {
  const char *xml =
      "<item><title>GRUB &amp; &quot;Boot&quot; &lt;2.12&gt;</title>"
      "<pubDate>Wed, 21 Oct 2026 13:58:42 +0000</pubDate></item>";
  char title[128], pub[64];
  assert(extract_xml_tag(xml, xml + strlen(xml), "<title>", "</title>", title,
                         sizeof(title)) == 0);
  assert(strcmp(title, "GRUB & \"Boot\" <2.12>") == 0);

  const char *cdata_xml =
      "<item><title><![CDATA[Arch&#8217;s &#8212; &#x27;Test&#x27;]]></title></item>";
  assert(extract_xml_tag(cdata_xml, cdata_xml + strlen(cdata_xml), "<title>",
                         "</title>", title, sizeof(title)) == 0);
  assert(strcmp(title, "Arch's - 'Test'") == 0);

  assert(extract_xml_tag(xml, xml + strlen(xml), "<pubDate>", "</pubDate>", pub,
                         sizeof(pub)) == 0);
  time_t t_utc = parse_rfc2822_date(pub);
  time_t t_plus2 = parse_rfc2822_date("Wed, 21 Oct 2026 15:58:42 +0200");
  assert(t_utc > 0 && t_utc == t_plus2);
  assert(parse_rfc2822_date("not a date") == 0);
}

static void test_smart_output_parser(void) {
  const char *ata =
      "SMART overall-health self-assessment test result: PASSED\n"
      "  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  "
      "Always       -       2\n"
      "194 Temperature_Celsius     0x0022   062   050   000    Old_age   "
      "Always       -       38\n"
      "231 SSD_Life_Left           0x0013   091   091   010    Pre-fail  "
      "Always       -       9\n";
  struct smart_info si;
  parse_smart_output(ata, &si);
  assert(si.seen == 1 && si.health == 1);
  assert(si.realloc_ct == 2 && si.temp == 38 && si.wear_left == 91);

  const char *nvme =
      "SMART overall-health self-assessment test result: PASSED\n"
      "Critical Warning:                   0x00\n"
      "Temperature:                        43 Celsius\n"
      "Available Spare:                    100%\n"
      "Available Spare Threshold:          10%\n"
      "Percentage Used:                    39%\n"
      "Power On Hours:                     1,234\n"
      "Media and Data Integrity Errors:    5\n";
  parse_smart_output(nvme, &si);
  assert(si.seen == 1 && si.health == 1 && si.crit_warn == 0);
  assert(si.temp == 43 && si.spare == 100 && si.spare_thr == 10);
  assert(si.pct_used == 39 && si.poh == 1234 && si.media_err == 5);
}

static void test_cgroup_unit(void) {
  char unit[128];
  int is_user = 0;

  assert(parse_cgroup_unit("0::/system.slice/sshd.service\n", unit,
                           sizeof(unit), &is_user) == 1);
  assert(strcmp(unit, "sshd.service") == 0 && is_user == 0);

  assert(parse_cgroup_unit(
             "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
             "pipewire.service\n",
             unit, sizeof(unit), &is_user) == 1);
  assert(strcmp(unit, "pipewire.service") == 0 && is_user == 1);

  assert(parse_cgroup_unit(
             "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
             "app-gnome-firefox-123.scope\n",
             unit, sizeof(unit), &is_user) == 0);

  assert(parse_cgroup_unit("0::/user.slice/user-1000.slice/user@1000.service\n",
                           unit, sizeof(unit), &is_user) == 0);
}

static void test_uki_matching(void) {
  assert(uki_name_matches_kernel("arch-linux.efi", "linux", "7.3.6-arch1-2") ==
         1);
  assert(uki_name_matches_kernel("arch-linux-fallback.efi", "linux",
                                 "7.3.6-arch1-2") == 1);
  assert(uki_name_matches_kernel("arch-linux-lts.efi", "linux",
                                 "7.3.6-arch1-2") == 0);
  assert(uki_name_matches_kernel("arch-linux-zen.efi", "linux",
                                 "7.3.6-arch1-2") == 0);
  assert(uki_name_matches_kernel("arch-linux-lts.efi", "linux-lts",
                                 "6.12.9-1-lts") == 1);
  assert(uki_name_matches_kernel("arch-7.3.6-arch1-2.efi", "linux",
                                 "7.3.6-arch1-2") == 1);
  assert(uki_name_matches_kernel("arch-linux.img", "linux", "7.3.6-arch1-2") ==
         0);
}

static void test_fwupd_json_parser(void) {
  assert(count_fwupd_pending_json("{\"Devices\": []}") == 0);
  assert(count_fwupd_pending_json(
             "{\"Devices\": [{\"Name\":\"SSD\",\"Releases\": []}]}") == 0);
  assert(count_fwupd_pending_json(
             "{\"Devices\": [{\"Name\":\"SSD\",\"Releases\": [{\"Version\":"
             "\"2.0\"}]}, {\"Name\":\"BIOS\",\"Releases\": []},"
             "{\"Name\":\"Dock\",\"Desc\":\"mentions \\\"Releases\\\": [{}]\","
             "\"Releases\": [{\"Version\":\"1.1\"}]}]}") == 2);
}

static void test_core_reboot_pkg(void) {
  int full = -1;
  assert(is_core_reboot_pkg("linux", &full) == 1 && full == 1);
  assert(is_core_reboot_pkg("linux-firmware-amdgpu", &full) == 1 && full == 1);
  assert(is_core_reboot_pkg("amd-ucode", &full) == 1 && full == 1);
  assert(is_core_reboot_pkg("dracut", &full) == 1 && full == 1);
  assert(is_core_reboot_pkg("nvidia-open-dkms", &full) == 1 && full == 1);

  assert(is_core_reboot_pkg("systemd", &full) == 1 && full == 0);
  assert(is_core_reboot_pkg("glibc", &full) == 1 && full == 0);
  assert(is_core_reboot_pkg("dbus-broker", &full) == 1 && full == 0);
  assert(is_core_reboot_pkg("mesa", &full) == 1 && full == 0);

  assert(is_core_reboot_pkg("vim", &full) == 0 && full == 0);
  assert(is_core_reboot_pkg("firefox", &full) == 0 && full == 0);
}

static void test_smart_false_positive_guard(void) {
  struct smart_info si;
  parse_smart_output("SMART support is: Unavailable - device lacks SMART\n"
                     "512 bytes logical\n"
                     "2026-12-06 probe line\n",
                     &si);
  assert(si.seen == 0);
}

static void test_config_and_reboot_args(void) {
  struct upgrade_cfg cfg;
  cfg_init_defaults(&cfg);
  assert(cfg.reboot == REBOOT_MODE_ASK);
  assert(cfg.reboot_delay == 15);
  assert(cfg.keep_cache_versions == 2);
  assert(cfg.journal_cap_mib == 500);
  assert(cfg.restart_services == 1);
  assert(cfg.apply_firmware == 0);

  const char *conf = "# Comment\n"
                     "reboot = soft\n"
                     "reboot_delay = 8\n"
                     "keep_cache = 3\n"
                     "journal_cap_mib = 250\n"
                     "restart_services = no\n"
                     "firmware = yes\n"
                     "aur = off\n"
                     "color = never\n";
  parse_config_buf(conf, &cfg);
  assert(cfg.reboot == REBOOT_MODE_SOFT);
  assert(cfg.reboot_delay == 8);
  assert(cfg.keep_cache_versions == 3);
  assert(cfg.journal_cap_mib == 250);
  assert(cfg.restart_services == 0);
  assert(cfg.apply_firmware == 1);
  assert(cfg.skip_aur == 1);
  assert(cfg.color == COLOR_NEVER);

  assert(parse_reboot_mode_arg("+12", &cfg) == 0);
  assert(cfg.reboot == REBOOT_MODE_SCHEDULE && cfg.reboot_schedule_min == 12);
  assert(parse_reboot_mode_arg("auto", &cfg) == 0 &&
         cfg.reboot == REBOOT_MODE_AUTO);
  assert(parse_reboot_mode_arg("recommended", &cfg) == 0 &&
         cfg.reboot == REBOOT_MODE_RECOMMENDED);
  assert(parse_reboot_mode_arg("never", &cfg) == 0 &&
         cfg.reboot == REBOOT_MODE_NEVER);
  assert(parse_reboot_mode_arg("bogus", &cfg) == -1);
}

static void test_capture_timeout(void) {
  char buf[64];
  int rc = 0;
  char *const ok_cmd[] = {"true", NULL};
  assert(capture_cmd_output_timeout(ok_cmd, buf, sizeof(buf), &rc, 5) == 0);
  assert(rc == 0);

  char *const slow_cmd[] = {"sleep", "5", NULL};
  assert(capture_cmd_output_timeout(slow_cmd, buf, sizeof(buf), &rc, 1) == -1);
}

static void test_bls_and_loader_conf(void) {
  char kver[128];
  const char *mid = "3798e01c31d449a2bc2c58d251f3d415";

  assert(extract_bls_entry_kver(
             mid, "/3798e01c31d449a2bc2c58d251f3d415/7.3.6-arch1-2/linux",
             "7.3.6-arch1-2-fallback", kver, sizeof(kver)) == 1);
  assert(strcmp(kver, "7.3.6-arch1-2") == 0);

  assert(extract_bls_entry_kver(mid, "/vmlinuz-linux", "7.3.7-arch1-1-fallback",
                                kver, sizeof(kver)) == 1);
  assert(strcmp(kver, "7.3.7-arch1-1") == 0);

  assert(extract_bls_entry_kver(mid, "/vmlinuz-linux", "", kver,
                                sizeof(kver)) == 0);
  assert(extract_bls_entry_kver(mid, "/other-machine/7.3.6-arch1-2/linux",
                                "../bad", kver, sizeof(kver)) == 0);

  char def[256];
  const char *lc = "# comment\n"
                   "default 3798e01c31d449a2bc2c58d251f3d415-6.16.7-arch1-1.conf\n"
                   "timeout 5\n"
                   "console-mode auto\n";
  assert(parse_loader_conf_default(lc, def, sizeof(def)) == 1);
  assert(strcmp(def,
                "3798e01c31d449a2bc2c58d251f3d415-6.16.7-arch1-1.conf") == 0);

  const char *lc2 = "default old.conf\ndefault \"@saved\"\n";
  assert(parse_loader_conf_default(lc2, def, sizeof(def)) == 1);
  assert(strcmp(def, "@saved") == 0);

  assert(parse_loader_conf_default("timeout 5\nconsole-mode auto\n", def,
                                   sizeof(def)) == 0);
}

static void test_self_update_helpers(void) {
  char ver[32];
  assert(parse_github_release_tag(
             "{\"tag_name\":\"v3.5.0\",\"name\":\"v3.5.0\"}", ver,
             sizeof(ver)) == 0);
  assert(strcmp(ver, "3.5.0") == 0);

  assert(parse_github_release_tag("{\"tag_name\":\"3.5.1-rc1\"}", ver,
                                  sizeof(ver)) == 0);
  assert(strcmp(ver, "3.5.1-rc1") == 0);

  // Reject path traversal, shell metacharacters, or non-version tags
  assert(parse_github_release_tag("{\"tag_name\":\"v3.5..0\"}", ver,
                                  sizeof(ver)) == -1);
  assert(parse_github_release_tag("{\"tag_name\":\"v1.0/../../etc\"}", ver,
                                  sizeof(ver)) == -1);
  assert(parse_github_release_tag("{\"tag_name\":\"v1.0;rm -rf /\"}", ver,
                                  sizeof(ver)) == -1);
  assert(parse_github_release_tag("{\"tag_name\":\"latest\"}", ver,
                                  sizeof(ver)) == -1);

  char prefix[PATH_MAX];
  assert(detect_self_prefix("/usr/local/bin/paczen", prefix, sizeof(prefix)) ==
         0);
  assert(strcmp(prefix, "/usr/local") == 0);
  assert(detect_self_prefix("/home/john/.local/bin/paczen", prefix,
                            sizeof(prefix)) == 0);
  assert(strcmp(prefix, "/home/john/.local") == 0);
  assert(detect_self_prefix("/usr/bin/paczen", prefix, sizeof(prefix)) == 0);
  assert(strcmp(prefix, "/usr") == 0);
  assert(detect_self_prefix(NULL, prefix, sizeof(prefix)) == 0);
  assert(strcmp(prefix, "/usr/local") == 0);

  struct upgrade_cfg cfg;
  cfg_init_defaults(&cfg);
  assert(cfg.skip_self_update == 0);
  parse_config_buf("self_update = no\n", &cfg);
  assert(cfg.skip_self_update == 1);
}

// Captures combined stdout + stderr of `argv` (with stdin attached to
// /dev/null and optional `env_key=env_val` override) into `out`.
static int run_cli_combined(char *const argv[], const char *env_key,
                            const char *env_val, char *out, size_t out_sz) {
  out[0] = '\0';
  int pfd[2];
  assert(pipe(pfd) == 0);

  fflush(NULL);
  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(pfd[0]);
    dup2(pfd[1], STDOUT_FILENO);
    dup2(pfd[1], STDERR_FILENO);
    if (pfd[1] > STDERR_FILENO)
      close(pfd[1]);
    int devnull = open("/dev/null", O_RDONLY);
    if (devnull >= 0) {
      dup2(devnull, STDIN_FILENO);
      if (devnull > STDERR_FILENO)
        close(devnull);
    }
    if (env_key) {
      if (env_val)
        setenv(env_key, env_val, 1);
      else
        unsetenv(env_key);
    }
    execvp(argv[0], argv);
    _exit(127);
  }

  close(pfd[1]);
  size_t total = 0;
  char drain[256];
  for (;;) {
    ssize_t n = (total + 1 < out_sz)
                    ? read(pfd[0], out + total, out_sz - 1 - total)
                    : read(pfd[0], drain, sizeof(drain));
    if (n > 0) {
      if (total + 1 < out_sz)
        total += (size_t)n;
    } else if (n == 0 || errno != EINTR) {
      break;
    }
  }
  out[total] = '\0';
  close(pfd[0]);

  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
    ;
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void test_cli_integration(const char *cli_bin) {
  if (!cli_bin || access(cli_bin, X_OK) != 0)
    return;

  char out1[4096], out2[4096];
  char expected_ver[64];
  snprintf(expected_ver, sizeof(expected_ver), "paczen %s\n", UPGRADE_VERSION);

  // 1. -v / --version & --help
  assert(run_cli_combined((char *[]){(char *)cli_bin, "-v", NULL}, NULL, NULL,
                          out1, sizeof(out1)) == 0);
  assert(strcmp(out1, expected_ver) == 0);
  assert(run_cli_combined((char *[]){(char *)cli_bin, "--version", NULL}, NULL,
                          NULL, out2, sizeof(out2)) == 0);
  assert(strcmp(out2, expected_ver) == 0);

  assert(run_cli_combined((char *[]){(char *)cli_bin, "--help", NULL}, NULL,
                          NULL, out1, sizeof(out1)) == 0);
  assert(strstr(out1, "--reboot") != NULL);
  assert(strstr(out1, "--cancel-reboot") != NULL);
  assert(strstr(out1, "--self-update") != NULL);
  assert(strstr(out1, "paczen.conf") != NULL);

  // 2. Invalid flags exit non-zero with zero ANSI escapes when piped
  static const char *const bad_single[] = {
      "--bogus-flag",     "--reboot=invalid", "--reboot-delay=999",
      "--reboot-delay=-1", "--color=rainbow"};
  for (size_t i = 0; i < sizeof(bad_single) / sizeof(bad_single[0]); i++) {
    int rc = run_cli_combined(
        (char *[]){(char *)cli_bin, (char *)bad_single[i], NULL}, "NO_COLOR",
        NULL, out1, sizeof(out1));
    assert(rc != 0);
    assert(strchr(out1, '\033') == NULL);
  }
  assert(run_cli_combined(
             (char *[]){(char *)cli_bin, "-c", "--clean-cache", NULL},
             "NO_COLOR", NULL, out1, sizeof(out1)) != 0);
  assert(strchr(out1, '\033') == NULL);
  assert(run_cli_combined(
             (char *[]){(char *)cli_bin, "-c", "--self-update", NULL},
             "NO_COLOR", NULL, out1, sizeof(out1)) != 0);
  assert(strchr(out1, '\033') == NULL);

  // 3. NO_COLOR & --color=never strip ANSI; --color=always preserves ANSI
  assert(run_cli_combined(
             (char *[]){(char *)cli_bin, "--color=auto", "--bogus", NULL},
             "NO_COLOR", "1", out1, sizeof(out1)) != 0);
  assert(strchr(out1, '\033') == NULL);

  assert(run_cli_combined(
             (char *[]){(char *)cli_bin, "--color=never", "--bogus", NULL},
             "NO_COLOR", NULL, out1, sizeof(out1)) != 0);
  assert(strchr(out1, '\033') == NULL);

  assert(run_cli_combined(
             (char *[]){(char *)cli_bin, "--color=always", "--bogus", NULL},
             "NO_COLOR", NULL, out1, sizeof(out1)) != 0);
  assert(strchr(out1, '\033') != NULL);

  // 4. XDG_CONFIG_HOME config loading
  char tmp_tpl[] = "/tmp/paczen-test-XXXXXX";
  char *tmpdir = mkdtemp(tmp_tpl);
  assert(tmpdir != NULL);
  char conf_path[PATH_MAX];
  snprintf(conf_path, sizeof(conf_path), "%s/paczen.conf", tmpdir);
  FILE *cf = fopen(conf_path, "w");
  assert(cf != NULL);
  fputs("reboot = soft\nreboot_delay = 5\nkeep_cache = 3\n"
        "journal_cap_mib = 300\ncolor = never\n",
        cf);
  fclose(cf);

  assert(run_cli_combined((char *[]){(char *)cli_bin, "--version", NULL},
                          "XDG_CONFIG_HOME", tmpdir, out1, sizeof(out1)) == 0);
  assert(strcmp(out1, expected_ver) == 0);
  unlink(conf_path);
  rmdir(tmpdir);
  printf("All paczen CLI integration tests passed!\n");
}

int main(int argc, char *argv[]) {
  test_conf_value();
  test_csv_and_tokens();
  test_json_and_line_helpers();
  test_pacman_log_ts();
  test_str_vec();
  test_tx_delta();
  test_parse_checkrebuild_foreign();
  test_checkrebuild_missing_for_pkg();
  test_cache_dir_buf();
  test_xml_and_rfc2822();
  test_smart_output_parser();
  test_cgroup_unit();
  test_uki_matching();
  test_fwupd_json_parser();
  test_core_reboot_pkg();
  test_smart_false_positive_guard();
  test_config_and_reboot_args();
  test_capture_timeout();
  test_bls_and_loader_conf();
  test_self_update_helpers();
  printf("All paczen unit tests passed!\n");
  if (argc > 1)
    test_cli_integration(argv[1]);
  return 0;
}
