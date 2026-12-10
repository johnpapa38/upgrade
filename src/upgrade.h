#ifndef UPGRADE_H
#define UPGRADE_H

#define _GNU_SOURCE
#include <alpm.h>
#include <alpm_list.h>
#include <ctype.h>
#include <curl/curl.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <glob.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define UPGRADE_VERSION "3.5.0"

// ANSI escape sequences for terminal color output
#define CLR_CYAN "\033[1;36m"
#define CLR_GREEN "\033[1;32m"
#define CLR_YELLOW "\033[1;33m"
#define CLR_RED "\033[1;31m"
#define CLR_MAGENTA "\033[1;35m"
#define CLR_RESET "\033[0m"

// Minimum free disk space (in GiB) required on / and /var/cache/pacman/pkg
#define MIN_FREE_GIB 2.0

// Growable in-memory buffer populated by libcurl's write callback
struct mem_buf {
  char *data;
  size_t size;
};

// Tracks an installed package not found in any configured official sync DB
struct foreign_pkg {
  const char *name;
  const char *ver;
  uint8_t in_aur;      // Set to 1 once confirmed present in AUR RPC results
  uint8_t ignored;     // Set to 1 if matched by IgnorePkg/IgnoreGroup
  uint8_t out_of_date; // Set to 1 if OutOfDate is non-null in AUR RPC
  uint8_t orphaned;    // Set to 1 if AUR RPC reports Maintainer: null
};

// Dynamic array of heap-allocated C strings
struct str_vec {
  char **items;
  size_t count;
  size_t cap;
};

// Summary of package changes parsed from /var/log/pacman.log delta
struct tx_summary {
  size_t upgraded;
  size_t installed;
  size_t removed;
  char notable[256];
};

// Parsed disk SMART attributes (ATA & NVMe)
struct smart_info {
  int seen;   // Any recognisable SMART output at all
  int health; // 1 = PASSED/OK, 0 = FAILED, -1 = unknown
  int wear_left;
  long long realloc_ct, pending, uncorr, crc, poh, media_err, temp;
  long long pct_used, spare, spare_thr, crit_warn;
};

enum color_mode { COLOR_AUTO = 0, COLOR_ALWAYS, COLOR_NEVER };

enum reboot_mode {
  REBOOT_MODE_ASK = 0,
  REBOOT_MODE_AUTO,
  REBOOT_MODE_RECOMMENDED,
  REBOOT_MODE_SOFT,
  REBOOT_MODE_SCHEDULE,
  REBOOT_MODE_NEVER
};

enum reboot_level {
  REBOOT_NONE = 0,
  REBOOT_RECOMMENDED,
  REBOOT_REQUIRED
};

struct reboot_status {
  enum reboot_level level;
  int kernel_updated;
  int needs_full_reboot;
  int core_pkgs_count;
  int sensitive_units_count;
  int fw_pending;
  char running_kernel[128];
  char reasons[512];
};

struct stale_summary {
  size_t total;
  size_t sensitive_core;
  struct str_vec safe_sys_units;
  struct str_vec safe_usr_units;
};

struct upgrade_cfg {
  enum color_mode color;
  enum reboot_mode reboot;
  int reboot_delay;
  int reboot_schedule_min;
  int keep_cache_versions;
  int journal_cap_mib;
  double min_free_gib;
  int skip_aur;
  int skip_flatpak;
  int skip_snap;
  int skip_clean;
  int skip_orphans;
  int skip_snapshot;
  int skip_mirrors;
  int force_mirrors;
  int restart_services;
  int apply_firmware;
  int notify;
  int skip_self_update;
};

// ---- util.c -----------------------------------------------------------------
void cfg_init_defaults(struct upgrade_cfg *cfg);
void parse_config_buf(const char *buf, struct upgrade_cfg *cfg);
void load_user_config(struct upgrade_cfg *cfg);
int parse_reboot_mode_arg(const char *val, struct upgrade_cfg *cfg);
void setup_color_output(enum color_mode mode);
void start_sleep_inhibitor(void);
void stop_sleep_inhibitor(void);
void notify_desktop(const char *title, const char *body, int urgent);
time_t read_boot_time(void);

int run_cmd_status(char *const argv[], int *exit_code);
int run_cmd(char *const argv[]);
ssize_t capture_cmd_output_timeout(char *const argv[], char *buf, size_t buf_sz,
                                   int *exit_code, int timeout_sec);
ssize_t capture_cmd_output(char *const argv[], char *buf, size_t buf_sz,
                           int *exit_code);
int have_cmd(const char *name);
void print_indented_lines(const char *text);
size_t print_capped_lines(const char *text, size_t max_lines);
void print_step(int *step, int total, const char *msg);

char *conf_value(char *line);
int has_csv_opt(const char *csv, const char *opt);
const char *skip_tokens(const char *s, int n);
int parse_first_int(const char *s, long long *out);
const char *line_after(const char *line, const char *key);
int read_small_file(const char *path, char *buf, size_t sz);
const char *find_json_field(const char *start, const char *end,
                            const char *key);
int extract_json_str(const char *start, const char *end, const char *key,
                     char *out, size_t out_sz);
int parse_pacman_log_ts(const char *line, time_t *out);

void str_vec_add_unique(struct str_vec *v, const char *s);
void str_vec_free(struct str_vec *v);
int cmp_cstr_ptr(const void *a, const void *b);

size_t write_cb(void *contents, size_t size, size_t nmemb, void *userp);
int acquire_sudo(void);
void stop_sudo_keepalive(void);

// ---- telemetry.c ------------------------------------------------------------
int find_active_pkg_manager(char *comm_out, size_t comm_sz, pid_t *pid_out);
int check_pacman_lock(int check_only);
void check_pacman_keyring(void);
int check_network_online(void);
void check_mirrorlist_health(int check_only);
int refresh_mirrors_if_needed(int force);
int detect_pending_keyrings(struct str_vec *out);
int parse_github_release_tag(const char *json, char *ver_out, size_t ver_sz);
int detect_self_prefix(const char *self_exe, char *prefix_out,
                       size_t prefix_sz);
int is_paczen_pacman_managed(void);
int self_update_paczen(const char *self_exe, int check_only, int explicit_cmd);
time_t parse_rfc2822_date(const char *s);
int extract_xml_tag(const char *start, const char *end, const char *open_tag,
                    const char *close_tag, char *out, size_t out_sz);
void run_alpm_telemetry(int check_only, int has_aur_helper,
                        struct str_vec *keyrings_out, size_t *fresh_news_out);

// ---- cache.c ----------------------------------------------------------------
void parse_pacman_cache_dir_buf(const char *buf, char *out, size_t out_sz);
void get_pacman_cache_dir(char *out, size_t out_sz);
int sweep_orphans(int assume_yes);
int clean_pacman_cache(int keep_versions);
void clean_aur_cache(int keep_versions);
void clean_systemd_journal(int check_only, int cap_mib);

// ---- packages.c -------------------------------------------------------------
int check_package_database(void);
int check_dkms_status(int check_only);
void check_arch_audit(void);
size_t parse_checkrebuild_foreign(const char *buf, struct str_vec *out);
int parse_checkrebuild_missing_for_pkg(const char *vbuf, const char *pkg,
                                       char *out, size_t out_sz);
void check_rebuilds(const char *aur_helper, int check_only);
int count_fwupd_pending_json(const char *json);
int check_firmware_updates(void);
int apply_firmware_updates(void);
void check_flatpak_updates(void);
void check_snap_updates(void);
int uki_name_matches_kernel(const char *fname, const char *pkgbase,
                            const char *kver);
int extract_bls_entry_kver(const char *machine_id, const char *linux_path,
                           const char *version, char *kver_out,
                           size_t kver_sz);
int parse_loader_conf_default(const char *buf, char *out, size_t out_sz);
int check_boot_integrity(int check_only);
int check_bootloader_health(int check_only);
size_t scan_pacnew_files(void);
void check_shadowed_paths(void);
void pre_upgrade_snapshot(int check_only);

// ---- systemd_health.c -------------------------------------------------------
void reload_systemd_daemons(void);
int check_systemd_health(void);
void check_boot_coredumps(void);
void check_boot_performance(void);

// ---- hardware.c -------------------------------------------------------------
int check_disk_space(const char *path, double min_gib);
int check_boot_mounts(int check_only);
int is_on_ac_power(void);
int check_battery_preflight(int check_only, int assume_yes);
void parse_smart_output(const char *buf, struct smart_info *si);
void check_hardware_health(int check_only);

// ---- sysinfo.c --------------------------------------------------------------
int is_core_reboot_pkg(const char *pkg, int *needs_full_out);
void assess_reboot_status(struct reboot_status *out, int sensitive_core_stale,
                          int fw_pending);
void print_reboot_status(const struct reboot_status *st);
void check_kernel_reboot(void);
int handle_reboot_control(const struct reboot_status *st,
                          const struct upgrade_cfg *cfg, int safety_ok);
int cancel_scheduled_reboot(void);
int parse_cgroup_unit(const char *cgroup_buf, char *unit_out, size_t unit_sz,
                      int *is_user_out);
void check_stale_libs_detailed(struct stale_summary *out);
void check_stale_libs(void);
void restart_safe_stale_services(const struct stale_summary *st);
void restart_safe_user_stale_services(void);
void print_sys_summary(void);
off_t get_pacman_log_offset(void);
void parse_pacman_log_delta_buf(const char *buf, struct tx_summary *out);
void summarize_pacman_log_delta(off_t start_offset, struct tx_summary *out);

#endif // UPGRADE_H
