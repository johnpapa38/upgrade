#include "upgrade.h"

// Forks and executes an external command, waiting for it to finish.
// Retries waitpid() if interrupted by a signal (EINTR).
// Populates `*exit_code` (if non-NULL) with the child's raw exit status (or -1
// if signalled/error). Returns 0 on exit status 0, -2 if interrupted by
// SIGINT/SIGTERM, or -1 on any other non-zero exit / error.
int run_cmd_status(char *const argv[], int *exit_code) {
  if (exit_code)
    *exit_code = -1;
  // Flush our buffered output first so it stays ordered with the child's
  // output when stdout is a pipe or log file (e.g. `upgrade | tee log`)
  fflush(NULL);

  // Ignore SIGINT/SIGQUIT in the parent while the foreground child runs so
  // Ctrl+C lets pacman/yay clean up db.lck and lets upgrade exit via atexit.
  struct sigaction sa_ign, old_int, old_quit;
  memset(&sa_ign, 0, sizeof(sa_ign));
  sa_ign.sa_handler = SIG_IGN;
  sigemptyset(&sa_ign.sa_mask);
  int have_int = (sigaction(SIGINT, &sa_ign, &old_int) == 0);
  int have_quit = (sigaction(SIGQUIT, &sa_ign, &old_quit) == 0);

  pid_t pid = fork();
  if (pid < 0) {
    perror("fork");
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
    execvp(argv[0], argv);
    perror(argv[0]);
    _exit(127);
  }
  int status;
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
    int code = WEXITSTATUS(status);
    if (exit_code)
      *exit_code = code;
    if (code == 0)
      return 0;
    if (code == 128 + SIGINT || code == 128 + SIGTERM)
      return -2;
  }
  return -1;
}

int run_cmd(char *const argv[]) { return run_cmd_status(argv, NULL); }

// Executes `argv` with `LC_ALL=C`, capturing stdout into `buf`
// (null-terminated) while routing stderr to /dev/null. If `timeout_sec > 0`,
// kills the child if it runs past the deadline so a hung probe (e.g. dying
// disk in smartctl or stalled network remote-ls) never blocks indefinitely.
// Returns bytes captured (>= 0), or -1 on error/timeout.
ssize_t capture_cmd_output_timeout(char *const argv[], char *buf, size_t buf_sz,
                                   int *exit_code, int timeout_sec) {
  if (buf_sz == 0)
    return -1;
  buf[0] = '\0';
  if (exit_code)
    *exit_code = -1;

  int pfd[2];
  if (pipe(pfd) != 0)
    return -1;

  fflush(NULL);
  pid_t pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return -1;
  }
  if (pid == 0) {
    close(pfd[0]);
    dup2(pfd[1], STDOUT_FILENO);
    if (pfd[1] > STDOUT_FILENO)
      close(pfd[1]);
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
      dup2(devnull, STDIN_FILENO);
      dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO)
        close(devnull);
    }
    setenv("LC_ALL", "C", 1);
    execvp(argv[0], argv);
    _exit(127);
  }

  close(pfd[1]);
  size_t total = 0;
  char drain[512];
  int timed_out = 0;

  struct timespec deadline = {0, 0};
  if (timeout_sec > 0) {
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += timeout_sec;
  }

  for (;;) {
    if (timeout_sec > 0) {
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      long rem_ms = (deadline.tv_sec - now.tv_sec) * 1000L +
                    (deadline.tv_nsec - now.tv_nsec) / 1000000L;
      if (rem_ms <= 0) {
        timed_out = 1;
        break;
      }
      struct pollfd pf = {.fd = pfd[0], .events = POLLIN};
      int prc = poll(&pf, 1, rem_ms > INT_MAX ? INT_MAX : (int)rem_ms);
      if (prc == 0) {
        timed_out = 1;
        break;
      }
      if (prc < 0) {
        if (errno == EINTR)
          continue;
        break;
      }
    }

    ssize_t n;
    if (total + 1 < buf_sz)
      n = read(pfd[0], buf + total, buf_sz - 1 - total);
    else
      n = read(pfd[0], drain, sizeof(drain));
    if (n > 0) {
      if (total + 1 < buf_sz)
        total += (size_t)n;
    } else if (n == 0) {
      break;
    } else if (errno != EINTR) {
      break;
    }
  }
  buf[total] = '\0';
  close(pfd[0]);

  if (timed_out) {
    kill(pid, SIGTERM);
    struct timespec grace = {0, 200000000L}; // 200 ms grace
    int status = 0;
    if (waitpid(pid, &status, WNOHANG) <= 0) {
      nanosleep(&grace, NULL);
      if (waitpid(pid, &status, WNOHANG) <= 0) {
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
          ;
      }
    }
    buf[0] = '\0';
    return -1;
  }

  int status;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR)
      return -1;
  }
  if (exit_code && WIFEXITED(status))
    *exit_code = WEXITSTATUS(status);
  return (ssize_t)total;
}

ssize_t capture_cmd_output(char *const argv[], char *buf, size_t buf_sz,
                           int *exit_code) {
  return capture_cmd_output_timeout(argv, buf, buf_sz, exit_code, 30);
}

// Returns 1 if `name` resolves to an executable somewhere in $PATH
int have_cmd(const char *name) {
  const char *path = getenv("PATH");
  if (!path || !*path)
    path = "/usr/local/bin:/usr/bin:/bin";

  char buf[PATH_MAX];
  size_t name_len = strlen(name);
  const char *p = path;
  for (;;) {
    const char *colon = strchr(p, ':');
    size_t len = colon ? (size_t)(colon - p) : strlen(p);
    if (len > 0 && len + 1 + name_len < sizeof(buf)) {
      memcpy(buf, p, len);
      buf[len] = '/';
      memcpy(buf + len + 1, name, name_len + 1);
      struct stat st;
      if (stat(buf, &st) == 0 && S_ISREG(st.st_mode) && access(buf, X_OK) == 0)
        return 1;
    }
    if (!colon)
      return 0;
    p = colon + 1;
  }
}

void print_indented_lines(const char *text) {
  const char *p = text;
  while (*p != '\0') {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    if (len > 0 && p[len - 1] == '\r')
      len--;
    if (len > 0)
      printf("    %.*s\n", (int)len, p);
    if (!nl)
      break;
    p = nl + 1;
  }
}

// Prints at most `max_lines` non-empty lines of `text`, indented.
size_t print_capped_lines(const char *text, size_t max_lines) {
  size_t total = 0;
  for (const char *p = text; *p != '\0';) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    if (len > 0 && p[len - 1] == '\r')
      len--;
    if (len > 0) {
      if (total < max_lines)
        printf("    %.*s\n", len > 170 ? 170 : (int)len, p);
      total++;
    }
    if (!nl)
      break;
    p = nl + 1;
  }
  if (total > max_lines)
    printf("    ... and %zu more\n", total - max_lines);
  return total;
}

// Prints a numbered pipeline stage header, e.g. ":: [2/6] Updating ..."
void print_step(int *step, int total, const char *msg) {
  printf(CLR_CYAN "\n:: [%d/%d] %s\n" CLR_RESET, ++*step, total, msg);
}

// Returns the trimmed value of a "Key = Value" config line (modified in
// place), or NULL if the line has no '=' or an empty value.
char *conf_value(char *line) {
  char *v = strchr(line, '=');
  if (!v)
    return NULL;
  v++;
  while (*v == ' ' || *v == '\t')
    v++;
  v[strcspn(v, "\r\n")] = '\0';
  size_t n = strlen(v);
  while (n > 0 && (v[n - 1] == ' ' || v[n - 1] == '\t'))
    v[--n] = '\0';
  return (*v != '\0') ? v : NULL;
}

// Returns 1 if `opt` appears as an exact comma-separated token in `csv`.
int has_csv_opt(const char *csv, const char *opt) {
  size_t olen = strlen(opt);
  const char *p = csv;
  while (*p != '\0') {
    const char *comma = strchr(p, ',');
    size_t len = comma ? (size_t)(comma - p) : strlen(p);
    if (len == olen && strncmp(p, opt, olen) == 0)
      return 1;
    if (!comma)
      break;
    p = comma + 1;
  }
  return 0;
}

// Returns a pointer just past the first `n` whitespace-delimited tokens.
const char *skip_tokens(const char *s, int n) {
  while (n-- > 0) {
    while (*s == ' ' || *s == '\t')
      s++;
    while (*s != '\0' && *s != ' ' && *s != '\t')
      s++;
  }
  return s;
}

// Parses the first run of digits in `s`, ignoring ',' thousands separators.
int parse_first_int(const char *s, long long *out) {
  while (*s != '\0' && !isdigit((unsigned char)*s))
    s++;
  if (*s == '\0')
    return 0;
  long long v = 0;
  while (isdigit((unsigned char)*s) || *s == ',') {
    if (*s != ',') {
      if (v > (LLONG_MAX - 9) / 10)
        break; // saturate instead of overflowing
      v = v * 10 + (*s - '0');
    }
    s++;
  }
  *out = v;
  return 1;
}

// If `line` (after leading blanks) starts with `key`, returns the text after
// it, otherwise NULL.
const char *line_after(const char *line, const char *key) {
  while (*line == ' ' || *line == '\t')
    line++;
  size_t k = strlen(key);
  return strncmp(line, key, k) == 0 ? line + k : NULL;
}

// Reads the first line of a small sysfs/procfs file, trimmed.
int read_small_file(const char *path, char *buf, size_t sz) {
  FILE *fp = fopen(path, "r");
  if (!fp)
    return -1;
  if (!fgets(buf, (int)sz, fp)) {
    fclose(fp);
    return -1;
  }
  fclose(fp);
  buf[strcspn(buf, "\r\n")] = '\0';
  return 0;
}

// Depth- and string-aware JSON field lookup inside an object slice
// `[start, end)` (where `*start == '{'` or `start` is inside an object).
// `key` may be passed either as `"Name"` or `"\"Name\":"` / `"\"Name\""`.
// Returns a pointer to the start of the field's JSON value (after `:` and
// whitespace), or NULL if no matching top-level key exists in the object.
const char *find_json_field(const char *start, const char *end,
                            const char *key) {
  if (!start || !end || start >= end || !key || !*key)
    return NULL;

  // Normalize key by stripping optional leading '"' and trailing '":' / '"'
  const char *k = key;
  size_t klen = strlen(k);
  if (klen > 0 && k[0] == '"') {
    k++;
    klen--;
  }
  if (klen > 0 && k[klen - 1] == ':')
    klen--;
  if (klen > 0 && k[klen - 1] == '"')
    klen--;
  if (klen == 0)
    return NULL;

  int depth = 0;
  int in_str = 0;
  const char *p = start;
  if (*p == '{') {
    depth = 1;
    p++;
  } else {
    depth = 1;
  }

  while (p < end) {
    if (in_str) {
      if (*p == '\\' && p + 1 < end)
        p += 2;
      else if (*p == '"') {
        in_str = 0;
        p++;
      } else {
        p++;
      }
      continue;
    }

    if (*p == '{' || *p == '[') {
      depth++;
      p++;
      continue;
    }
    if (*p == '}' || *p == ']') {
      depth--;
      if (depth <= 0)
        break;
      p++;
      continue;
    }

    if (*p == '"') {
      const char *str_start = p + 1;
      p++;
      while (p < end) {
        if (*p == '\\' && p + 1 < end)
          p += 2;
        else if (*p == '"')
          break;
        else
          p++;
      }
      if (p >= end)
        break;
      size_t slen = (size_t)(p - str_start);
      p++; // skip closing '"'

      if (depth == 1) {
        const char *q = p;
        while (q < end &&
               (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n'))
          q++;
        if (q < end && *q == ':') {
          q++;
          while (q < end &&
                 (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n'))
            q++;
          if (slen == klen && memcmp(str_start, k, klen) == 0)
            return q;
          p = q;
        }
      }
      continue;
    }
    p++;
  }
  return NULL;
}

// Depth-aware JSON string extractor for a bounded object slice `[start, end)`.
// Matches only real top-level object keys (never substrings inside values) and
// decodes standard JSON escape sequences.
int extract_json_str(const char *start, const char *end, const char *key,
                     char *out, size_t out_sz) {
  if (!out || out_sz == 0)
    return -1;
  const char *p = find_json_field(start, end, key);
  if (!p || p >= end || *p != '"')
    return -1;

  p++;
  size_t i = 0;
  while (p < end && *p != '"' && i + 1 < out_sz) {
    if (*p == '\\' && (p + 1) < end) {
      p++;
      switch (*p) {
      case 'n':
        out[i++] = '\n';
        break;
      case 'r':
        out[i++] = '\r';
        break;
      case 't':
        out[i++] = '\t';
        break;
      default:
        out[i++] = *p;
        break;
      }
      p++;
    } else {
      out[i++] = *p++;
    }
  }
  out[i] = '\0';
  return 0;
}

// Parses a pacman.log timestamp prefix `[YYYY-MM-DDTHH:MM:SS+HHMM]` into UTC
// time_t. Returns 0 on success, -1 on mismatch.
int parse_pacman_log_ts(const char *line, time_t *out) {
  if (!line || line[0] != '[')
    return -1;
  int y, mo, d, H, M, S, tzh, tzm;
  char tzs;
  if (sscanf(line, "[%d-%d-%dT%d:%d:%d%c%2d%2d]", &y, &mo, &d, &H, &M, &S, &tzs,
             &tzh, &tzm) != 9)
    return -1;
  if ((tzs != '+' && tzs != '-') || mo < 1 || mo > 12 || d < 1 || d > 31 ||
      H < 0 || H > 23 || M < 0 || M > 59 || S < 0 || S > 60 || tzh < 0 ||
      tzh > 23 || tzm < 0 || tzm > 59)
    return -1;
  struct tm tm;
  memset(&tm, 0, sizeof(tm));
  tm.tm_year = y - 1900;
  tm.tm_mon = mo - 1;
  tm.tm_mday = d;
  tm.tm_hour = H;
  tm.tm_min = M;
  tm.tm_sec = S;
  time_t t = timegm(&tm);
  if (t == (time_t)-1)
    return -1;
  long off = (long)tzh * 3600L + (long)tzm * 60L;
  *out = (tzs == '-') ? (t + off) : (t - off);
  return 0;
}

void str_vec_add_unique(struct str_vec *v, const char *s) {
  for (size_t i = 0; i < v->count; i++) {
    if (strcmp(v->items[i], s) == 0)
      return;
  }
  if (v->count == v->cap) {
    size_t ncap = v->cap ? v->cap * 2 : 16;
    char **tmp = realloc(v->items, ncap * sizeof(char *));
    if (!tmp)
      return;
    v->items = tmp;
    v->cap = ncap;
  }
  char *dup = strdup(s);
  if (dup)
    v->items[v->count++] = dup;
}

void str_vec_free(struct str_vec *v) {
  if (!v)
    return;
  for (size_t i = 0; i < v->count; i++)
    free(v->items[i]);
  free(v->items);
  v->items = NULL;
  v->count = 0;
  v->cap = 0;
}

int cmp_cstr_ptr(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}

// libcurl write callback: appends incoming HTTP response chunks into a
// null-terminated mem_buf on the heap.
size_t write_cb(void *contents, size_t size, size_t nmemb, void *userp) {
  if (nmemb != 0 && size > SIZE_MAX / nmemb)
    return 0;
  size_t realsize = size * nmemb;
  struct mem_buf *mem = (struct mem_buf *)userp;

  // Cap single HTTP response at 16 MiB to guard against runaway feeds
  if (realsize > 16U * 1024U * 1024U ||
      mem->size > 16U * 1024U * 1024U - realsize)
    return 0;

  char *ptr = realloc(mem->data, mem->size + realsize + 1);
  if (!ptr)
    return 0;

  mem->data = ptr;
  memcpy(&(mem->data[mem->size]), contents, realsize);
  mem->size += realsize;
  mem->data[mem->size] = '\0';
  return realsize;
}

// PID of the background sudo keep-alive child (-1 when not running)
static pid_t g_sudo_keepalive = -1;

void stop_sudo_keepalive(void) {
  if (g_sudo_keepalive > 0) {
    kill(g_sudo_keepalive, SIGTERM);
    while (waitpid(g_sudo_keepalive, NULL, 0) < 0 && errno == EINTR)
      ;
    g_sudo_keepalive = -1;
  }
}

// Obtains sudo rights once for the whole run: reuses a still-valid sudo
// timestamp if there is one, otherwise sudo prompts the user for their
// password a single time. A background child then refreshes the timestamp
// every 50 s, so yay/paru/makepkg, pacman, flatpak, snap and cache cleanup
// never re-prompt mid-run (long AUR builds easily exceed sudo's 5 min default).
// The password is handled entirely by sudo; upgrade never sees or stores it.
int acquire_sudo(void) {
  int rc = -1;
  char dummy[64];
  char *const sudo_check[] = {"sudo", "-n", "-v", NULL};
  capture_cmd_output(sudo_check, dummy, sizeof(dummy), &rc);
  if (rc != 0) {
    printf(CLR_CYAN "\n:: Requesting sudo privileges (asked at most once per "
                    "run)...\n" CLR_RESET);
    char *const sudo_validate[] = {"sudo", "-v", NULL};
    if (run_cmd(sudo_validate) != 0)
      return -1;
  }

  if (g_sudo_keepalive > 0)
    return 0;

  pid_t parent = getpid();
  fflush(NULL);
  pid_t pid = fork();
  if (pid < 0)
    return 0; // Non-fatal: sudo may simply re-prompt later
  if (pid == 0) {
    // Die together with upgrade, however it exits (Ctrl+C, crash, ...)
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (getppid() != parent)
      _exit(0);

    // Keep quiet: never write into the user's terminal output
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
      dup2(devnull, STDIN_FILENO);
      dup2(devnull, STDOUT_FILENO);
      dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO)
        close(devnull);
    }

    char *const sudo_refresh[] = {"sudo", "-n", "-v", NULL};
    for (;;) {
      sleep(50);
      if (getppid() != parent || run_cmd(sudo_refresh) != 0)
        _exit(0);
    }
  }

  g_sudo_keepalive = pid;
  atexit(stop_sudo_keepalive);
  return 0;
}

// ---- configuration, color stripping, sleep inhibitor & notifications --------

void cfg_init_defaults(struct upgrade_cfg *cfg) {
  memset(cfg, 0, sizeof(*cfg));
  cfg->color = COLOR_AUTO;
  cfg->reboot = REBOOT_MODE_ASK;
  cfg->reboot_delay = 15;
  cfg->reboot_schedule_min = 5;
  cfg->keep_cache_versions = 2;
  cfg->journal_cap_mib = 500;
  cfg->min_free_gib = MIN_FREE_GIB;
  cfg->restart_services = 1;
  cfg->apply_firmware = 0;
  cfg->notify = 1;
}

static int parse_bool_val(const char *v, int *out) {
  if (!v)
    return -1;
  if (strcasecmp(v, "1") == 0 || strcasecmp(v, "true") == 0 ||
      strcasecmp(v, "yes") == 0 || strcasecmp(v, "on") == 0) {
    *out = 1;
    return 0;
  }
  if (strcasecmp(v, "0") == 0 || strcasecmp(v, "false") == 0 ||
      strcasecmp(v, "no") == 0 || strcasecmp(v, "off") == 0) {
    *out = 0;
    return 0;
  }
  return -1;
}

int parse_reboot_mode_arg(const char *val, struct upgrade_cfg *cfg) {
  if (!val || !cfg)
    return -1;
  if (strcasecmp(val, "ask") == 0 || strcasecmp(val, "prompt") == 0) {
    cfg->reboot = REBOOT_MODE_ASK;
    return 0;
  }
  if (strcasecmp(val, "auto") == 0 || strcasecmp(val, "required") == 0 ||
      strcasecmp(val, "kernel") == 0) {
    cfg->reboot = REBOOT_MODE_AUTO;
    return 0;
  }
  if (strcasecmp(val, "recommended") == 0 || strcasecmp(val, "always") == 0) {
    cfg->reboot = REBOOT_MODE_RECOMMENDED;
    return 0;
  }
  if (strcasecmp(val, "soft") == 0 || strcasecmp(val, "soft-reboot") == 0) {
    cfg->reboot = REBOOT_MODE_SOFT;
    return 0;
  }
  if (strcasecmp(val, "never") == 0 || strcasecmp(val, "none") == 0 ||
      strcasecmp(val, "no") == 0 || strcasecmp(val, "off") == 0) {
    cfg->reboot = REBOOT_MODE_NEVER;
    return 0;
  }
  if (strcasecmp(val, "schedule") == 0) {
    cfg->reboot = REBOOT_MODE_SCHEDULE;
    return 0;
  }
  if (val[0] == '+' && isdigit((unsigned char)val[1])) {
    char *end = NULL;
    long m = strtol(val + 1, &end, 10);
    if (end && *end == '\0' && m >= 1 && m <= 1440) {
      cfg->reboot = REBOOT_MODE_SCHEDULE;
      cfg->reboot_schedule_min = (int)m;
      return 0;
    }
  }
  return -1;
}

void parse_config_buf(const char *buf, struct upgrade_cfg *cfg) {
  if (!buf || !cfg)
    return;
  for (const char *p = buf; *p != '\0';) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    char line[512];
    snprintf(line, sizeof(line), "%.*s",
             len >= sizeof(line) ? (int)sizeof(line) - 1 : (int)len, p);
    p = nl ? nl + 1 : p + len;

    char *s = line;
    while (*s == ' ' || *s == '\t')
      s++;
    if (*s == '\0' || *s == '#' || *s == ';')
      continue;

    char *eq = strchr(s, '=');
    if (!eq)
      continue;
    char *kend = eq;
    while (kend > s && (kend[-1] == ' ' || kend[-1] == '\t'))
      kend--;
    *kend = '\0';

    char *v = eq + 1;
    while (*v == ' ' || *v == '\t')
      v++;
    v[strcspn(v, "\r\n")] = '\0';
    size_t vn = strlen(v);
    while (vn > 0 && (v[vn - 1] == ' ' || v[vn - 1] == '\t'))
      v[--vn] = '\0';
    if (*v == '\0')
      continue;

    int b = 0;
    if (strcasecmp(s, "reboot") == 0) {
      (void)parse_reboot_mode_arg(v, cfg);
    } else if (strcasecmp(s, "reboot_delay") == 0) {
      long d = strtol(v, NULL, 10);
      if (d >= 0 && d <= 300)
        cfg->reboot_delay = (int)d;
    } else if (strcasecmp(s, "reboot_schedule_min") == 0) {
      long m = strtol(v, NULL, 10);
      if (m >= 1 && m <= 1440)
        cfg->reboot_schedule_min = (int)m;
    } else if (strcasecmp(s, "color") == 0) {
      if (strcasecmp(v, "always") == 0)
        cfg->color = COLOR_ALWAYS;
      else if (strcasecmp(v, "never") == 0)
        cfg->color = COLOR_NEVER;
      else if (strcasecmp(v, "auto") == 0)
        cfg->color = COLOR_AUTO;
    } else if (strcasecmp(s, "keep_cache") == 0 ||
               strcasecmp(s, "keep_cache_versions") == 0) {
      long k = strtol(v, NULL, 10);
      if (k >= 0 && k <= 20)
        cfg->keep_cache_versions = (int)k;
    } else if (strcasecmp(s, "journal_cap_mib") == 0) {
      long c = strtol(v, NULL, 10);
      if (c >= 50 && c <= 16384)
        cfg->journal_cap_mib = (int)c;
    } else if (strcasecmp(s, "min_free_gib") == 0) {
      double g = strtod(v, NULL);
      if (g >= 0.5 && g <= 100.0)
        cfg->min_free_gib = g;
    } else if (strcasecmp(s, "aur") == 0 && parse_bool_val(v, &b) == 0) {
      cfg->skip_aur = !b;
    } else if (strcasecmp(s, "flatpak") == 0 && parse_bool_val(v, &b) == 0) {
      cfg->skip_flatpak = !b;
    } else if (strcasecmp(s, "snap") == 0 && parse_bool_val(v, &b) == 0) {
      cfg->skip_snap = !b;
    } else if (strcasecmp(s, "clean") == 0 && parse_bool_val(v, &b) == 0) {
      cfg->skip_clean = !b;
    } else if (strcasecmp(s, "orphans") == 0 && parse_bool_val(v, &b) == 0) {
      cfg->skip_orphans = !b;
    } else if (strcasecmp(s, "snapshot") == 0 && parse_bool_val(v, &b) == 0) {
      cfg->skip_snapshot = !b;
    } else if (strcasecmp(s, "mirrors") == 0 && parse_bool_val(v, &b) == 0) {
      cfg->skip_mirrors = !b;
    } else if (strcasecmp(s, "restart_services") == 0 &&
               parse_bool_val(v, &b) == 0) {
      cfg->restart_services = b;
    } else if (strcasecmp(s, "firmware") == 0 && parse_bool_val(v, &b) == 0) {
      cfg->apply_firmware = b;
    } else if (strcasecmp(s, "notify") == 0 && parse_bool_val(v, &b) == 0) {
      cfg->notify = b;
    } else if (strcasecmp(s, "self_update") == 0 &&
               parse_bool_val(v, &b) == 0) {
      cfg->skip_self_update = !b;
    }
  }
}

static void load_config_file(const char *path, struct upgrade_cfg *cfg) {
  FILE *fp = fopen(path, "r");
  if (!fp)
    return;
  char buf[16384];
  size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
  buf[n] = '\0';
  fclose(fp);
  parse_config_buf(buf, cfg);
}

void load_user_config(struct upgrade_cfg *cfg) {
  load_config_file("/etc/upgrade.conf", cfg);
  load_config_file("/etc/paczen.conf", cfg);

  const char *xdg = getenv("XDG_CONFIG_HOME");
  const char *home = getenv("HOME");
  char path[PATH_MAX];
  if (xdg && xdg[0] == '/') {
    if (snprintf(path, sizeof(path), "%s/upgrade.conf", xdg) <
        (int)sizeof(path))
      load_config_file(path, cfg);
    if (snprintf(path, sizeof(path), "%s/paczen.conf", xdg) <
        (int)sizeof(path))
      load_config_file(path, cfg);
  } else if (home && home[0] == '/') {
    if (snprintf(path, sizeof(path), "%s/.config/upgrade.conf", home) <
        (int)sizeof(path))
      load_config_file(path, cfg);
    if (snprintf(path, sizeof(path), "%s/.config/paczen.conf", home) <
        (int)sizeof(path))
      load_config_file(path, cfg);
  }
}

struct ansi_strip_ctx {
  int fd;
  int state; // 0 = normal, 1 = saw ESC, 2 = inside CSI
};

static ssize_t ansi_strip_write(void *cookie, const char *buf, size_t size) {
  struct ansi_strip_ctx *ctx = (struct ansi_strip_ctx *)cookie;
  char out[1024];
  size_t o = 0;

  for (size_t i = 0; i < size; i++) {
    unsigned char c = (unsigned char)buf[i];
    if (ctx->state == 0) {
      if (c == '\033') {
        ctx->state = 1;
        continue;
      }
      out[o++] = (char)c;
    } else if (ctx->state == 1) {
      if (c == '[') {
        ctx->state = 2;
      } else {
        ctx->state = 0;
      }
      continue;
    } else {
      if (c >= 0x40 && c <= 0x7E)
        ctx->state = 0;
      continue;
    }

    if (o == sizeof(out)) {
      size_t off = 0;
      while (off < o) {
        ssize_t w = write(ctx->fd, out + off, o - off);
        if (w < 0) {
          if (errno == EINTR)
            continue;
          return -1;
        }
        off += (size_t)w;
      }
      o = 0;
    }
  }
  size_t off = 0;
  while (off < o) {
    ssize_t w = write(ctx->fd, out + off, o - off);
    if (w < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    off += (size_t)w;
  }
  return (ssize_t)size;
}

static struct ansi_strip_ctx g_out_strip = {STDOUT_FILENO, 0};
static struct ansi_strip_ctx g_err_strip = {STDERR_FILENO, 0};

void setup_color_output(enum color_mode mode) {
  int use_color = 1;
  if (mode == COLOR_NEVER) {
    use_color = 0;
  } else if (mode == COLOR_AUTO) {
    const char *no_color = getenv("NO_COLOR");
    if ((no_color && no_color[0] != '\0') || !isatty(STDOUT_FILENO))
      use_color = 0;
  }
  if (use_color)
    return;

  static const cookie_io_functions_t fns = {.write = ansi_strip_write};
  FILE *no_out = fopencookie(&g_out_strip, "w", fns);
  if (no_out) {
    setvbuf(no_out, NULL, _IOLBF, 0);
    stdout = no_out;
  }
  FILE *no_err = fopencookie(&g_err_strip, "w", fns);
  if (no_err) {
    setvbuf(no_err, NULL, _IONBF, 0);
    stderr = no_err;
  }
}

// Holds a systemd-inhibit lock across the upgrade via a pipe-fed `cat` child
// so closing a laptop lid or hitting idle timeout never interrupts pacman or
// initramfs generation. Closing the write pipe releases the lock immediately
// (even on crash/SIGKILL), and stop_sleep_inhibitor() must run before reboot.
static pid_t g_inhibit_pid = -1;
static int g_inhibit_fd = -1;

void stop_sleep_inhibitor(void) {
  if (g_inhibit_fd >= 0) {
    close(g_inhibit_fd);
    g_inhibit_fd = -1;
  }
  if (g_inhibit_pid > 0) {
    kill(g_inhibit_pid, SIGTERM);
    while (waitpid(g_inhibit_pid, NULL, 0) < 0 && errno == EINTR)
      ;
    g_inhibit_pid = -1;
  }
}

void start_sleep_inhibitor(void) {
  if (g_inhibit_pid > 0 || access("/run/systemd/system", F_OK) != 0 ||
      !have_cmd("systemd-inhibit") || !have_cmd("cat"))
    return;

  int pfd[2];
  if (pipe2(pfd, O_CLOEXEC) != 0)
    return;

  pid_t parent = getpid();
  fflush(NULL);
  pid_t pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return;
  }
  if (pid == 0) {
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (getppid() != parent)
      _exit(0);
    close(pfd[1]);
    dup2(pfd[0], STDIN_FILENO);
    if (pfd[0] > STDIN_FILENO)
      close(pfd[0]);
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
      dup2(devnull, STDOUT_FILENO);
      dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO)
        close(devnull);
    }
    char *const argv[] = {"systemd-inhibit",
                          "--what=shutdown:sleep:idle",
                          "--who=paczen",
                          "--why=Arch Linux system upgrade in progress",
                          "--mode=block",
                          "cat",
                          NULL};
    execvp(argv[0], argv);
    _exit(127);
  }

  close(pfd[0]);
  g_inhibit_fd = pfd[1];
  g_inhibit_pid = pid;
  atexit(stop_sleep_inhibitor);
}

void notify_desktop(const char *title, const char *body, int urgent) {
  if (!title || !body || !have_cmd("notify-send"))
    return;
  const char *disp = getenv("DISPLAY");
  const char *wayl = getenv("WAYLAND_DISPLAY");
  if ((!disp || !*disp) && (!wayl || !*wayl))
    return;

  char dummy[64];
  int rc = -1;
  char *const argv[] = {"notify-send",
                        "-a",
                        "paczen",
                        "-u",
                        urgent ? "critical" : "normal",
                        (char *)title,
                        (char *)body,
                        NULL};
  (void)capture_cmd_output_timeout(argv, dummy, sizeof(dummy), &rc, 3);
}

// Reads exact boot UTC epoch from /proc/stat (`btime`), falling back to
// time(NULL) - sysinfo.uptime if unavailable.
time_t read_boot_time(void) {
  FILE *fp = fopen("/proc/stat", "r");
  if (fp) {
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
      unsigned long long bt = 0;
      if (sscanf(line, "btime %llu", &bt) == 1 && bt > 0) {
        fclose(fp);
        return (time_t)bt;
      }
    }
    fclose(fp);
  }
  struct sysinfo si;
  if (sysinfo(&si) == 0 && si.uptime > 0)
    return time(NULL) - (time_t)si.uptime;
  return 0;
}
