#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./upgrade}"
ESC=$'\033'

fail() {
  echo "CLI TEST FAILED: $*" >&2
  exit 1
}

# 1. Version & help
ver="$("$BIN" -v)"
[[ "$ver" =~ ^upgrade\ [0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "unexpected -v output: $ver"
ver_long="$("$BIN" --version)"
[[ "$ver" == "$ver_long" ]] || fail "-v and --version mismatch"

help_out="$("$BIN" --help)"
grep -q -- "--reboot" <<<"$help_out" || fail "--help missing --reboot"
grep -q -- "--cancel-reboot" <<<"$help_out" || fail "--help missing --cancel-reboot"
grep -q -- "upgrade.conf" <<<"$help_out" || fail "--help missing upgrade.conf"

# 2. Invalid arguments must fail cleanly with zero ANSI escapes when piped
for bad in "--bogus-flag" "--reboot=invalid" "--reboot-delay=999" "--reboot-delay=-1" "--color=rainbow" "-c --clean-cache"; do
  set +e
  # shellcheck disable=SC2086
  out="$("$BIN" $bad 2>&1)"
  rc=$?
  set -e
  [[ $rc -ne 0 ]] || fail "expected non-zero exit for: $bad"
  [[ "$out" != *"$ESC"* ]] || fail "ANSI escape leaked on piped error for: $bad"
done

# 3. NO_COLOR and --color=never must strip ANSI escapes on error & output paths
set +e
out_nc="$(NO_COLOR=1 "$BIN" --color=auto --bogus 2>&1)"
rc=$?
set -e
[[ $rc -ne 0 ]] || fail "expected non-zero for NO_COLOR --bogus"
[[ "$out_nc" != *"$ESC"* ]] || fail "NO_COLOR did not strip ANSI"

set +e
out_never="$("$BIN" --color=never --bogus 2>&1)"
rc=$?
set -e
[[ $rc -ne 0 ]] || fail "expected non-zero for --color=never --bogus"
[[ "$out_never" != *"$ESC"* ]] || fail "--color=never did not strip ANSI"

# 4. --color=always preserves ANSI escapes even when piped
set +e
out_always="$("$BIN" --color=always --bogus 2>&1)"
rc=$?
set -e
[[ $rc -ne 0 ]] || fail "expected non-zero for --color=always --bogus"
[[ "$out_always" == *"$ESC"* ]] || fail "--color=always failed to emit ANSI"

# 5. Config loading from XDG_CONFIG_HOME
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
cat >"$tmpdir/upgrade.conf" <<'EOF'
reboot = soft
reboot_delay = 5
keep_cache = 3
journal_cap_mib = 300
color = never
EOF
out_cfg="$(XDG_CONFIG_HOME="$tmpdir" "$BIN" --version)"
[[ "$out_cfg" == "$ver" ]] || fail "XDG_CONFIG_HOME run failed"

echo "All upgrade CLI integration tests passed!"
