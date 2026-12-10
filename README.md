# paczen

Zero-stress Arch Linux maintenance in one command (`paczen` or `up`): updates official repos, AUR, Flatpak, Snap, and LVFS firmware, self-heals common breakage, sweeps caches, audits hardware & boot integrity, and safely manages reboots.

`paczen` is a ~200 KB pure C binary built directly on **libalpm** (the library behind pacman) and **libcurl** — zero Python, Rust, or shell-script bloat. It detects what your system uses and runs only the steps that apply across plain Arch, EndeavourOS, CachyOS, and Manjaro-style setups.

## Features

- **Pre-upgrade report, no root needed**
  - Downloads fresh copies of the sync databases into a private folder you own (`/tmp/paczen-db-<uid>`). Your system's pacman databases are never touched.
  - Lists pending repo updates and checks every foreign package against the AUR RPC v5 API, plus previews pending Flatpak and Snap updates in `-c` mode.
  - Audits `/etc/pacman.d/mirrorlist` (active servers, age, unmerged `.pacnew`) and sync DB staleness.
  - Checks the official **Arch Linux News** feed (`archlinux.org/feeds/news/`) and warns if any advisory was posted since your last upgrade.
  - Flags AUR packages marked out-of-date or orphaned (`Maintainer: null`), as well as foreign packages no longer in the AUR.
  - Respects `IgnorePkg` / `IgnoreGroup` from `/etc/pacman.conf`.
- **Asks for sudo once**
  - Uses your existing sudo login if it's still valid, otherwise asks for your password a single time.
  - Keeps the login fresh in the background, so long AUR builds never stop to ask again.
  - The password is handled entirely by `sudo`; `paczen` never sees or stores it.
- **Upgrades everything smoothly**
  - Pre-flight internet check (probing your active mirror first, plus `archlinux.org`), low-battery protection before touching packages, active-process stale `/var/lib/pacman/db.lck` detection (re-verified right before removal), and `systemd-inhibit` sleep/shutdown locking during the transaction
  - Refreshes `/etc/pacman.d/mirrorlist` via `reflector` (honoring `/etc/xdg/reflector/reflector.conf` when present and saving a `.bak` backup) when mirrors are missing, `.pacnew`, or older than 30 days
  - Runs unattended once `sudo` is entered (`--noconfirm --ask=4` for pacman/yay/paru, `-y` for Flatpak), refreshes outdated `*-keyring` packages when actually needed, and falls back to official repo updates cleanly if an AUR build fails
  - Updates Flatpak (system and user installations), Snap, optional LVFS firmware (`--firmware`, on AC power only), and **updates `paczen` itself automatically** (via AUR when pacman-managed, or directly from GitHub Releases for source installs / `--self-update`)
- **Cleans up, repairs & restarts natively**
  - Rebuilds outdated foreign/AUR packages automatically when `checkrebuild` (`rebuild-detector`) flags broken shared-library links (and remembers unfixable broken PKGBUILDs/prebuilts until fixed)
  - Runs `dkms autoinstall` automatically during upgrades if any DKMS module is unbuilt, keeps `systemd-boot` synced (`bootctl update --graceful`), prunes orphaned BLS kernel boot entries left behind by broken hooks, and repairs stale `loader.conf` `default` targets
  - Reloads system and `--user` systemd daemon units, auto-restarts safe background services holding stale libraries (skipping D-Bus, logind, display managers, network/SSH, desktop/audio, and containers), and enables `fstrim.timer` on internal SSDs (unless masked or `discard` is mounted)
  - Removes orphaned dependencies directly via `libalpm` (with a safety confirmation guard if >25 orphans appear at once)
  - Trims both the pacman cache and `~/.cache/yay` / `~/.cache/paru/clone` built `.pkg.tar*` archives (keeps the last 2 versions of installed packages by default, drops uninstalled, sweeps leftover `download-*` sandbox folders, leaves `PKGBUILD`s / git clones untouched)
  - Rotates and vacuums `/var/log/journal` when it exceeds `500 MiB` (configurable)
  - Removes unused Flatpak runtimes
- **Smart, safety-gated reboot control**
  - Distinguishes **kernel replacement** (`REBOOT_REQUIRED`, catching leftover DKMS dirs and `kernel-modules-hook`), **firmware/microcode/GPU driver updates** (`REBOOT_RECOMMENDED`, full reboot), and **userspace-only core updates** (`systemd`, `glibc`, `dbus`, `mesa` — eligible for ~3-second `systemctl soft-reboot`)
  - Hard safety gates automatically block reboots if boot integrity (`vmlinuz`/initramfs/UKI/BLS Type #1), `systemd-boot` default entry verification, DKMS, or `pacman -Dkq` report errors
  - Supports interactive single-key control (`--reboot=ask`, default on TTY), hands-free countdown auto-reboot (`-r` / `--reboot=auto`, `--reboot=recommended`, `--reboot=soft`), scheduled reboot (`--reboot=schedule` / `--reboot=+5`, cancelled with `up --cancel-reboot`), or `--no-reboot`
  - Optional `~/.config/paczen.conf` / `/etc/paczen.conf` for persistent defaults, plus desktop completion notifications (`notify-send`) and clean piped logs (`NO_COLOR` / auto-stripped ANSI when non-TTY)
- **Pre-upgrade snapshots & package consistency**
  - Creates a rollback snapshot before package transactions via `snapper` or `timeshift` (or integrates automatically with `snap-pac` ALPM hooks)
  - Upgradable vulnerability and CVE audit via `arch-audit` (when installed)
  - Boot & initramfs/UKI integrity audit (`check_boot_integrity`: verifies `/usr/lib/modules/*/modules.dep.bin` and initramfs/UKI images before rebooting)
- **Checks system health & prints a built-in summary**
  - Pre-flight checks: free disk space on `/`, the package cache, and `/boot` / `/efi` / `/boot/efi`, `/etc/fstab` boot/ESP mount status, and whether pacman is locked
  - Local package database consistency (`pacman -Dkq`) and DKMS kernel module audit (`dkms status`)
  - Scans `.pacnew` / `.pacsave` / `.pacorig` files via `libalpm` backup metadata + `/etc` walk
  - Audits unmanaged binaries in `/usr/local/bin` or `~/.local/bin` shadowing `/usr/bin`, custom `/etc/systemd/system/*.service` masking package units, and dangling `.wants` symlinks
  - Checks system-wide and `--user` systemd managers for failed/crash-looping services with root-cause traces, current-boot coredumps, and concise boot timing
  - Hardware health audit: SMART disk health (`smartctl`), EDAC RAM ECC, DMI DIMM capacity vs usable RAM (`dmidecode`), CPU & GPU thermals (`hwmon` / `nvidia-smi`), Btrfs `device stats` & `fstrim.timer`, and storage/filesystem/MCE/OOM kernel errors (`journalctl -k`)
  - Built-in C system summary card, kernel/core-package reboot advice, running apps still holding older binaries/libraries, and transaction summary

## Requirements

| Required | Purpose |
|---|---|
| `pacman` (libalpm), `curl` (libcurl) | Core: already on every Arch system |
| `base-devel` (`gcc`, `make`, `pkgconf`) | Building |
| `sudo` | Running the steps that need root |

| Optional | Enables |
|---|---|
| `yay` or `paru` | AUR upgrades |
| `flatpak` | Flatpak update + unused runtime cleanup |
| `snap` | Snap refresh |
| `smartmontools` (`smartctl`) | NVMe / SATA SMART disk health & wear check |
| `dmidecode` | Installed DIMM capacity vs usable RAM check |
| `arch-audit` | Upgradable CVE vulnerability audit |
| `rebuild-detector` (`checkrebuild`) | Foreign/AUR library rebuild check |
| `snapper`, `snap-pac`, or `timeshift` | Pre-upgrade rollback snapshots |
| `fwupd` (`fwupdmgr`) | LVFS device firmware update check |

## Build & install

### From AUR

```sh
yay -S paczen              # or: paru -S paczen
```

### From source

```sh
sudo pacman -S --needed base-devel
git clone https://github.com/johnpapa38/paczen.git
cd paczen
make
sudo make install          # installs /usr/local/bin/paczen and 'up' symlink
```

Uninstall with `sudo make uninstall`. Change the install location with `PREFIX`, e.g. `make install PREFIX=$HOME/.local` (no sudo needed).

## Usage

```sh
up                        # (or `paczen`) update everything, clean caches, check health, prompt if reboot needed
up -c                     # read-only preview of updates and system health
up -y                     # skip interactive confirmations (Arch News, low battery, large orphan sets)
up -r                     # auto-reboot with 15s cancellable countdown if kernel was updated
up --reboot=soft          # auto soft-reboot (~3s) on userspace core updates, full reboot on kernel
up --reboot=+10           # schedule reboot in 10 minutes if needed
up --cancel-reboot        # cancel a scheduled reboot (`shutdown -c`)
up --self-update          # update paczen itself from latest GitHub release
up --no-reboot            # report reboot status only, never prompt or reboot
up --firmware             # also refresh & apply LVFS firmware updates (on AC power)
up --refresh-mirrors      # force reflector mirrorlist refresh
up --no-aur --no-clean    # skip specific stages (--no-flatpak, --no-snap, --no-orphans, ...)
up -v                     # show version
up -h                     # show help
```

### Optional config (`~/.config/paczen.conf` or `/etc/paczen.conf`)

```ini
reboot = auto           # ask | auto | recommended | soft | schedule | +5 | never
reboot_delay = 15       # seconds before auto-reboot (press any key or Ctrl+C to cancel)
keep_cache = 2          # pacman & AUR cached package versions to retain
journal_cap_mib = 500   # systemd journal size limit in MiB
restart_services = yes  # auto-restart safe background services holding stale libs
firmware = no           # apply LVFS firmware updates automatically on AC power
self_update = yes       # auto-update source installs from GitHub Releases
notify = yes            # desktop notification on completion via notify-send
color = auto            # auto | always | never
```

CLI flags always override config file settings. Exit codes: `0` healthy, `1` upgrade failed/aborted, `2` upgrade succeeded with post-check health warnings.

Run `make test` to execute the sanitizer-enabled C unit and CLI integration tests.

Run it as your **normal user**, not as root and not with `sudo paczen`. AUR helpers and `makepkg` refuse to build as root. `paczen` / `up` asks for `sudo` once and keeps it alive for the steps that need it.

### What a run looks like

```
[✓] Arch Linux News: no new advisories since last upgrade.

[✓] Storage check '/': 426.30 GiB available.
[✓] Storage check '/var/cache/pacman/pkg': 426.30 GiB available.
[✓] Storage check '/efi': 1.80 GiB available.

:: Requesting sudo privileges (asked at most once per run)...
:: [1/8] Synchronizing & upgrading packages (Repo + AUR)...
:: [2/8] Updating Flatpak apps & runtimes...
:: [3/8] Refreshing Snap packages...
:: [4/8] Verifying package database & rebuilds...
:: [5/8] Sweeping orphaned dependencies...
:: [6/8] Cleaning caches (pacman/AUR, journal & Flatpak)...
:: [7/8] Scanning for unmerged .pacnew / .pacsave & shadowed paths...
:: [8/8] Checking system, hardware, boot & running apps...

   user@arch
   ---------
   OS         Arch Linux (x86_64)
   Kernel     6.x.y-arch1-1
   Uptime     5h 12m (load 0.42, 0.38)
   CPU        AMD Ryzen ... (16 threads)
   Memory     4.10 / 31.20 GiB (13%)
   Disk (/)   48.20 / 500.00 GiB used (426.30 GiB free)
   Packages   1120 (pacman, 18.40 GiB), 14 (flatpak)

[✓] Kernel modules intact (6.x.y-arch1-1) — no immediate reboot required.
[✓] All running apps are up to date.
```

Steps for tools you don't have installed are skipped silently.

## Notes

- **100% automatic once `sudo` is entered:** `up` passes `--noconfirm --ask=4` (`ALPM_QUESTION_CONFLICT_PKG`) to pacman/yay/paru and `-y` to Flatpak so replacements happen automatically without prompting. If an update fails due to keys or a flaky AUR build, `up` refreshes `archlinux-keyring` and falls back to upgrading official packages cleanly; AUR packages flagged by `checkrebuild` are rebuilt automatically (and reported if manual intervention is needed). Read the [Arch news](https://archlinux.org/news/) (checked automatically before upgrading) if an advisory appears.
- **No signature checks in the report:** the copies of the databases used by `-c` and the pre-upgrade report aren't signature-checked, because root's keyring can't be used without root. They are only used for displaying updates. The real upgrade runs pacman as root with full signature checks.
- **Privacy:** the AUR check sends the names of your foreign (non-repo) packages to `aur.archlinux.org`.
- **Logging:** output stays in the correct order (with ANSI colors stripped automatically) when piped, e.g. `paczen | tee ~/paczen.log`.

## License

[MIT](LICENSE)
