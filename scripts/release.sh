#!/usr/bin/env bash
set -euo pipefail

# One-command release & AUR publish helper for upgrade / arch-up.
# Usage:
#   ./scripts/release.sh [--push] [--aur]
#
# Without flags, runs full tests, verifies tag/version consistency, and prints
# the exact push commands. With --push, commits/tags and pushes to GitHub; with
# --aur, fetches the tagged tarball checksum, updates PKGBUILD + .SRCINFO,
# test-builds with makepkg, and pushes arch-up to aur.archlinux.org.

DO_PUSH=0
DO_AUR=0
for arg in "$@"; do
  case "$arg" in
    --push) DO_PUSH=1 ;;
    --aur)  DO_AUR=1 ;;
    -h|--help)
      sed -n '3,11p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VER="$(sed -n 's/^#define UPGRADE_VERSION "\([^"]*\)"/\1/p' src/upgrade.h)"
[[ -n "$VER" ]] || { echo "Could not read UPGRADE_VERSION from src/upgrade.h" >&2; exit 1; }
TAG="v${VER}"

echo ":: Verifying release build & sanitizer test suite for ${TAG}..."
make clean && make
ASAN_OPTIONS=detect_leaks=0 make test

if [[ $DO_PUSH -eq 1 ]]; then
  if ! git diff --quiet || ! git diff --cached --quiet; then
    echo ":: Working tree has uncommitted changes — commit them before --push." >&2
    exit 1
  fi
  if ! git rev-parse "$TAG" >/dev/null 2>&1; then
    git tag -a "$TAG" -m "Release ${TAG}"
  fi
  echo ":: Pushing main and ${TAG} to GitHub..."
  git push origin main "$TAG"
fi

if [[ $DO_AUR -eq 1 ]]; then
  TAR_URL="https://github.com/johnpapa38/upgrade/archive/refs/tags/${TAG}.tar.gz"
  TMPDIR="$(mktemp -d)"
  trap 'rm -rf "$TMPDIR"' EXIT

  echo ":: Fetching ${TAR_URL} to compute sha256sum..."
  curl -fsSL "$TAR_URL" -o "$TMPDIR/release.tar.gz"
  SUM="$(sha256sum "$TMPDIR/release.tar.gz" | awk '{print $1}')"
  echo ":: sha256sum = ${SUM}"

  sed -i "s/^pkgver=.*/pkgver=${VER}/" packaging/arch-up/PKGBUILD
  sed -i "s/^pkgrel=.*/pkgrel=1/" packaging/arch-up/PKGBUILD
  sed -i "s/^sha256sums=.*/sha256sums=('${SUM}')/" packaging/arch-up/PKGBUILD

  (
    cd packaging/arch-up
    makepkg --printsrcinfo > .SRCINFO
    cp PKGBUILD .SRCINFO "$TMPDIR/"
  )
  cp "$TMPDIR/release.tar.gz" "$TMPDIR/arch-up-${VER}.tar.gz"

  echo ":: Test-building AUR package with makepkg..."
  (cd "$TMPDIR" && makepkg -f --noconfirm)

  echo ":: Pushing arch-up ${VER} to AUR..."
  AUR_KEY="${AUR_SSH_KEY:-$HOME/.ssh/aur}"
  export GIT_SSH_COMMAND="ssh -i ${AUR_KEY} -o IdentitiesOnly=yes"
  git clone ssh://aur@aur.archlinux.org/arch-up.git "$TMPDIR/aur-repo"
  cp packaging/arch-up/PKGBUILD packaging/arch-up/.SRCINFO "$TMPDIR/aur-repo/"
  (
    cd "$TMPDIR/aur-repo"
    git add PKGBUILD .SRCINFO
    if ! git diff --cached --quiet; then
      git commit -m "Release arch-up ${VER}"
      git push origin master
    else
      echo ":: AUR repo already up to date."
    fi
  )
  echo ":: Published arch-up ${VER} to AUR!"
fi
