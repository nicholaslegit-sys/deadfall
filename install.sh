#!/bin/bash
# Deadfall's one-line installer:
#
#   curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh | bash
#
# Downloads the latest release's installer package, checks it against that release's checksums, installs it (macOS's
# sudo asks for your password; this script never sees it) and opens Deadfall. The download, the check and the install
# all happen as root in a folder only root can open, so nothing running as you can swap the package in between.
#   DEADFALL_VERSION=0.9.0   install that version instead of the latest
#   DEADFALL_BASE=URL        fetch a release's files from there instead of GitHub (a mirror, or file:// for tests)
#   NO_COLOR=1               no colour, no animation
# Written for the bash every Mac has (3.2). Everything runs from main on the last line, so a download cut short runs
# nothing.

set -euo pipefail

REPO=nicholaslegit-sys/deadfall
APP=/Applications/Deadfall.app
TMP="" ROOTDIR="" ANIM=""

main() {
  trap cleanup EXIT
  trap 'printf "\n"; fail "Stopped."' INT TERM
  setup_terminal
  banner
  preflight
  TMP=$(mktemp -d -t deadfall-install)
  LOG=$TMP/install.log

  local base
  if [ -n "${DEADFALL_BASE:-}" ]; then base=$DEADFALL_BASE
  elif [ -n "${DEADFALL_VERSION:-}" ]; then base=https://github.com/$REPO/releases/download/v${DEADFALL_VERSION#v}
  else base=https://github.com/$REPO/releases/latest/download; fi

  if is_open; then
    note "Deadfall is open. Quit it from its menu bar icon: it won't let other programs close it."
    step "Waiting for Deadfall to quit" wait_for_quit
  fi
  if [ "$(id -u)" -ne 0 ]; then
    note "Installing needs your Mac password. macOS's sudo asks for it; this script never sees it."
    cursor on
    sudo -v -p "  Password: " || fail "No password, so nothing was installed."
    cursor off
  fi
  ROOTDIR=$(as_root /usr/bin/mktemp -d /private/tmp/deadfall-install.XXXXXX) || fail "Couldn't make a folder to download into."

  step "Finding the release" fetch "$base/SHA256SUMS.txt" SHA256SUMS.txt
  # shellcheck disable=SC2016 # awk's own $2
  PKG=$(as_root /usr/bin/awk '$2 ~ /^Deadfall-[0-9][0-9.]*\.pkg$/ { print $2; exit }' "$ROOTDIR/SHA256SUMS.txt")
  [ -n "$PKG" ] || fail "That release has no installer package."
  VERSION=${PKG#Deadfall-}
  VERSION=${VERSION%.pkg}
  step "Downloading Deadfall $VERSION" fetch "$base/$PKG" "$PKG"
  step "Checking it matches the release's checksum" verify
  step "Installing Deadfall $VERSION" as_root /usr/sbin/installer -pkg "$ROOTDIR/$PKG" -target /
  # The package opens it as you once it's in; this brings it to the front.
  if [ "$(id -u)" -ne 0 ]; then step "Opening Deadfall" open -a "$APP"; fi
  armed
}

# MARK: - The steps

# fetch URL NAME: downloads into the root-only folder, as root
fetch() { as_root /usr/bin/curl -fsSL --proto-redir '=https' --retry 2 -o "$ROOTDIR/$2" "$1"; }

verify() { as_root /bin/sh -c 'cd "$1" && /usr/bin/awk -v f="$2" '"'"'$2 == f'"'"' SHA256SUMS.txt | /usr/bin/shasum -a 256 -c -s' sh "$ROOTDIR" "$PKG"; }

# Not pgrep: it's the same program as pkill, so Deadfall's protection takes it for an attack and freezes this script.
# grep reads to the end (no -q), or ps could fail on the closed pipe.
# shellcheck disable=SC2009
is_open() { ps -axo comm= | grep -E '(^|/)Deadfall$' >/dev/null; }

wait_for_quit() {   # up to ten minutes
  local i=0
  while is_open; do
    [ $i -lt 600 ] || return 1
    i=$((i + 1)); sleep 1
  done
}

as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo -n "$@"; fi; }

preflight() {
  [ "$(uname -s)" = Darwin ] || fail "Deadfall is for macOS."
  local os; os=$(sw_vers -productVersion)
  [ "${os%%.*}" -ge 26 ] || fail "Deadfall needs macOS 26 or later. This Mac has $os."
  [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ] || fail "Deadfall needs a Mac with Apple silicon."
}

# MARK: - The look: the icon's inks, a spinner per step, and a tripwire that's set when it's done

setup_terminal() {
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
    RED=$'\033[38;5;124m' SLATE=$'\033[38;5;109m' PAPER=$'\033[1;38;5;255m' DIM=$'\033[2m' OFF=$'\033[0m' CLR=$'\033[K' ANIM=1
  else
    RED="" SLATE="" PAPER="" DIM="" OFF="" CLR="" ANIM=""
  fi
  FRAMES=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
  cursor off
}

cursor() { [ -z "$ANIM" ] || { [ "$1" = on ] && printf '\033[?25h' || printf '\033[?25l'; }; }
pause() { [ -z "$ANIM" ] || sleep "$1"; }
note() { printf '  %s%s%s\n' "$DIM" "$1" "$OFF"; }

fail() {
  printf '  %s✗ %s%s\n' "$RED" "$1" "$OFF" >&2
  exit 1
}

cleanup() {
  cursor on
  [ -z "$TMP" ] || rm -rf "$TMP"
  [ -z "$ROOTDIR" ] || as_root /bin/rm -rf "$ROOTDIR" 2>/dev/null || true
}

# step LABEL COMMAND...: runs the command with a spinner beside the label, its output kept for when it fails.
step() {
  local label=$1 rc=0 i=0 pid
  shift
  if [ -z "$ANIM" ]; then
    "$@" >>"$LOG" 2>&1 || rc=$?
  else
    "$@" >>"$LOG" 2>&1 &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
      printf '\r  %s%s%s %s' "$RED" "${FRAMES[$((i % ${#FRAMES[@]}))]}" "$OFF" "$label"
      i=$((i + 1))
      sleep 0.08
    done
    wait "$pid" || rc=$?
  fi
  if [ $rc -eq 0 ]; then
    printf '\r  %s✓%s %s%s\n' "$SLATE" "$OFF" "$label" "$CLR"
  else
    printf '\r  %s✗%s %s%s\n' "$RED" "$OFF" "$label" "$CLR"
    tail -n 5 "$LOG" | sed 's/^/    /' >&2
    fail "Stopped at: $label."
  fi
}

wire() {   # wire COUNT: draws that much tripwire, left to right
  local n
  for ((n = 0; n < $1; n++)); do printf '─'; pause 0.004; done
}

banner() {
  local line
  printf '\n'
  while IFS= read -r line; do
    printf '  %s%s%s\n' "$PAPER" "$line" "$OFF"
    pause 0.05
  done <<'ART'
██████╗ ███████╗ █████╗ ██████╗ ███████╗ █████╗ ██╗     ██╗
██╔══██╗██╔════╝██╔══██╗██╔══██╗██╔════╝██╔══██╗██║     ██║
██║  ██║█████╗  ███████║██║  ██║█████╗  ███████║██║     ██║
██║  ██║██╔══╝  ██╔══██║██║  ██║██╔══╝  ██╔══██║██║     ██║
██████╔╝███████╗██║  ██║██████╔╝██║     ██║  ██║███████╗███████╗
╚═════╝ ╚══════╝╚═╝  ╚═╝╚═════╝ ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝
ART
  printf '  %s╟' "$DIM"; wire 62; printf '╢%s\n' "$OFF"
  printf '  %stripwire antivirus for macOS · free, forever%s\n\n' "$SLATE" "$OFF"
}

armed() {
  # Off before the update stays off, and setup can stop halfway: either way there's no helper to arm.
  if [ ! -f /Library/LaunchDaemons/local.deadfall.daemon.plist ]; then
    printf '\n  Deadfall %s is installed, but real-time protection is off. Turn it on in Deadfall.\n\n' "$VERSION"
    return
  fi
  printf '\n  %s╟' "$RED"; wire 27; printf '%s armed %s' "$PAPER" "$RED"; wire 28; printf '╢%s\n' "$OFF"
  printf '  Deadfall %s is installed. Protection starts once its helper has Full Disk Access: the welcome window walks you through it.\n\n' "$VERSION"
}

main "$@"
