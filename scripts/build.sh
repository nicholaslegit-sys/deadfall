#!/bin/bash
# Builds Deadfall.app (the app plus its root helper), signs it, runs both self-tests,
# and with --install copies it to /Applications.
#
# Signing with your Apple Development identity keeps the app's identity stable across
# rebuilds, so macOS privacy grants (Full Disk Access, Downloads) survive. Override
# with DEADFALL_SIGN_IDENTITY, or it falls back to ad-hoc signing.
set -euo pipefail
cd "$(dirname "$0")/.."

FLAGS=()
FEATURES=()
for name in ES FILTER VM; do
  key="DEADFALL_$name"
  if [[ "${!key:-0}" == 1 ]]; then
    FEATURES+=("$name")
    FLAGS+=(-Xswiftc "-DDEADFALL_$name")
  fi
done
if [ "${#FEATURES[@]}" -gt 0 ]; then
  [[ "${DEADFALL_SIGN_IDENTITY:-}" == "Developer ID Application: "* ]] || { echo "Native builds require Developer ID signing." >&2; exit 1; }
fi
if [[ "${DEADFALL_FILTER:-0}" == 1 ]]; then
  : "${DEADFALL_HOST_PROFILE:?Missing host provisioning profile}"
  : "${DEADFALL_FILTER_PROFILE:?Missing network extension provisioning profile}"
fi
swift build -c release ${FLAGS[@]+"${FLAGS[@]}"}
BIN=$(swift build -c release --show-bin-path)

APP=build/Deadfall.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN/Deadfall" "$APP/Contents/MacOS/Deadfall"
cp "$BIN/deadfalld" "$APP/Contents/Resources/deadfalld"
cp "$BIN/deadfall-drill" "$APP/Contents/Resources/deadfall-drill"
cp Resources/Info.plist "$APP/Contents/Info.plist"
[ -f Resources/AppIcon.icns ] && cp Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
[ -f Resources/Tripped.caf ] && cp Resources/Tripped.caf "$APP/Contents/Resources/Tripped.caf"
cp CHANGELOG.md "$APP/Contents/Resources/CHANGELOG.md"      # What's new, after an update and in Settings › About

IDENTITY="${DEADFALL_SIGN_IDENTITY:-$(security find-identity -v -p codesigning | awk '/Apple Development/{print $2; exit}')}"
IDENTITY="${IDENTITY:--}"
HOST=()
HELPER=()
if [ "${#FEATURES[@]}" -gt 0 ]; then
  /usr/bin/python3 Native/configure.py "$APP" "$IDENTITY" "${FEATURES[@]}"
fi
if [[ "${DEADFALL_ES:-0}" == 1 ]]; then
  HELPER=(--entitlements build/helper.entitlements)
fi
if [[ "${DEADFALL_FILTER:-0}" == 1 ]]; then
  EXT="$APP/Contents/Library/SystemExtensions/local.deadfall.app.filter.systemextension"
  mkdir -p "$EXT/Contents/MacOS"
  cp "$DEADFALL_HOST_PROFILE" "$APP/Contents/embedded.provisionprofile"
  cp "$DEADFALL_FILTER_PROFILE" "$EXT/Contents/embedded.provisionprofile"
  xcrun swiftc -swift-version 5 -O -target arm64-apple-macosx26.0 -framework NetworkExtension \
    Native/Filter/main.swift Sources/Deadfall/FilterPolicy.swift -o "$EXT/Contents/MacOS/DeadfallFilter"
  codesign --force --options runtime --entitlements build/filter.entitlements --sign "$IDENTITY" "$EXT"
  codesign --verify --strict "$EXT"
fi
if [[ "${DEADFALL_VM:-0}" == 1 || "${DEADFALL_FILTER:-0}" == 1 ]]; then
  HOST=(--entitlements build/host.entitlements)
fi
# Hardened runtime blocks DYLD_* injection and unsigned libraries, which matters most for the root helper.
# The helper's identifier is what the installer pins together with the team ID.
codesign --force --options runtime --identifier local.deadfall.daemon ${HELPER[@]+"${HELPER[@]}"} --sign "$IDENTITY" "$APP/Contents/Resources/deadfalld"
# Notarization requires every executable to carry the distribution signature.
DRILL_ID=-
if [[ "$IDENTITY" = "Developer ID Application:"* ]]; then DRILL_ID="$IDENTITY"; fi
codesign --force --options runtime --sign "$DRILL_ID" --identifier local.deadfall.drill "$APP/Contents/Resources/deadfall-drill"
codesign --force --options runtime ${HOST[@]+"${HOST[@]}"} --sign "$IDENTITY" "$APP"
codesign --verify --strict "$APP"
# Neither may carry an entitlement that lets another program attach to it or load code into it.
for f in "$APP" "$APP/Contents/Resources/deadfalld"; do
  if codesign -d --entitlements - --xml "$f" 2>/dev/null | grep -Eq 'get-task-allow|allow-dyld-environment-variables|disable-library-validation'; then
    echo "$f has an entitlement that lets other programs attach to it or load code into it. Remove it." >&2
    exit 1
  fi
done

# The release build skips these: the self-tests run Homebrew's YARA, which must not touch the app between its signing and
# its code hash. The release's test job runs both on the app as downloaded instead.
if [ -z "${DEADFALL_SKIP_SELFTEST:-}" ]; then
  "$APP/Contents/Resources/deadfalld" --selftest
  "$APP/Contents/MacOS/Deadfall" --selftest
fi

if [ "${1:-}" = "--install" ]; then
  # One root shell does it all, so one password. The marker tells the helper this is you updating Deadfall, not
  # malware replacing it. The copy is root's from the moment it exists, made in a folder only root can open, so nothing
  # running as you can change it, or have opened it for writing before it became root's.
  sudo /bin/sh -c 'set -e
    M="/Library/Application Support/Deadfall/.applying"
    if [ -d "${M%/*}" ]; then echo > "$M"; fi
    T=$(mktemp -d /Applications/.deadfall-XXXXXX)
    trap "rm -rf \"$T\"; rm -f \"$M\"" EXIT
    ditto --noacl "$1" "$T/Deadfall.app"
    chown -R root:wheel "$T/Deadfall.app"
    chmod -R go-w "$T/Deadfall.app"
    pkill -x Deadfall || true
    rm -rf /Applications/Deadfall.app
    mv "$T/Deadfall.app" /Applications/Deadfall.app' sh "$APP"
  echo "Installed /Applications/Deadfall.app. If protection is on, open Deadfall and turn protection off and on again so the helper is updated too."
fi
