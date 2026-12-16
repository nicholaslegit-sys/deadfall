#!/bin/bash
# Builds Deadfall.app (the app plus its root helper), signs it, runs both self-tests,
# and with --install copies it to /Applications.
#
# Signing with your Apple Development identity keeps the app's identity stable across
# rebuilds, so macOS privacy grants (Full Disk Access, Downloads) survive. Override
# with DEADFALL_SIGN_IDENTITY, or it falls back to ad-hoc signing.
set -euo pipefail
cd "$(dirname "$0")/.."

swift build -c release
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
# Hardened runtime blocks DYLD_* injection and unsigned libraries, which matters most for the root helper.
# The helper's identifier is what the installer pins together with the team ID.
codesign --force --options runtime --identifier local.deadfall.daemon --sign "$IDENTITY" "$APP/Contents/Resources/deadfalld"
# Notarization requires every executable to carry the distribution signature.
DRILL_ID=-
if [[ "$IDENTITY" = "Developer ID Application:"* ]]; then DRILL_ID="$IDENTITY"; fi
codesign --force --options runtime --sign "$DRILL_ID" --identifier local.deadfall.drill "$APP/Contents/Resources/deadfall-drill"
codesign --force --options runtime --sign "$IDENTITY" "$APP"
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
  # malware replacing it. Root owns the copy, so nothing running as you can change it afterwards.
  sudo /bin/sh -c 'set -e
    M="/Library/Application Support/Deadfall/.applying"
    if [ -d "${M%/*}" ]; then : > "$M"; fi
    pkill -x Deadfall || true
    rm -rf /Applications/Deadfall.app
    ditto --noacl "$1" /Applications/Deadfall.app
    chown -R root:wheel /Applications/Deadfall.app
    chmod -R go-w /Applications/Deadfall.app
    rm -f "$M"' sh "$APP"
  echo "Installed /Applications/Deadfall.app. If protection is on, open Deadfall and turn protection off and on again so the helper is updated too."
fi
