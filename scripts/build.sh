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

IDENTITY="${DEADFALL_SIGN_IDENTITY:-$(security find-identity -v -p codesigning | awk '/Apple Development/{print $2; exit}')}"
IDENTITY="${IDENTITY:--}"
# Hardened runtime blocks DYLD_* injection and unsigned libraries, which matters most for the root helper.
# The helper's identifier is what the installer pins together with the team ID.
codesign --force --options runtime --identifier local.deadfall.daemon --sign "$IDENTITY" "$APP/Contents/Resources/deadfalld"
# The drill is ad-hoc signed on purpose: it should look like the unsigned code it imitates.
codesign --force --sign - --identifier local.deadfall.drill "$APP/Contents/Resources/deadfall-drill"
codesign --force --options runtime --sign "$IDENTITY" "$APP"
codesign --verify --strict "$APP"

"$APP/Contents/Resources/deadfalld" --selftest
"$APP/Contents/MacOS/Deadfall" --selftest

if [ "${1:-}" = "--install" ]; then
  pkill -x Deadfall 2>/dev/null || true
  rm -rf /Applications/Deadfall.app
  ditto "$APP" /Applications/Deadfall.app
  echo "Installed /Applications/Deadfall.app"
fi
