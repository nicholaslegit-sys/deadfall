#!/bin/bash
# Builds build/Deadfall-<version>.pkg: a macOS Installer package that puts Deadfall.app in /Applications,
# then turns on real-time protection (decoys and the root helper) and opens the app's welcome window.
# Run scripts/build.sh first. Signs the package when a "Developer ID Installer" identity is in the keychain.
set -euo pipefail
cd "$(dirname "$0")/.."

APP=build/Deadfall.app
[ -d "$APP" ] || { echo "Build the app first: scripts/build.sh" >&2; exit 1; }
VERSION=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$APP/Contents/Info.plist")
WORK=build/installer
rm -rf "$WORK"
mkdir -p "$WORK/root/Applications" "$WORK/resources"
ditto "$APP" "$WORK/root/Applications/Deadfall.app"

# Not relocatable: otherwise Installer "updates" whatever copy of Deadfall it finds, such as one in build/, instead of /Applications.
pkgbuild --analyze --root "$WORK/root" "$WORK/component.plist" >/dev/null
plutil -replace 0.BundleIsRelocatable -bool NO "$WORK/component.plist"
# COPYFILE_DISABLE: no ._postinstall metadata file beside the script
# The postinstall runs only this app's code as root's setup: its code hash travels with it.
mkdir -p "$WORK/scripts"
cp Resources/installer/scripts/postinstall "$WORK/scripts/"
codesign -dvvv "$APP" 2>&1 | sed -n 's/^CDHash=//p' > "$WORK/scripts/app.cdhash"
grep -Eq '^[0-9a-f]{40}$' "$WORK/scripts/app.cdhash" || { echo "Couldn't read the app's code hash." >&2; exit 1; }
COPYFILE_DISABLE=1 pkgbuild --quiet --root "$WORK/root" --component-plist "$WORK/component.plist" --identifier local.deadfall.app \
         --version "$VERSION" --install-location / --scripts "$WORK/scripts" "$WORK/Deadfall-app.pkg"

cp Resources/installer/welcome.html Resources/installer/conclusion.html "$WORK/resources/"
# The icon, small, in the window's bottom-left corner. AppIcon.png has transparent margins, so it sits inset.
sips -z 168 168 Resources/AppIcon.png --out "$WORK/resources/background.png" >/dev/null
sed "s/VERSION/$VERSION/" Resources/installer/distribution.xml > "$WORK/distribution.xml"

OUT="build/Deadfall-$VERSION.pkg"
productbuild --quiet --distribution "$WORK/distribution.xml" --resources "$WORK/resources" --package-path "$WORK" "$OUT"
IDENTITY=${DEADFALL_INSTALLER_IDENTITY:-$(security find-identity -v -p basic | awk -F'"' '/Developer ID Installer/{print $2; exit}')}
if [ -n "$IDENTITY" ]; then
  # Two lines, not "&&": set -e ignores a failure on the left of &&, and an unsigned package would read as built.
  productsign --sign "$IDENTITY" "$OUT" "$OUT.signed"
  mv "$OUT.signed" "$OUT"
else
  echo "No Developer ID Installer identity: the package is unsigned, so other Macs will warn before opening it." >&2
fi
echo "Built $OUT"
