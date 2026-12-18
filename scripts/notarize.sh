#!/bin/bash
# Run from a trusted checkout on a release Mac. Never publish or fall back to ad-hoc signing.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${DEADFALL_SIGN_IDENTITY:?Set the full Developer ID Application identity}"
: "${DEADFALL_INSTALLER_IDENTITY:?Set the full Developer ID Installer identity}"
: "${DEADFALL_NOTARY_PROFILE:?Set the notarytool keychain profile}"
[[ "$DEADFALL_SIGN_IDENTITY" == "Developer ID Application: "* ]] || exit 1
[[ "$DEADFALL_INSTALLER_IDENTITY" == "Developer ID Installer: "* ]] || exit 1
team=$(printf '%s\n' "$DEADFALL_SIGN_IDENTITY" | sed -nE 's/^.*\(([A-Z0-9]{10})\)$/\1/p')
[[ -n "$team" && "$DEADFALL_INSTALLER_IDENTITY" == *" ($team)" ]] || { echo "Signing teams must match." >&2; exit 1; }
unset DEADFALL_SKIP_SELFTEST
./scripts/build.sh
app=build/Deadfall.app
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist")
pkg="build/Deadfall-$version.pkg"
for item in "$app" "$app/Contents/Resources/deadfalld" "$app/Contents/Resources/deadfall-drill"; do
    codesign --verify --strict -R="anchor apple generic and certificate leaf[subject.OU] = \"$team\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists" "$item"
done
./scripts/make-installer.sh
pkgutil --check-signature "$pkg"
xcrun notarytool submit "$pkg" --keychain-profile "$DEADFALL_NOTARY_PROFILE" --wait
xcrun stapler staple "$pkg"
xcrun stapler validate "$pkg"
spctl --assess --type install --verbose=2 "$pkg"
(cd build && shasum -a 256 "Deadfall-$version.pkg" > "Deadfall-$version.pkg.sha256")
echo "Verified $pkg. Recompute release checksums and provenance from the stapled package."
