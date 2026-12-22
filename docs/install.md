<sub>[← Deadfall](../README.md) · **Install** · [Real-time protection](real-time-protection.md) · [Scanning and analysis](scanning.md) · [The Cage](cage.md) · [Your Mac's weak spots](weak-spots.md) · [Fire drill](fire-drill.md) · [How it defends itself](security-model.md) · [Privacy](privacy.md)</sub>

---

# Install

Three ways in: one line in Terminal, the installer package from a release, or a build from source.

Deadfall needs macOS 26 on a Mac with Apple silicon. For scanning: `brew install yara`. Without it, scans skip every rule set.

## One line in Terminal

```bash
curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh | bash
```

[The script](../install.sh) downloads the latest release's installer package and checks it against that release's `SHA256SUMS.txt`. Then it installs it: macOS's `sudo` asks for your password, and the script never sees it. Last, it opens Deadfall. If Deadfall is already open, it waits for you to quit it from the menu bar, since Deadfall won't let another program close it. It stops before installing anything if a check fails. The checksums prove the package matches the release, not who built it; to check that too, verify the package by hand as [the next section](#from-a-release) shows.

- Updating from 0.9.1 or earlier? Use [the release's package](#from-a-release), or in 0.9.1 Settings › About › **Check now** and **Update**. Neither needs protection turned off, though macOS may ask you to allow the helper's Full Disk Access again afterwards. While they protect, those versions take this line for a downloaded script and freeze it.
- To install a given version instead of the latest: `curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh | DEADFALL_VERSION=0.9.0 bash`
- `NO_COLOR=1` turns off the colour and animation.
- To read it before running it: `curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh | less`

## From a release

Download `Deadfall-<version>.pkg` from [the latest release](https://github.com/nicholaslegit-sys/deadfall/releases/latest) and verify it before opening it. If Deadfall is already open, quit it from its menu bar icon first. The package installs the app, lays the decoys, starts the root helper, then opens a welcome window that walks you through the rest.

Release builds are signed ad hoc: they aren't notarized or signed with an Apple developer certificate yet, so macOS stops the first open. Go to System Settings › Privacy & Security and press **Open Anyway**. Before you do, check you got what was built here:

```bash
shasum -a 256 Deadfall-*.pkg    # compare with SHA256SUMS.txt from the same release
gh attestation verify Deadfall-*.pkg --repo nicholaslegit-sys/deadfall \
  --signer-workflow nicholaslegit-sys/deadfall/.github/workflows/release.yml --source-ref refs/heads/main
```

The second line proves the package came out of this repository's release workflow, on main, and nobody touched it in between. It works for releases from 0.9.1 on; 0.9.0 has no attestation. If you installed `gh` after turning protection on, first press **Remove** beside GitHub CLI token under Real-time protection › Decoys, then run `gh auth login`: that decoy sits where `gh` keeps its login, and `gh` gets frozen for opening it.

A release that carries `SHA256SUMS.txt.asc` is also signed with Deadfall's release key, [release-key.asc](release-key.asc). Its fingerprint is `613B 7A36 8213 F0F9 2F29  8433 C4AC 48C0 26C1 59F5`. With [GnuPG](https://gnupg.org) installed, in the folder holding the release's files:

```bash
curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/docs/release-key.asc | gpg --import
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt    # "Good signature from Deadfall Release", with the fingerprint above
shasum -a 256 -c --ignore-missing SHA256SUMS.txt  # every file you downloaded says OK
```

The signature says the maintainer vouches for those files; the attestation says the release workflow built them.

In-app updates of ad-hoc builds require a recent GitHub CLI at /opt/homebrew/bin/gh. It checks the package against the release's attestation (`Deadfall-<version>.sigstore.json`), which must name this repository, its release workflow and the main branch, before Deadfall asks for administrator access. No GitHub login is needed for releases that carry that file; older ones are looked up on GitHub, which needs `gh auth login`. If verification fails, installation stops. On Developer ID builds the updater requires a matching installer team and Gatekeeper acceptance on the root-owned copy.

## Build a notarized installer

On a trusted release Mac, set the full Developer ID Application and Developer ID Installer certificate names in the environment variables DEADFALL_SIGN_IDENTITY and DEADFALL_INSTALLER_IDENTITY, respectively. Both must belong to the same team. Store credentials with Apple’s notarytool in the login keychain and set DEADFALL_NOTARY_PROFILE to that profile name. Run ./scripts/notarize.sh. It builds, signs and tests the app, submits the package to Apple, staples and checks the ticket, runs Gatekeeper assessment and writes a fresh checksum. It does not publish anything. Only distribute the stapled package after those checks succeed. The existing GitHub workflow continues to produce ad-hoc builds.

## Check it hasn't been tampered with

Settings › About › **Check for tampering** checks four things:

- the app's signature still matches every file inside it, so nothing changed it after it was built;
- only an administrator can change those files;
- the helper installed as root is the one the app carries;
- the app's code hash is the one published with its version's release on GitHub. The code hash covers the program, its `Info.plist` and the seal over every other file, so the same hash means the same files.

The release workflow publishes that hash along with the files it built, so the check proves the app matches the release on GitHub, not who made the release. For releases from 0.9.1 on, `gh attestation verify Deadfall-<version>.zip --repo nicholaslegit-sys/deadfall --signer-workflow nicholaslegit-sys/deadfall/.github/workflows/release.yml --source-ref refs/heads/main` proves a download was built by the release workflow from this repository's code.

Something with your administrator password could change that check along with the app. This one doesn't rely on Deadfall at all, only on Apple's `codesign`:

```bash
v=0.10.0; d=$(mktemp -d) && cd "$d" \
  && curl -fsSLO "https://github.com/nicholaslegit-sys/deadfall/releases/download/v$v/Deadfall-$v.zip" \
  && curl -fsSLO "https://github.com/nicholaslegit-sys/deadfall/releases/download/v$v/SHA256SUMS.txt" \
  && grep " Deadfall-$v.zip" SHA256SUMS.txt | shasum -a 256 -c && ditto -xk "Deadfall-$v.zip" . \
  && codesign --verify --deep --strict /Applications/Deadfall.app \
  && codesign -dvvv Deadfall.app /Applications/Deadfall.app 2>&1 | grep '^CDHash='
```

The two `CDHash` lines must match.

## Updates

Deadfall asks once, after its first run, whether to look for a new version every day. If you say yes, it asks GitHub for the newest release once a day. When there is one, it shows what changed. **Update** downloads the package and checks it against the release's `SHA256SUMS.txt`. macOS then asks for your password, and as root Deadfall copies the package into a folder only root can open, checks that copy against the same hash, and installs it. Deadfall then reopens as the new version and shows what's new. Turn the daily look on or off, or look now, in Settings › About.

## Uninstall

Settings › About › Uninstall Deadfall asks for your administrator password, then removes the helper and its startup file, the system folder with the catch log, the decoys and the app. Your scan history, rules and quarantine stay in `~/Library/Application Support/Deadfall`, so nothing you quarantined is lost; delete that folder yourself to remove them too.

## Build it yourself

Requires a Mac with Apple silicon, macOS 26 and Xcode 26, plus `brew install yara` (ClamAV is optional).

```bash
./scripts/build.sh            # build, sign, run both self-tests
./scripts/build.sh --install  # same, then copy to /Applications, owned by root (asks for your password once)
```

Other commands:
- `./scripts/make-installer.sh` builds `build/Deadfall-<version>.pkg`. It installs the app, then a postinstall step turns on protection exactly as the app's Turn on button does: Deadfall, run as you, lays the decoys and prints the helper install script (`--install-script`), which Installer runs as root. The app then opens its welcome window. The package is signed only if a Developer ID Installer identity is in the keychain.
- `Deadfall.app/Contents/MacOS/Deadfall --bench quick` times a scan from the terminal. It also takes `full` or a path.
- `--selftest` runs the self-tests.
- `swift scripts/make-icon.swift` renders `Resources/AppIcon.svg` into the app icon.
- `swift scripts/make-sound.swift Resources/Tripped.caf` remakes the caught-bait sound.

## Turning on the tripwire

The installer package does step 1 for you, and on first launch the **welcome window** walks through the rest and ticks each step off as it notices it done (Help › Welcome to Deadfall brings it back).

1. Open Deadfall and click **Turn on protection**. macOS asks for an admin password to install the helper.
2. In System Settings → Privacy & Security → Full Disk Access, add `/Library/PrivilegedHelperTools/local.deadfall.daemon`.
3. Optional: in **Threat database**, add free keys: an abuse.ch Auth-Key (MalwareBazaar's and ThreatFox's hashes, and lookups), a VirusTotal API key, and a MetaDefender API key. They're stored in your login keychain.
