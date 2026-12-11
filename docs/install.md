<sub>[← Deadfall](../README.md) · **Install** · [Real-time protection](real-time-protection.md) · [Scanning and analysis](scanning.md) · [The Cage](cage.md) · [Your Mac's weak spots](weak-spots.md) · [Fire drill](fire-drill.md) · [How it defends itself](security-model.md) · [Privacy](privacy.md)</sub>

---

# Install

Three ways in: one line in Terminal, the installer package from a release, or a build from source.

## One line in Terminal

```bash
curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh | bash
```

[The script](../install.sh) downloads the latest release's installer package and checks it against that release's `SHA256SUMS.txt`. Then it installs it: macOS's `sudo` asks for your password, and the script never sees it. Last, it opens Deadfall. If Deadfall is already open, it waits for you to quit it from the menu bar, since Deadfall won't let another program close it. It stops before installing anything if a check fails.

- `DEADFALL_VERSION=0.9.0` before `bash` installs that version instead of the latest.
- `NO_COLOR=1` turns off the colour and animation.
- To read it before running it: `curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh | less`

## From a release

Download `Deadfall-<version>.pkg` from [the latest release](https://github.com/nicholaslegit-sys/deadfall/releases/latest) and open it. It installs the app, lays the decoys, starts the root helper, then opens a welcome window that walks you through the rest.

Release builds aren't notarized yet, so macOS stops the first open. Go to System Settings › Privacy & Security and press **Open Anyway**. Before you do, check you got what was built here:

```bash
shasum -a 256 Deadfall-*.pkg    # compare with SHA256SUMS.txt from the same release
gh attestation verify Deadfall-*.pkg --repo nicholaslegit-sys/deadfall
```

The second line proves the package came out of this repository's release workflow, from a tagged commit, and nobody touched it in between.

## Build it yourself

Requires macOS 26 and Xcode 26, plus `brew install yara` (ClamAV is optional).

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
3. Optional: in **Threat database**, add a free MalwareBazaar Auth-Key (for hashes) and a free VirusTotal API key. Both are stored in your login keychain.
