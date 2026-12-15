<div align="center">

<img src="Resources/AppIcon.png" width="168" alt="Deadfall's icon: a trapper setting a deadfall">

# Deadfall

### The last, best antivirus your Mac will ever need. Completely free.

*No trial. No Pro tier. No catch, except the ones it makes.*

[![Threats caught worldwide](https://img.shields.io/endpoint?url=https%3A%2F%2Fnicholaslegit-sys.github.io%2Fdeadfall%2Fbadge.json&style=for-the-badge&labelColor=1B1B1F)](https://nicholaslegit-sys.github.io/deadfall/)
[![Tripwires sprung worldwide](https://img.shields.io/endpoint?url=https%3A%2F%2Fnicholaslegit-sys.github.io%2Fdeadfall%2Fbadge-tripwires.json&style=for-the-badge&labelColor=1B1B1F)](https://nicholaslegit-sys.github.io/deadfall/)
<br>
[![Build](https://img.shields.io/github/actions/workflow/status/nicholaslegit-sys/deadfall/ci.yml?branch=main&style=for-the-badge&label=build&labelColor=1B1B1F&logo=githubactions&logoColor=EDEAE2)](https://github.com/nicholaslegit-sys/deadfall/actions/workflows/ci.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/nicholaslegit-sys/deadfall/codeql.yml?branch=main&style=for-the-badge&label=codeql&labelColor=1B1B1F&logo=github&logoColor=EDEAE2)](https://github.com/nicholaslegit-sys/deadfall/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/nicholaslegit-sys/deadfall?style=for-the-badge&label=openssf%20scorecard&labelColor=1B1B1F)](https://scorecard.dev/viewer/?uri=github.com/nicholaslegit-sys/deadfall)
[![Latest release](https://img.shields.io/github/v/release/nicholaslegit-sys/deadfall?style=for-the-badge&label=release&labelColor=1B1B1F&color=7A95A3)](https://github.com/nicholaslegit-sys/deadfall/releases/latest)
<br>
[![macOS 26+, Apple silicon](https://img.shields.io/badge/macOS-26%2B%2C%20Apple%20silicon-7A95A3?style=for-the-badge&logo=apple&logoColor=EDEAE2&labelColor=1B1B1F)](docs/install.md)
[![Price: $0, forever](https://img.shields.io/badge/price-%240%2C%20forever-7A95A3?style=for-the-badge&labelColor=1B1B1F)](#no-catch)
[![Telemetry: off unless you turn it on](https://img.shields.io/badge/telemetry-off%20unless%20you%20turn%20it%20on-7A95A3?style=for-the-badge&labelColor=1B1B1F)](docs/privacy.md)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-7A95A3?style=for-the-badge&labelColor=1B1B1F)](LICENSE)
[![Bug bounty: Hall of Fame](https://img.shields.io/badge/bug%20bounty-hall%20of%20fame-B23A2E?style=for-the-badge&labelColor=1B1B1F)](SECURITY.md)

**[Install](#install)** · **[How a catch goes](#how-a-catch-goes)** · **[Docs](#whats-inside)** · **[Threat map](https://nicholaslegit-sys.github.io/deadfall/)** · **[Bug bounty](SECURITY.md)**

</div>

---

Mac malware stopped trying to break your computer a while ago. Now it wants what's on it: browser passwords, session cookies, crypto wallets, your keychain. A modern infostealer grabs the lot in a few seconds, ships it off and quits, and nothing looks wrong afterwards.

**Deadfall leaves it something to find.** It plants decoy passwords, cookies and wallets exactly where stealers go looking. The moment anything touches one, Deadfall freezes it on the spot, along with everything it started, and asks you what happens next. A frozen program can't send anything anywhere.

**It's a complete virus scanner too, decoys or not.** Scan on demand or every day against Apple's XProtect rules, YARA-Forge's community rules, MalwareBazaar's malware fingerprints and Deadfall's own infostealer checks, with ClamAV if you want it. Real-time protection still checks downloads on first run, stops ransomware and `curl | sh` typed in a terminal, and guards your real passwords with every decoy switched off. The bait is the extra layer, for the malware no signature knows yet.

## No catch

- **No account, no subscription, no Pro tier, no ads.** Every feature is in the free download, because the free download is all there is.
- **Nothing about you leaves your Mac unless you say so.** Updates only download: threat lists from MalwareBazaar, ThreatFox and YARA-Forge, MITRE ATT&CK and CISA's exploited-bug catalog, and ClamAV's if you use it. Past that, Deadfall talks only to services you switch on yourself (VirusTotal, Telegram, Tor). Sharing anonymous threat counts with the [threat map](https://nicholaslegit-sys.github.io/deadfall/) and sending crash reports are two more switches, both off until you flip them. [Exactly what they send.](docs/privacy.md)
- **Your files stay on your Mac.** A VirusTotal lookup sends a fingerprint, not the file. Uploading is a separate button, and it warns you first.
- **Open source, GPL-3.0.** Read every line, build it yourself, or check that a release was built from it.

## How a catch goes

1. **The bait.** Sixteen decoys: browser logins and cookies, six crypto wallets, AWS, SSH, Kubernetes, GitHub CLI and Google Cloud keys, and Telegram. Each Mac gets its own made-up owner, and the files are backdated, then re-dated when Deadfall starts once a week has passed, so they look lived in.
2. **The snap.** A helper running as root reads Apple's Endpoint Security stream. Anything that opens a decoy or reads a browser's passwords without being that browser, or runs a command that fakes a password prompt or asks the keychain for a browser's key, gets `SIGSTOP` on its whole process group.
3. **Your call.** End it, or let it continue. **How it happened** shows the whole chain from launchd down to the program caught: who signed each one, where it was downloaded from, what it was about to do, and a recovery checklist.

## What's inside

| Page | What's in it |
|---|---|
| **[Real-time protection](docs/real-time-protection.md)** | The tripwire, your real secrets guarded, downloads caught on first run, `curl \| sh` in a terminal, ready-made scripts in Script Editor and backup wipes stopped, plus ransomware, miner, clipboard, mic, camera and keylogger watches. |
| **[Scanning and analysis](docs/scanning.md)** | A full scanner that needs no decoys: XProtect's and YARA-Forge's rules, MalwareBazaar hashes and Deadfall's own heuristics on every core. Unchanged files aren't read again until the rules change, so a quick rescan takes about two seconds. |
| **[The Cage](docs/cage.md)** | Run a sketchy app in Apple's sandbox, in a fake home full of trash passwords, with its own connections cut, sent to a fake internet, or sent through Tor. See exactly what it reached for. |
| **[Your Mac's weak spots](docs/weak-spots.md)** | Startup places well beyond launchd, Git and AI-tool hooks, privacy permissions, wallet app integrity, browser extensions, Time Machine health, and encrypted DNS in two clicks. |
| **[Fire drill](docs/fire-drill.md)** | Fourteen real malware behaviors, re-enacted against fake data, so you can watch each one get caught on your own Mac. |
| **[How it defends itself](docs/security-model.md)** | Root-owned app, tamper alarms, a tamper check you can run, frozen stays frozen, an optional Touch ID lock, and an honest list of what it can't do yet. |
| **[Privacy](docs/privacy.md)** | The two opt-in switches, word for word what each one sends, and what the collector keeps. |

Five themes print the app in different inks and type, each with a light and a dark print: Linocut (the icon's own), Cyanotype, Trail camera, Ranger station and Graphite. Open them from the palette button at the top of the sidebar, Deadfall › Themes…, or Settings › General.

## Catches worldwide

Macs that share their counts feed the **[threat map](https://nicholaslegit-sys.github.io/deadfall/)**: threats caught each day and the tripwires they sprang, by country and kind, and nothing finer. Sharing is off until you turn it on, and the map is rebuilt every hour.

## Install

Deadfall needs macOS 26 on a Mac with Apple silicon. For scanning: `brew install yara`. Without it, scans skip every rule set.

Paste this into Terminal:

```bash
curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh | bash
```

It downloads the latest release, checks it against the release's checksums and installs it (macOS asks for your password). The package lays the decoys, starts the root helper and opens Deadfall. Protection starts once you give the helper Full Disk Access, which Deadfall's welcome window walks you through. **[Read the script](install.sh)** first if you like.

Or download `Deadfall-<version>.pkg` from [the latest release](https://github.com/nicholaslegit-sys/deadfall/releases/latest) and open it. Release builds are signed ad hoc: they aren't notarized or signed with an Apple developer certificate yet, so a package opened from your browser's downloads needs **Open Anyway** in System Settings › Privacy & Security. To check your download or build it yourself, see **[Install](docs/install.md)**.

Deadfall asks once whether to look for a new version each day, and updates only when you press Update. What changed in each release is in **[CHANGELOG.md](CHANGELOG.md)**, and Deadfall shows it after it updates.

## Bug bounty

Find a way past Deadfall, or a way to turn it against the Mac it's guarding, and your name goes on the fix: credit in the advisory, a CVE where one fits, and a place in the Hall of Fame. Scope, rules and safe harbor are in **[SECURITY.md](SECURITY.md)**. Report privately through a [security advisory](https://github.com/nicholaslegit-sys/deadfall/security/advisories/new), never as an issue.

## Something wrong?

- **It flagged something harmless, or missed something nasty:** [detection report](https://github.com/nicholaslegit-sys/deadfall/issues/new?template=detection.yml). The SHA-256 is enough; please don't attach malware.
- **Anything else broken:** [bug report](https://github.com/nicholaslegit-sys/deadfall/issues/new?template=bug.yml).
- **A question or an idea:** [ask here](https://github.com/nicholaslegit-sys/deadfall/issues/new?template=question.yml). To help with the code, see **[CONTRIBUTING.md](CONTRIBUTING.md)**.

## License

[GPL-3.0](LICENSE). Use it, change it, share it. If you ship a changed Deadfall, ship its source too.
