# Security and bug bounty

Deadfall installs a helper that runs as root, freezes other programs and guards your passwords and wallets. A hole in it is a hole in the thing that's supposed to keep you safe. So if you find one, we want to hear about it first, and we'll put your name on the fix.

## Report it privately

**[Open a private security advisory →](https://github.com/nicholaslegit-sys/deadfall/security/advisories/new)**

Only you and the maintainers can see it. Please don't open a public issue, discussion or pull request for a vulnerability, and don't post it anywhere else until it's fixed.

A good report has:

- what's affected: the app, the `deadfalld` helper, the installer package, the one-line installer (`install.sh`, which runs as root), the Cage, the fire drill, the build scripts or the release workflow;
- the Deadfall version (About Deadfall) or the commit you built, and your macOS version;
- the steps and a working proof of concept;
- what an attacker gets out of it, and what they need before they start (a user account, an app the user opened, admin rights).

## What happens next

| | Our target |
|---|---|
| We confirm we've got it | 3 days |
| We tell you whether it's valid and how severe | 10 days |
| Fix released: Critical | 14 days |
| Fix released: High | 30 days |
| Fix released: Medium and Low | 90 days |

We keep you posted along the way, credit you in the advisory unless you'd rather we didn't, and request a CVE through GitHub when one fits.

## What you get

Deadfall is free, and so is this program: there's no cash. A valid report gets you:

- credit in the published security advisory, unless you'd rather stay anonymous;
- a CVE, requested through GitHub, when the bug fits one;
- your name in the [Hall of Fame](#hall-of-fame) below.

## Severity

Severity decides how fast a fix ships (see above) and how the advisory is rated.

| Severity | For example |
|---|---|
| **Critical** | An unprivileged program gets root through `deadfalld`, the installer, its postinstall script, or a script Deadfall runs as root. A caged app reaches your real home folder, keychain or SSH agent. Malware running as you turns Deadfall off, kills it or swaps the app, with no catch and no warning. |
| **High** | A general technique that lets an unprivileged program read a decoy, a guarded file or a browser's password or cookie store without being frozen. Changing Deadfall's settings or trusted apps without the admin prompt, or without Touch ID while the lock is on. Getting a frozen program running again. API keys, bot tokens or passwords leaking out of the keychain into logs, reports or Telegram and Obsidian notes. |
| **Medium** | A general bypass of one of the earlier catches: download-then-run, the paste-into-Terminal guard, backup deletion, the ransomware guard, miner detection. Steering Deadfall into freezing or ending a program it shouldn't. Making a catch name the wrong program or hide the real one. |
| **Low** | Hardening gaps with a real but narrow path to harm, small information leaks, bugs that need an unlikely setup. |

Several bugs chained into one attack count as one report, rated by where the chain ends.

## In scope

- Everything in this repository: `Sources/`, `scripts/`, `install.sh`, `Resources/installer/` and `.github/workflows/`.
- The collector behind the opt-in threat counts and crash reports (`collector/`, `.github/scripts/`) and the threat map (`site/`): anything that keeps or reveals more than [docs/privacy.md](docs/privacy.md) says, ties a report to a person or Mac, or lets a report write into this repository beyond the issue text.
- Release builds from this repository's [Releases](https://github.com/nicholaslegit-sys/deadfall/releases) page, and builds made from `main`.
- How Deadfall uses outside tools and services. VirusTotal's own bugs belong to VirusTotal, but Deadfall sending it something it shouldn't is ours.

## Out of scope

- The limits [docs/security-model.md](docs/security-model.md) already lists under [What it can't do yet](docs/security-model.md#what-it-cant-do-yet): malware that's already root, `get_task` and thread injection, fake clicks, unnotarized builds, the catch log not being append-only.
- Attacks that need root to begin with, or physical access to an unlocked Mac.
- Attacks that only work after you, the user, press Let it continue or Trust this app on the malware itself, unless Deadfall's own screen misled you into it.
- One malware sample Deadfall misses, or one harmless file it flags. Those are detection reports, not vulnerabilities: [file them here](https://github.com/nicholaslegit-sys/deadfall/issues/new?template=detection.yml). A technique that defeats a whole protection is in scope.
- Bugs in macOS, Homebrew, YARA, ClamAV, Tor, VirusTotal, MalwareBazaar, ThreatFox, URLhaus, CIRCL, AlienVault OTX, MetaDefender, MITRE ATT&CK, CISA, YARA-Forge or Telegram themselves. Report those to their owners.
- Slowing Deadfall down or flooding it with events, unless that silently switches protection off.
- Inflating or skewing the threat map's numbers. It counts what opted-in Macs report and doesn't claim to be more than that.
- Flooding the collector until Cloudflare's free daily limits run out. Counts wait on each Mac and go out on a later day. A way to read or link what's stored is in scope.
- Scanner output, best-practice notes and theoretical issues with no working proof of concept.
- Social engineering, phishing, or anything aimed at the maintainers' accounts.

### Known issues

Already on our list, so they won't be credited as new finds, though a pull request that fixes one is very welcome:

- Homebrew's `yara` and `yarac` are writable by your own user, so a trojaned `yarac` gets the same allowance Deadfall's rules compiler does.

## Rules

- Test on your own Mac or a virtual machine you control. Never on anyone else's.
- Don't run real malware anywhere but your own lab, and don't touch other people's data.
- One vulnerability per report. If two people find the same thing, the first complete report gets the credit.
- Keep it private until the fix is released or 90 days have passed since your report, whichever comes first. If a fix needs longer, we'll ask, and agree on a date together.
- Asking for money in exchange for not publishing ends the conversation.

## Safe harbor

If you act in good faith and follow this policy, we consider your research authorized. We won't take legal action against you or ask anyone else to, including under anti-hacking laws such as the U.S. Computer Fraud and Abuse Act or anti-circumvention laws such as the DMCA. If someone else takes legal action over research this policy allowed, we'll make it known that you had our permission.

If something you want to test isn't clearly covered here, ask in a private advisory before you try it.

## Supported versions

The latest release and `main`. Older releases don't get fixes; update instead.

## Release signing key

Release signatures (`SHA256SUMS.txt.asc`) are made with the key in [docs/release-key.asc](docs/release-key.asc), fingerprint `613B 7A36 8213 F0F9 2F29  8433 C4AC 48C0 26C1 59F5`. A signature from any other key isn't ours. [Install](docs/install.md#from-a-release) shows how to check one.

## Hall of Fame

The people who've made Deadfall harder to beat.

| Who | What they found | When |
|---|---|---|
| *Nobody yet.* | *Be the first.* | |
