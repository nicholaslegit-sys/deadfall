<sub>[← Deadfall](../README.md) · [Install](install.md) · [Real-time protection](real-time-protection.md) · **Scanning and analysis** · [The Cage](cage.md) · [Your Mac's weak spots](weak-spots.md) · [Fire drill](fire-drill.md) · [How it defends itself](security-model.md) · [Privacy](privacy.md)</sub>

---

# Scanning and analysis

The scanner, the memory that makes rescans take seconds, and the tools for taking an app apart.

The scanner works on its own. It needs no decoys and doesn't need protection turned on: a traditional on-demand and daily scan, with the same rules and fingerprints real-time protection uses. Rule scanning uses Homebrew's `yara` (`brew install yara`), and MalwareBazaar's fingerprints need its free Auth-Key; the Threat database page says if either is missing.

## Reading the results

**Scan incomplete** means a requested engine was unavailable, a file or folder could not be read, or a rule check failed. Findings still appear. Check the notes and retry. Counts of rule checks refer to distinct file contents. The scan separately lists cloud placeholders and size limits. These are deliberate exclusions. Results describe the selected scope and available rules only.

Stopping a scan leaves its partial findings on the Scan page and keeps the previous result on Overview. The app saves counts and coverage for the last finished scan. Older results have unknown coverage. A new scan refreshes the details.

## Scanner

- Quick scans also check every running program and every startup item's program, wherever it lives, so malware hiding in `~/Library` or a dot-folder can't sit outside the scan.
- A quick scan runs every day, and threat intel updates every day (both optional). Deadfall can open at login.
- Fingerprints are matched against MalwareBazaar's, ThreatFox's (the past week's) and your own hash list.
- Apple XProtect's YARA rules, YARA-Forge's community rules and Deadfall's own infostealer heuristics run on every core.
- ClamAV is optional.
- Scans skip folders full of caches and bulk data: `node_modules`, `.git`, Caches, Containers, Group Containers, DerivedData, the Trash, Mail, Music, Movies, the Photos library and a few more. They also skip files over 200 MB, which aren't checked against the hash list either.

## File memory

- Each file is kept as folder id, name, size, modified time and raw 32-byte SHA-256, about 150 bytes per file.
- An unchanged file isn't read again until the rules change.
- A fingerprint cleared by the current rules is never rule-scanned again, wherever it shows up.
- At the end of each scan, new threat intel is checked against every file ever seen in that scan's folders with one SQL join, without reading them again.
- VirusTotal answers are cached per hash for a week, so repeat lookups cost no API credits.

## VirusTotal lookups

VirusTotal lookups show what about 70 engines, Bitdefender, Norton, Kaspersky and ESET among them, say about a file. Lookups send the hash only. Uploading a file is a separate button on the Analyze page, and it asks first.

## Other lookups

**Check other sources**, beside every VirusTotal button and on the Analyze page, asks these at once and shows one line from each. Each gets the file's SHA-256 and nothing else.

| Service | Key | What it says |
|---|---|---|
| CIRCL hashlookup | none | Whether it's a known file from a software library (NIST's NSRL and others), or listed as malicious |
| AlienVault OTX | optional | How many community threat reports name it, and the families they call it |
| MalwareBazaar | abuse.ch | Whether it's a known malware sample, and its family |
| ThreatFox | abuse.ch | Whether it's listed as a sign of malware |
| URLhaus | abuse.ch | How many web addresses spread it |
| MetaDefender | free | How many of OPSWAT's engines flag it |

Every key is free: make an account, then paste the key under **Keys** on the Threat database page. One abuse.ch Auth-Key opens MalwareBazaar, ThreatFox and URLhaus. Hybrid Analysis isn't here: its API documentation needs a browser to read, so its replies couldn't be checked.

## Who attacks Macs, and how

The Threat database page shows what's known, from two free sources that need no key, fetched with **Update now**:

- **Techniques.** The macOS techniques in MITRE ATT&CK, per tactic, against the ones the real-time helper catches as they happen, and the techniques behind Deadfall's catches on your Mac. Known malware is caught by its signature whatever technique it uses, so the helper's count isn't the scanner's.
- **Groups.** The groups ATT&CK documents using malware made for Macs, or techniques only Macs have, with what they used. A group that used only a cross-platform tool that also runs on Macs, like Cobalt Strike, isn't counted.
- **Exploited bugs.** The Apple vulnerabilities in CISA's Known Exploited Vulnerabilities catalog: how many, how many in the past year and in ransomware, the weaknesses (CWE) behind them, and the latest. Each has a fix from Apple, so keeping macOS up to date protects you from them.

ATT&CK's full file is about 55 MB. It's downloaded only when ATT&CK publishes a new release, about twice a year, and only a summary of a few dozen KB is kept.

## Analyze an app

Drop any app on the Analyze page, pick one from the list of your apps, or press Analyze on something Deadfall caught.
- Who signed it: Apple, the Mac App Store, a Developer ID (and whether Apple checked that build), a test certificate, a self-signed name anyone can make up, or nobody. Also its team, signing date, tamper protection, Gatekeeper's verdict, and parts inside signed by someone else.
- Signs it was changed after its developer signed it: re-signed while carrying a commercial release's parts, a developer team named inside it that isn't the signer, a stale Apple ticket, tamper protection off despite that ticket, and an administrator helper that obeys any app using its name. A ticket Gatekeeper now rejects for a Developer ID app is reported as Apple withdrawing its approval.
- What it can do, what it installed (background services matched by exact name, never by a look-alike's prefix, with root or not and whether the installed copy matches the bundled one), where it came from, what Deadfall caught it doing, and a scan of the files inside it, with the scanner's usual skips.
- VirusTotal: look up the main program's and helpers' fingerprints. Sending the app to VirusTotal's sandbox zips and uploads it (32 MB at most) only after a warning that uploads are shared and can't be taken back, then shows detections and what the sandbox saw it touch. Every VirusTotal request shares one limit of 4 a minute.
- Run it in the cage from the same page.
- **Look inside** opens the inspector: every part with code in the app (frameworks, helpers, XPC services, extensions, login items, loose programs and libraries) in a tree. For each part it shows the signature and certificate chain, identifier, team, code hash, hardened runtime, library validation and sandbox, the architectures, the macOS it needs and the SDK it was built with, every library it loads and where that library was found, every entitlement (the risky ones in plain words), and the Info.plist basics. If Apparency is installed, one button opens the same app there.
- **Dylib hijacking**, as Objective-See's Dylib Hijack Scanner checks it: a library the app looks for first in a folder you can write to, or a missing optional one, in a part that doesn't insist on libraries from its own developer. It shows in the verdict and on the part in the inspector.
- **Any other file** dropped on the page goes straight to the inspector for its signature and Gatekeeper's verdict, as What's Your Sign does. Installer packages also get `pkgutil`'s signature check.
- **Disk images are checked as they open:** apps and installers Apple never checked, Terminal scripts and bare programs at the top two levels, instructions to right-click Open or drag something into Terminal (in a text file or the window's background picture), and a scan of the disk. Problems arrive as an alert; the Analyze page shows the details.

## Signatures you can't fake by name

A signature with no team counts as Apple's only when it chains to Apple. A self-signed app is untrusted everywhere, so cracked apps re-signed with a made-up name now get flagged. Scans skip Deadfall only when the bundle carries Deadfall's own signature, not just its bundle id.

## Speed

On a MacBook with about 390,000 files in the quick-scan folders (most of them iCloud placeholders):

| Scan | Time |
|---|---|
| First quick scan (reads every file that can carry code once) | minutes, once |
| Quick scan, nothing changed | **~2 s** |
| Quick scan after a rules update (6,400 code files re-checked) | ~10 s |

How:
- A shared directory queue spreads the walk over every core.
- iCloud-only files are skipped without being downloaded.
- Only files that can carry code are considered: by extension, or by Mach-O, script or zip magic bytes on executables.
- Rules are precompiled into one `.yarc`.
- YARA reads files up to 32 MB. Larger ones, up to 200 MB, are still checked against the hash list.

## Community rule updates

Deadfall checks the expected GitHub release location, HTTP response and SHA-256 digest published for the YARA-Forge core archive before extraction. It validates compilation before atomically replacing the installed rules. If the installed rule hash changes, the next successful update downloads and verifies the archive again. The digest and archive both come from the upstream release. This checks integrity but cannot independently establish the publisher’s identity.

## USB storage

On the Scan page, enable **Scan USB drives when connected**. While open, Deadfall queues newly mounted external local volumes that macOS diskutil identifies as USB. This excludes network shares, disk images and devices macOS reports with a different bus type. Reconnect drives that were attached before enabling the option. Grant removable volume access when macOS asks.

The scanner uses normal scan limits, the current optional ClamAV setting and a separate list of the last ten volume results. An unplugged or stopped scan is marked interrupted. The scanner does not block access to the drive. Check findings and incomplete checks before opening files.
