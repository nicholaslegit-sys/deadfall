# Changelog

What changed in each release, newest first. A release's notes on GitHub are its section here, and Deadfall shows the same list after it updates.

<!--
How to add a change: put it under "Unreleased", below its kind's badge, starting with its icon. Add the badge if the
section doesn't have it yet. `node .github/scripts/changelog.mjs check` says what's wrong, if anything.

![Added](https://img.shields.io/badge/ADDED-2F7D4F?style=flat-square)            - ✚ Something new.
![Improved](https://img.shields.io/badge/IMPROVED-4F6D7A?style=flat-square)      - ▲ Something that works better.
![Fixed](https://img.shields.io/badge/FIXED-2E5E99?style=flat-square)            - ✔ Something that was broken.
![Removed](https://img.shields.io/badge/REMOVED-B23A2E?style=flat-square)        - ✖ Something that's gone.
![Security](https://img.shields.io/badge/SECURITY-B7791F?style=flat-square)      - ⚑ A fix that keeps you safer.

To release: node .github/scripts/changelog.mjs cut 1.2.3, then commit and push to main.
-->

## Unreleased

![Added](https://img.shields.io/badge/ADDED-2F7D4F?style=flat-square)

- ✚ **Check for tampering**, in Settings › About. It checks that Deadfall's signature still matches every file in it, that only an administrator can change them, that the root helper is the one the app carries, and that the app's code hash matches the one published with its release on GitHub.
- ✚ **What's new** appears after each update and in Settings › About.
- ✚ **Updates.** Deadfall asks once whether to check for a new version every day. When one is out, it shows what changed and installs it when you say so, after checking it against the release's checksums.
- ✚ **One line in Terminal** installs Deadfall: `curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh | bash`.
- ✚ **Who attacks Macs, and how**, on the Threat database page: MITRE ATT&CK's macOS techniques against the ones Deadfall catches as they happen, the groups documented using Mac malware, and the Apple bugs exploited in real attacks with the weaknesses (CWE) behind them, from CISA. Free, with no key.
- ✚ **Check other sources**, beside every VirusTotal button: CIRCL hashlookup and AlienVault OTX with no key, and MalwareBazaar, ThreatFox, URLhaus and MetaDefender with a free one. Each gets only the file's fingerprint, only when you press it.
- ✚ **ThreatFox's malware hashes**, with the same free abuse.ch Auth-Key as MalwareBazaar's.
- ✚ **Watches Git, AI tools, logins and your network settings.** The helper now reads and alerts on settings that run a program every time you use Git (a hooks folder, as the LawfulRAT backdoor sets, helpers, aliases); the MCP servers and hooks of Claude Code, Claude, Cursor, VS Code, Windsurf, Gemini CLI and Codex; SSH login keys, sudo rules and password modules; and the hosts file, proxies, DNS servers and trusted certificates. The Startup items page lists them all.
- ✚ **Script Editor downloads are frozen.** The newest ClickFix trick opens a ready-made script in Script Editor instead of asking you to paste into Terminal. A shell started from Script Editor, or from a script saved as an app, that downloads or decodes something is caught.
- ✚ **Bait for AI tool keys:** decoy MCP settings for Cursor and Windsurf, where stealers now look for API keys.
- ✚ **Encrypted DNS**, on the Network page: pick Quad9, Cloudflare, AdGuard DNS or your own provider, with icons for what each blocks and keeps. macOS installs it as a profile once you approve it; Deadfall never sees your lookups.
- ✚ **Uninstall Deadfall**, in Settings › About. It removes the helper, its system folder, the decoys and the app, and keeps your scan history and quarantine.

![Improved](https://img.shields.io/badge/IMPROVED-4F6D7A?style=flat-square)

- ▲ **Shared threat counts are harder to fake.** Turning sharing on gets an anonymous ID from the collector, paid for with a few seconds of computing, and each report carries it. The collector counts each ID once a day, gives out only a few IDs per internet address, and now counts up to five Macs on one home network instead of one. Deadfall 0.9.0's reports, which carry no ID, are no longer counted. [What the ID is.](docs/privacy.md#your-anonymous-id)
- ▲ **A catch is a normal notification**, marked Critical when it is, with End it and Let it continue buttons. Nothing takes over your screen.
- ▲ A burst of events from one program no longer lags the Mac. Its family is frozen and its files locked once, not once per event.
- ▲ The helper reads the event stream in one pass per line, not one search per watched file: about 60 times less work on every file opened, so a busy Mac no longer backs it up.
- ▲ A burst from one program is one catch to answer, not one per event. The rest are listed with it as Already frozen.
- ▲ An unsigned program run from a shared folder alerts once per folder in ten minutes, not once per program a build runs.
- ▲ After an update leaves the helper without Full Disk Access, Deadfall tells you, with the steps to give it back.

![Fixed](https://img.shields.io/badge/FIXED-2E5E99?style=flat-square)

- ✔ A fire drill could still add to the threat map: catches the helper reported just after it ended, the drill run from Terminal, and the EICAR test file. None of them count now.
- ✔ Deadfall caught itself reading your keychain for the keys you saved, froze, and woke 30 seconds later to say something had paused it, over and over. Opening Threat database looked like a crash. Deadfall's own app is no longer caught for this.
- ✔ Threat database and Analyze read the keychain once when they open, not on every redraw.
- ✔ An update could leave protection off: setup started the new helper while the old one was still stopping, and macOS refused it. Setup now waits for the old one to stop.
- ✔ Turning protection on failed on a Mac that had never had a privileged helper, because the folder for one didn't exist yet. Deadfall now makes it.
- ✔ An update turned protection back on after you'd turned it off.
- ✔ Finder's previews, iCloud Drive uploads, another browser importing your passwords, and apps that read your browser's list of profiles set off the tripwire.
- ✔ A frozen group whose first program had already exited, as curl does in `curl … | bash`, was never ended when you didn't answer.
- ✔ Deadfall's own one-line installer set off its paste guard.
- ✔ Deadfall can't be turned on from outside Applications, where it would catch itself reading your keychain.
- ✔ Stop now stops a scan's YARA and ClamAV pass, caged apps end when Deadfall quits, and a Shortcut that hangs is stopped after 30 seconds.
- ✔ Two crashes: a caged app sending a negative Content-Length, and a hash pasted in full-width digits.
- ✔ The miner watch no longer flags Homebrew and Rust tools that are just busy, and a script that only reads a browser's key isn't called a stealer.
- ✔ A decoy is no longer placed where the real tool already keeps its files, such as ~/.aws/config.

![Removed](https://img.shields.io/badge/REMOVED-B23A2E?style=flat-square)

- ✖ The full-screen alarm and the red alert window. A catch is only ever a notification.

![Security](https://img.shields.io/badge/SECURITY-B7791F?style=flat-square)

- ⚑ The installer package sets protection up only from the app it carried, checked by its code hash. Before, a program with admin rights could swap the app in between and have its own commands run as root.
- ⚑ The one-line installer downloads, checks and installs as root, in a folder only root can open, so nothing can swap the package after it's checked.
- ⚑ A program that joins a frozen group no longer slips past having its family frozen and its files locked.
- ⚑ The helper trusts only Deadfall's own app, signed as the app, with every folder down to it locked. The fire drill now runs with the hardened runtime, so nothing can load code into it.
- ⚑ Check for tampering counts access lists as a way to change the app's files.
- ⚑ Renaming, hard-linking or cloning a decoy or a protected file counts as touching it, so copying it out under another name is caught.
- ⚑ A browser's passwords and cookies may be read by that browser and macOS's own services, not by any Apple tool: `dd`, `head` or `sqlite3` driven by a script are caught.
- ⚑ The Cage writes only into its own throwaway home, and can't open other apps or start background jobs, which ran outside it.
- ⚑ The window the setup script opens for itself closes the moment it's done, so nothing can borrow it.
- ⚑ Update checks and the tamper check send no cookies, languages or system version.
- ⚑ A macOS service steered into opening a decoy is reported, not frozen, so the Mac can't be made to hang.
- ⚑ The threat-count collector asks for more work on a busy day, gives out IDs per home network rather than per address, keeps a crash's first sample, and makes room for new kinds of crash. At most three crash issues open a day, and ten at once.
- ⚑ Apple tools such as `grep`, `cp` or `cat` reading a protected file are caught when a script drives them, and so is Finder reading one soon after AppleScript ran. Deleting backups is caught from any tool but macOS's own.
- ⚑ A frozen program can't get loose by leaving its group, outliving its group's leader, or by an end-it timer taking a program it let go for one that was never decided.
- ⚑ Turning protection on puts a fresh copy of the app in place, owned by root from the start, so nothing that had it open for writing can change it after.
- ⚑ Permission alerts for an app calling itself Deadfall are muted only for the locked app in Applications.
- ⚑ Wallet and Telegram guards stay pinned to the developer that signed the app when they were first set, so an app swapped in under the same name doesn't inherit them.
- ⚑ A trusted app with no developer is pinned to the code it was when you trusted it, and trusting one from a catch is refused if it changed since. Adding one in Settings asks for Touch ID or your password, lock or not.
- ⚑ The installer package takes only your decoy choices from your preferences on a first install, and turning on from the app names any trusted apps, approvals or alert-only mode in the password dialog.
- ⚑ The Cage can't run programs it wrote, check your password, signal other programs, talk to their sockets, or reach the network through macOS's download service when it shouldn't.
- ⚑ Uninstalling an app removes only what is that app's: never another developer's helper, Deadfall's own, or files reached through `..` or a link.
- ⚑ The scanner never marks a file as checked that its rule scanners couldn't read. A folder named Music, Mail or Movies is scanned unless it's your own library, and a downloaded sparse disk image is checked like any other.
- ⚑ A risky line inside a shell startup function is caught when the file calls it or zsh runs it as a hook, and a startup file too big to read whole is flagged.
- ⚑ A fire drill settles only its own catches, never a real one by the same rule at the same moment.
- ⚑ Catch notes in Obsidian show what a caught program named itself and run, link or load none of it. Telegram connects only the chat that sends a code shown in Deadfall.
- ⚑ Tor mode won't send anything through a program of yours on Tor's port that isn't the Tor Project's own.
- ⚑ An app that moves itself into the process group of Deadfall's own app, or of a macOS service, can't get the helper to freeze them along with it when it's caught: only it and what it started are frozen.
- ⚑ A program that renames a signed app's file over its own can't pass for that app: the helper believes a running program's signature only while the file on disk is still what runs.

## 0.9.0 · 2026-12-11

![Added](https://img.shields.io/badge/ADDED-2F7D4F?style=flat-square)

- ✚ The tripwire: decoy passwords, cookies, wallets and keys. Anything that opens one is frozen where it stands until you decide.
- ✚ Real-time protection with a root helper that watches every program start, file open and attempt to stop Deadfall.
- ✚ A scanner using YARA, MalwareBazaar, XProtect and, if you like, ClamAV. It works whether or not the decoys are out.
- ✚ The Cage, for running something you don't trust with no way out; the fire drill; and checks of your Mac's weak spots.
- ✚ Anonymous threat counts and crash reports, off unless you switch them on.
- ✚ Themes, and a printed look throughout.
