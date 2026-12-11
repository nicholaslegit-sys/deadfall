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

![Improved](https://img.shields.io/badge/IMPROVED-4F6D7A?style=flat-square)

- ▲ The red alert is a window you can move, not the whole screen. One shows at a time; catches that arrive while it's open come as notifications.
- ▲ A burst of events from one program no longer lags the Mac. Its family is frozen and its files locked once, not once per event.

![Fixed](https://img.shields.io/badge/FIXED-2E5E99?style=flat-square)

- ✔ Deadfall caught itself reading your keychain for the keys you saved, froze, and woke 30 seconds later to say something had paused it, over and over. Opening Threat database looked like a crash. Deadfall's own app is no longer caught for this.
- ✔ Threat database and Analyze read the keychain once when they open, not on every redraw.
- ✔ Turning protection on failed on a Mac that had never had a privileged helper, because the folder for one didn't exist yet. Deadfall now makes it.

![Removed](https://img.shields.io/badge/REMOVED-B23A2E?style=flat-square)

- ✖ The full-screen alarm. The red alert window replaces it.

![Security](https://img.shields.io/badge/SECURITY-B7791F?style=flat-square)

- ⚑ The installer package sets protection up only from the app it carried, checked by its code hash. Before, a program with admin rights could swap the app in between and have its own commands run as root.
- ⚑ The one-line installer downloads, checks and installs as root, in a folder only root can open, so nothing can swap the package after it's checked.
- ⚑ A program that joins a frozen group no longer slips past having its family frozen and its files locked.
- ⚑ The helper trusts only Deadfall's own app, signed as the app, with every folder down to it locked. The fire drill now runs with the hardened runtime, so nothing can load code into it.
- ⚑ Check for tampering counts access lists as a way to change the app's files.

## 0.9.0 · 2026-12-11

![Added](https://img.shields.io/badge/ADDED-2F7D4F?style=flat-square)

- ✚ The tripwire: decoy passwords, cookies, wallets and keys. Anything that opens one is frozen where it stands until you decide.
- ✚ Real-time protection with a root helper that watches every program start, file open and attempt to stop Deadfall.
- ✚ A scanner using YARA, MalwareBazaar, XProtect and, if you like, ClamAV. It works whether or not the decoys are out.
- ✚ The Cage, for running something you don't trust with no way out; the fire drill; and checks of your Mac's weak spots.
- ✚ Anonymous threat counts and crash reports, off unless you switch them on.
- ✚ Themes, and a printed look throughout.
