<p align="center"><img src="Resources/AppIcon.png" width="160" alt="Deadfall icon"></p>

# Deadfall

A tripwire antivirus for macOS 26. It lays decoy password files, browser cookies and crypto wallets where infostealers look. When any process touches them, it freezes that process on the spot and asks you what happens next. Next to that is a scanner that remembers every file it has seen, so rescans take seconds.

## What it does

- **Tripwire (real-time).** A root helper reads Apple's Endpoint Security stream through `eslogger`. It freezes a process (SIGSTOP on its whole group) when it:
  - opens a decoy;
  - reads a guarded file without being its own app (see below);
  - reads a browser's password or cookie store without being that browser;
  - fakes a password prompt, tests a login password with `dscl`, or asks the keychain for a browser's Safe Storage key;
  - or does one of nine other things AMOS-, Poseidon- and Banshee-style stealers do.

  You then choose: end it, or let it continue.
- **How it happened.** Press How it happened on a catch, or on the full-screen alarm:
  - The programs that led to it, from launchd to the one caught, drawn left to right. Click one for its path, how it was started, who signed it, when it started and where it was downloaded from. Long chains fold their middle into "+N".
  - The helper records this the moment it catches something, after the freeze. It never reads environment variables, and arguments that look like passwords, tokens or keys are saved as •••.
  - What it was about to do, said for that kind of catch, and a recovery checklist for it with links to Startup items, Quarantine and Scan. Deadfall remembers which steps you ticked for each catch.
  - Telegram and Obsidian reports carry the chain as text: names, signers and download addresses, never arguments.
- **Catching it earlier.** The same helper also freezes and asks when:
  - **a new program from a download** runs: from Downloads, a downloaded disk image or the hidden copy macOS runs unmoved apps from, and either naming no developer or carrying one Apple never checked. A download that names no developer is also caught after you drag it to Applications or save it elsewhere. Letting it continue remembers that exact build by its code hash, and covers the helpers the app starts from inside itself. macOS asks for your password once so the helper learns it; cancel, and it's paused again the next time it opens. A download that was ended instead, at once or with no answer, offers **Allow this app**. Tripwire settings list the downloads you let run, each with Remove. Programs you build yourself aren't downloads.
  - **a shell runs a script from a downloaded disk image:** the "drag this into Terminal" trick.
  - **a downloaded script runs:** curl or wget piped into a shell, `bash -c "$(curl …)"`, base64 decoded into a shell, AppleScript's `do shell script` doing the same, `eval` or `source` of a download, or a file just fetched to /tmp, your temporary folder, ~/Library, ~/.cache or ~/.local being run. Official installers (Homebrew, rustup, Oh My Zsh, nvm, bun, Deno) are allowed by their exact address. A fetch and a shell that aren't plainly joined only alert.
  - **backups are deleted:** `tmutil delete`, `deletelocalsnapshots`, `thinlocalsnapshots`, `disable`, `disablelocal`, `removedestination`, `diskutil apfs deleteSnapshot`, or files deleted inside a Time Machine backup, by anything but you typing at a prompt (Terminal, iTerm2, tmux, VS Code, ssh), System Settings, or an app you trust.
- **Tripwire settings (⌘,).**
  - **Decoys:** 16 of them, grouped as browsers, wallets (Exodus, Electrum, Atomic, Ledger Live, Trezor Suite, Bitcoin Core), developer keys (AWS, SSH, Kubernetes, GitHub CLI, Google Cloud) and messaging (Telegram). Each has its own switch. A decoy stays off when its real app is on the Mac.
  - **Believable bait:** each Mac gets its own made-up person, with a name, email and sites, and decoys are backdated. Their dates move weekly so they look in use.
  - **Your own bait:** place a passwords note, wallet file, SSH key, AWS keys or kubeconfig wherever you like.
  - **Canary keys:** paste a free canarytokens.org AWS key or kubeconfig as a decoy's content. You get an email if a thief tries it, even if it got past Deadfall.
  - **Decoy rewrites:** Deadfall writes each decoy beside its spot and renames it into place, so it never opens a decoy the helper watches.
  - **When something trips:** freeze and ask (the default), freeze then end it after N minutes with no answer, alert only, or end it at once.
  - **Alarm:** a notification, or a full-screen red alert. Either way, a catch plays the sound you pick: Deadfall's own (two soft bell strikes falling a tritone, played twice; gentle, but it doesn't sound like good news) or one of macOS's built-in alert sounds.
  - **Critical catches** (bait taken, a fake password prompt, ransomware) never hide behind Focus. If Apple grants Deadfall critical alerts (the `com.apple.developer.usernotifications.critical-alerts` entitlement), they arrive as critical alerts that break through Focus and mute. Until then they always get the full-screen alert, even when the alarm is set to a notification.
  - **Learning mode:** alerts only for 24 hours. Alerts about decoys, guarded files and browser stores offer **Trust this app**.
  - **Trusted apps,** such as backup tools, may read decoys, browser stores and guarded files. Trust is pinned to the developer team that signed the app.
  - **Applying:** settings reach the root helper when you apply them, with one admin password prompt.
- **Guarded files.** These are your real secrets, and only their own app and Apple's services may open them:
  - the login keychain (signed apps may read it too, since many use it through macOS);
  - Apple Notes;
  - Telegram (both the Mac app and Telegram Desktop);
  - Exodus, Electrum, Atomic, Ledger Live, Trezor Suite and Bitcoin Core wallets.

  Each guard applies only when that app is installed. You can guard any file or folder in your home and choose which apps may read it.

  Apple's copy and script tools (`cp`, `osascript`, `curl`, `python3`…) count as outsiders, because stealers drive them.
- **Ransomware guard.** The same helper freezes any process that rewrites 8 or more files in Documents, Desktop, Pictures or iCloud Drive with ciphertext within 20 seconds. Ciphertext here means high entropy with no known file-format header. Zip-based documents, images, media, hidden folders and Apple's own services don't count.
- **Cage.** Drop a sketchy app or script on the Cage page to run it inside Apple's own sandbox (`sandbox-exec`), with no entitlement needed.
  - Its home folder is a fake one stocked with trash browser passwords, cookies, keychain, wallets, SSH and AWS keys.
  - Your real home and drives are walled off, and so are your SSH agent and Deadfall's own incident log.
  - The keychain, Apple Events, `security`, `dscl`, `osascript`, `sudo`, `launchctl` and `open` are blocked.
  - It starts with only the basics in its environment (path, language, terminal, user name), so none of your tokens or settings come along.
  - Its internet is your choice: none, real, **through Tor**, or a **fake internet** in the style of [INetSim](https://www.inetsim.org). With the fake one, the sandbox lets the app reach only a local web proxy inside Deadfall. Every request gets a harmless made-up answer (a page, a picture, an empty script, a dummy download) and is listed on the Cage page: method, address, and how much the app tried to send, which you can save and inspect. Plain HTTP is seen in full; for HTTPS only the site's name. Programs that honor the proxy settings (curl, Python, Go, most scripts) show up; an app that ignores them can't get online at all.
  - If you run INetSim yourself, for example in a Linux VM or container (REMnux ships it), set its `service_bind_address` so the Mac can reach its HTTP service and enter `host:port` on the Cage page. Plain web requests are then handed to INetSim and its answers come back to the app.
  - **Through Tor** works like the fake internet, except the requests really go out, through Tor. Each one is still listed first, and plain HTTP uploads are still seen in full. Sites see a Tor address, not yours. HTTPS stays encrypted end to end; plain HTTP can be read by the Tor relay it leaves from. `.onion` sites work. Each caged app gets its own Tor circuits.
    - Deadfall runs its own private copy of the `tor` inside Tor Browser, but only after macOS confirms it's signed by the Tor Project. It never runs a `tor` it can't check, such as Homebrew's. Without Tor Browser it uses a Tor already running on port 9050 or 9150.
    - Tor starts when you pick this mode and takes 10 to 60 seconds to connect; the Cage page shows how far along it is. It stops when you switch away and no caged app is using it, and when Deadfall quits.
    - Most Mac apps ignore proxy settings, so in Tor and fake modes they get no internet at all. Tor mode is for scripts and command-line tools.
  - Whenever its internet isn't real, the app can't look up web addresses either: both of macOS's ways of looking up names are walled off, so nothing leaks out as a DNS lookup.
  - **What the walls blocked:** every wall is tagged, and Deadfall follows the kernel's sandbox reports in the system log, so each app's row lists what it tried and was stopped from doing, with counts. For example: read `~/Library/Keychains/login.keychain-db`, open your keychain, use your SSH keys, look up a web address, run `osascript`. A try at your keychain or SSH keys sends one alert per app.
  - Each trash file's last-read time starts at the year 2000, so Deadfall sees exactly what the app reached for and tells you it got trash.
- **Crypto miners.**
  - The helper freezes anything started with a mining pool address or as a known miner such as XMRig.
  - Even with the helper off, the app checks your processes every 5 seconds. It flags miner settings at once, and flags an unsigned program that keeps more than 1.5 cores busy for a minute.
- **Clipboard guard.** Clipper malware waits for you to copy a crypto address, then swaps in the attacker's.
  - Deadfall checks the clipboard's change counter ten times a second and reads the text only after a change. It keeps only the last crypto address it saw, and a copied command it warned you about until you dismiss it.
  - It flags a different address of the same kind appearing within 2 seconds, or two changes inside a tenth of a second ending on an address. It alerts you and offers to put your address back.
  - It covers Bitcoin, Ethereum, Monero, Tron, Litecoin, Dogecoin and Solana addresses.
  - macOS asks before an app reads the clipboard in the background. Until you set Deadfall to Allow under Privacy & Security, Paste from Other Apps, it doesn't read it.
  - **Paste-into-Terminal guard** (on unless you turn it off): a command copied from a browser, chat or mail app that would download and run a script, decode base64 into a shell, strip macOS's download mark, or run shell commands through AppleScript gets an alert at once, naming where it downloads from. **Make it harmless** swaps it for a note that does nothing when pasted. Homebrew's real install line passes; look-alikes are named.
- **Browser extensions.** For Chrome, Brave, Edge, Vivaldi, Opera, Arc and Chromium, Deadfall lists every extension with what it can do. That covers reading every site, talking to programs on the Mac, controlling tabs, rerouting traffic and reading cookies.
  - It flags extensions that didn't come from a browser's store: loaded unpacked, forced on by policy, installed by another program, or updating from a server of their own.
  - It also flags "External Extensions" files, which make a browser install an extension on its next start.
  - macOS may keep Deadfall out of some browsers' folders. The page says which, and Full Disk Access lets it in.
- **Fire drill.** A separate, ad-hoc-signed program (`deadfall-drill`) re-enacts thirteen real malware behaviors, aimed only at fake data:
  - dropping a stealer and the EICAR test file into Downloads;
  - stealing inside the cage;
  - sweeping decoys;
  - faking a password prompt, wrapped so it never shows;
  - testing a password against an account that doesn't exist;
  - asking for a browser key that doesn't exist;
  - uploading a zip to 127.0.0.1's discard port;
  - writing a startup item that's never loaded;
  - leaving a file that tells a Chrome-family browser to install an extension from a package that doesn't exist;
  - encrypting its own test files;
  - tapping the keyboard without recording anything;
  - copying a made-up crypto address and swapping in another, with your clipboard saved first and put back after;
  - and mining against a pool on this Mac, where none runs.

  The Fire drill page runs the steps one at a time, shows which protection caught each, then deletes everything the drill made.
- **Mic, camera & keys.**
  - Names each process recording from the microphone, through CoreAudio's process objects.
  - Shows when a camera turns on.
  - Lists every program with an event tap on key presses, the way keyloggers work.
  - Sends an alert when something starts listening or an unsigned program taps the keyboard, and gives unsigned keyboard watchers an End it button.
- **Scanner.**
  - Quick scans also check every running program and every startup item's program, wherever it lives, so malware hiding in `~/Library` or a dot-folder can't sit outside the scan.
  - A quick scan runs every day, and threat intel updates every day (both optional). Deadfall can open at login.
  - Fingerprints are matched against MalwareBazaar and your own hash list.
  - Apple XProtect's YARA rules, YARA-Forge's community rules and Deadfall's own infostealer heuristics run on every core.
  - ClamAV is optional.
- **File memory.**
  - Each file is kept as folder id, name, size, modified time and raw 32-byte SHA-256, about 150 bytes per file.
  - An unchanged file is never read again.
  - A fingerprint cleared by the current rules is never rule-scanned again, wherever it shows up.
  - New threat intel is checked against everything ever seen with one SQL join, without rescanning.
  - VirusTotal answers are cached per hash for a week, so repeat lookups cost no API credits.
- **Other apps.** Settings › Apps connects three apps you may already use. Each is off until you set it up.
  - **Shortcuts:** pick one of your shortcuts and it runs for every catch, with the details (title, program, rule, severity, action, date) as a JSON input it can read with Get Dictionary from Input. Text yourself, flash a light, log it anywhere.
  - **Telegram:** make a bot with @BotFather, paste its token (kept in the keychain), send the bot `/start`, and every catch arrives as a message on your phone.
  - **Obsidian:** pick a folder in your vault and each catch becomes a note with properties (date, program, rule, severity, action) you can sort and query.
- **VirusTotal lookups** show what Bitdefender, Norton, Kaspersky, ESET and about 60 other engines say about a file. Lookups send the hash only. Uploading a file is a separate button on the Analyze page, and it asks first.
- **Analyze an app.** Drop any app on the Analyze page, or press Analyze on something Deadfall caught.
  - Who signed it: Apple, the Mac App Store, a Developer ID (and whether Apple checked that build), a test certificate, a self-signed name anyone can make up, or nobody. Also its team, signing date, tamper protection, Gatekeeper's verdict, and parts inside signed by someone else.
  - Signs it was changed after its developer signed it: re-signed while carrying a commercial release's parts, a developer team named inside it that isn't the signer, a stale Apple ticket, tamper protection off despite that ticket, and an administrator helper that obeys any app using its name. A ticket Gatekeeper now rejects for a Developer ID app is reported as Apple withdrawing its approval.
  - What it can do, what it installed (background services matched by exact name, never by a look-alike's prefix, with root or not and whether the installed copy matches the bundled one), where it came from, what Deadfall caught it doing, and a full scan of every file inside it.
  - VirusTotal: look up the main program's and helpers' fingerprints. Sending the app to VirusTotal's sandbox zips and uploads it (32 MB at most) only after a warning that uploads are shared and can't be taken back, then shows detections and what the sandbox saw it touch. Every VirusTotal request shares one limit of 4 a minute.
  - Run it in the cage from the same page.
  - **Disk images are checked as they open:** apps and installers Apple never checked, Terminal scripts and bare programs at the top two levels, instructions to right-click Open or drag something into Terminal (in a text file or the window's background picture), and a full scan. Problems arrive as an alert; the Analyze page shows the details.
- **Signatures you can't fake by name.** A signature with no team counts as Apple's only when it chains to Apple. A self-signed app is untrusted everywhere, so cracked apps re-signed with a made-up name now get flagged. Scans skip Deadfall only when the bundle carries Deadfall's own signature, not just its bundle id.
- **Every startup place, not just launchd.** The Startup items page groups by place: launch agents and daemons, login and background items (from `sfltool dumpbtm`, read by the helper), apps reopened at login, shell startup files, cron and at jobs, periodic scripts, login and logout hooks, login screen, directory services, Spotlight and Quick Look plugins, and browser and managed policies. Every list shows the items to check first and the rest as plain lines behind "+N more". It flags unsigned, hidden or shared-folder programs, and shell lines that download, decode base64, run AppleScript, open a raw connection, stand in for `sudo`, move zsh's startup files or start a hidden program; a login item whose app was deleted is a quiet leftover. The helper alerts (never freezes) when something other than their usual writer adds to those places, apps reopened at login aside: macOS rewrites that list at every logout. It also re-reads the shell files, and the files in your home folder they `source`, every half minute, which catches one swapped for a link or written through a hard link, and alerts at medium when a program nobody verifiable signed changes one, even with nothing risky in it. Your own edits, Homebrew's own programs, installers and MDM stay quiet.
- **Permissions.** The Privacy page lists every app holding Full Disk Access, Accessibility, Screen Recording, Input Monitoring, the camera, the microphone, Automation or Developer Tools, read-only from macOS's own records, and flags unsigned apps and apps that aren't the copy macOS recorded the permission for; a removed app's leftover is listed quietly. The helper alerts when an app gains one, naming who gave it; high when the app is unsigned or the grant didn't come from you in System Settings or a prompt, and also when such a grant names an app Deadfall can't find. An app you build in Xcode stays medium.
- **Wallet apps.** Ledger Live, Exodus, Trezor Suite, Atomic Wallet, Electrum, Sparrow, Wasabi, Bitcoin Core, Guarda and Coinomi are checked file by file (`codesign --verify --deep --strict`) and held to the developer team first seen. A broken seal, a missing signature or a new team shows on the Overview as "This isn't the real <wallet>." The helper raises a critical alert when anything but the installer, the app's own updater (same team as when the helper first saw the app) or Finder writes inside one, and the Overview checks again right away. Finder doesn't count within ten minutes of `osascript`, which can drive it. Removing a wallet app is quiet.
- **Time Machine check** on the Hardening page: whether it's set up, how old the last backup is (over a week is a warning), whether the disk is connected, and local snapshots. With the disk connected, **Verify latest backup** checks every file against the checksum Time Machine recorded, in the background.
- **Hardening, network and startup audits** with one-click fixes. Startup items in your own LaunchAgents can be stopped and moved to Quarantine, and restored from there. Fixes that need admin rights go through the macOS password dialog; Deadfall never sees the password.

## Speed

On a MacBook with about 390,000 files in the quick-scan folders (most of them iCloud placeholders):

| Scan | Time |
|---|---|
| First quick scan (reads every file once) | minutes, once |
| Quick scan, nothing changed | **~2 s** |
| Quick scan after a rules update (6,400 code files re-checked) | ~10 s |

How:
- A shared directory queue spreads the walk over every core.
- iCloud-only files are skipped without being downloaded.
- Only files that can carry code are considered: by extension, or by Mach-O, script or zip magic bytes on executables.
- Rules are precompiled into one `.yarc`.
- YARA reads files up to 32 MB. Larger ones are still checked against the hash list.

## Build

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

## Security of Deadfall itself

- The root helper is installed by one admin script:
  - It writes the LaunchDaemon plist inline; nothing goes through a user-writable temp file.
  - It copies the helper to a root-owned path first. It then checks that copy with `codesign -R` against a requirement pinned to its identifier and the signing team, and won't install a helper that fails.
- The helper and the app are built with the hardened runtime.
- The helper refuses to write unless its support folder is a real directory owned by root and not group- or world-writable. It appends incidents with `O_NOFOLLOW`.
- Before freezing a process, the helper checks that its pid still runs the program the event named, so a reused pid is never frozen.
- API keys stay in the login keychain. SQL is parameterized. Hashes are validated as hex before they go into a URL.

### Keeping malware off Deadfall

Deadfall has no Endpoint Security entitlement of its own, so it can't block anything before it happens. It sees what happened a moment later and freezes the program that did it. Within that limit:

- **The app belongs to root.** Turning protection on makes `/Applications/Deadfall.app` root's and closed to writes, with no access lists left on it, then checks its signature before the helper is copied out of it. The helper checks this every 30 seconds and warns if it changes, and it reopens Deadfall by path only while the app is root's and signed by the same team as the helper. Otherwise it records "Deadfall's app was replaced. Don't type your password into it."
- **Nothing may stop Deadfall quietly.** A signal or suspend aimed at the app, the helper or its `eslogger` is a critical catch, and the sender is frozen. Deadfall resumes itself if paused and reopens itself if killed. Allowed: Deadfall itself, launchd, Force Quit, the Dock and Activity Monitor. Any other Apple program gets an alert, and Apple's shells, `kill`, `killall`, `pkill`, `launchctl`, `osascript` and the like are frozen, since a script can drive them. The helper also wakes the app every 30 seconds if something paused it. The app refuses Apple Events asking it to quit, except from its own Quit, the Dock and logging out.
- **Its pieces stay put.** Renaming, deleting, truncating or re-permissioning the app, the helper, its LaunchDaemon plist, the catch log, the status file or root's copy of the settings is a critical catch. So is anything but Deadfall changing its scan memory, rules or quarantine, including through a hard link, a clone or an access list. "Deadfall" here means the installed app or the helper, by path: a copy signed the same way somewhere else doesn't count. `launchctl`, `defaults`, `tccutil` and friends run against Deadfall are frozen too. Scripts Deadfall itself runs as root (installing, applying, turning off) write `/Library/Application Support/Deadfall/.applying` first; the helper allows that script's process group for two minutes. Apple's Installer updating the app is allowed.
- **Frozen stays frozen.** Anything but Deadfall or root sending SIGCONT to a frozen program is frozen too, and the program is stopped again. That includes `launchctl kill`, which has launchd send it. The shell that started it (`fg`, or closing its Terminal window) is left alone, and the program stays frozen. The helper remembers what's frozen across restarts.
- **A dead helper shows.** The helper writes its status every 30 seconds and says "stopped" when it's told to quit. The app counts protection as on only while that's fresh, the pid is the helper and it isn't paused, and it notifies you when protection drops without you turning it off. It also notifies you when the catch log gets shorter, and when Full Disk Access for the helper or Deadfall's login item is removed.
- **Settings in force come from root.** Turning on or applying writes the settings to `/Library/Application Support/Deadfall/settings.json`, owned by root. At launch Deadfall puts those back over its own preferences, so `defaults write` can't trust an app or switch the lock off behind your back. Changes you made but never applied are dropped too, except the lock: switched on in either copy, it stays on.
- **Optional Touch ID lock.** Settings › Ask for Touch ID to change settings. While it's on, every control that changes a setting is locked until you unlock it with Touch ID, or your password on a Mac without it. It stays open for two minutes of use and closes when you switch to another app. Trusting an app and letting a frozen program continue always ask, lock or not.
- `scripts/build.sh` fails if the app or the helper carries `get-task-allow`, `allow-dyld-environment-variables` or `disable-library-validation`.

What it can't do yet:
- Malware running as root can still win in the end. It can write the marker itself, or unload the helper faster than Deadfall reacts. An Endpoint Security entitlement (a system extension that can deny events) is the real fix.
- Builds signed with an Apple Development certificate aren't notarized. Developer ID signing and notarization would let Gatekeeper vouch for Deadfall too.
- Reading another program's memory (`get_task`), injecting threads into it and posting fake clicks aren't watched yet. The lock's Touch ID check is what stops fake clicks on the buttons that matter.
- The catch log could also be made append-only with `chflags sappnd`.
