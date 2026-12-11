<sub>[← Deadfall](../README.md) · [Install](install.md) · **Real-time protection** · [Scanning and analysis](scanning.md) · [The Cage](cage.md) · [Your Mac's weak spots](weak-spots.md) · [Fire drill](fire-drill.md) · [How it defends itself](security-model.md) · [Privacy](privacy.md)</sub>

---

# Real-time protection

The tripwire and everything else the root helper and the app watch for while you work.

## Tripwire (real-time)

A root helper reads Apple's Endpoint Security stream through `eslogger`. It freezes a process (SIGSTOP on its whole group, and on everything it started) when it:
- opens a decoy;
- reads a guarded file without being its own app (see below);
- reads a browser's password or cookie store without being that browser;
- fakes a password prompt, tests a login password with `dscl`, or asks the keychain for a browser's Safe Storage key;
- or does one of nine other things AMOS-, Poseidon- and Banshee-style stealers do.

You then choose: end it, or let it continue.

### What it set loose

A stealer often hands the upload to a program of its own that breaks away from it: started in a session of its own, or handed to launchd by a double fork. Freezing the stealer's group alone would leave that uploader running. So the helper freezes the whole family:
- Everything the program caught started, still running: its children, programs a double fork handed to launchd, and helpers macOS counts as started by it, however many generations down. The helper keeps two hours of who started whom from `eslogger`'s fork and exec events. Each record names the parent by process number and start time, so a number handed out again later never counts.
- Anything it started in the instant before the freeze is frozen as soon as that event is read.
- Never what Deadfall never freezes: macOS's desktop, Terminal and other terminals, and Deadfall itself.

On a theft (a decoy, a guarded file, a browser's passwords or key, or an archive upload), the helper also locks what the family was about to send. A file qualifies only if it's in a temporary folder on the Mac's own disk (where stealers pack what they take), the family made it in the ten minutes before the catch, still has it open, and nothing else has it open. Your documents and apps' own data never qualify. The file is made root's and readable by no one else. It's never moved or deleted.

Letting the catch continue gives the locked files back as they were, even if they were renamed, then lets the family continue. Ending it ends the family, everything the catch lists, which can include a terminal session or a `tmux` it started. The files stay locked, since they were packed to leave the Mac. The catch lists both. The fire drill's "Set an uploader loose" step measures, on your Mac, how long an uploader like that kept running after the decoy was read.

## How it happened

Press How it happened on a catch, or on the red alert window:
- The programs that led to it, from launchd to the one caught, drawn left to right. Click one for its path, how it was started, who signed it, when it started and where it was downloaded from. Long chains fold their middle into "+N".
- The helper records this the moment it catches something, after the freeze. It never reads environment variables, and arguments that look like passwords, tokens or keys are saved as •••.
- What it was about to do, said for that kind of catch, and a recovery checklist for it with links to Startup items, Quarantine and Scan. Deadfall remembers which steps you ticked for each catch.
- Telegram and Obsidian reports carry the chain as text: names, signers and download addresses, never arguments.
- With Telegram connected, Settings can also message you when the screen wakes while the Mac is locked, as Objective-See's DoNotDisturb does for lid openings. You get one each time you wake it yourself too, at most every five minutes.

## Catching it earlier

The same helper also freezes and asks when:
- **a new program from a download** runs: from Downloads, a downloaded disk image or the hidden copy macOS runs unmoved apps from, and either naming no developer or carrying one Apple never checked. A download that names no developer is also caught after you drag it to Applications or save it elsewhere. Letting it continue remembers that exact build by its code hash, and covers the helpers the app starts from inside itself. macOS asks for your password once so the helper learns it; cancel, and it's paused again the next time it opens. A download that was ended instead, at once or with no answer, offers **Allow this app**. Tripwire settings list the downloads you let run, each with Remove. Programs you build yourself aren't downloads.
- **a shell runs a script from a downloaded disk image:** the "drag this into Terminal" trick.
- **a downloaded script runs:** curl or wget piped into a shell, `bash -c "$(curl …)"`, base64 decoded into a shell, AppleScript's `do shell script` doing the same, `eval` or `source` of a download, or a file just fetched to /tmp, your temporary folder, ~/Library, ~/.cache or ~/.local being run. Official installers (Homebrew, rustup, Oh My Zsh, nvm, bun, Deno) are allowed by their exact address. A fetch and a shell that aren't plainly joined only alert.
- **backups are deleted:** `tmutil delete`, `deletelocalsnapshots`, `thinlocalsnapshots`, `disable`, `disablelocal`, `removedestination`, `diskutil apfs deleteSnapshot`, or files deleted inside a Time Machine backup, by anything but you typing at a prompt (Terminal, iTerm2, tmux, VS Code, ssh), System Settings, or an app you trust.

## Tripwire settings (⌘,)

- **Decoys:** 16 of them, grouped as browsers, wallets (Exodus, Electrum, Atomic, Ledger Live, Trezor Suite, Bitcoin Core), developer keys (AWS, SSH, Kubernetes, GitHub CLI, Google Cloud) and messaging (Telegram). Each has its own switch. A decoy stays off when its real app is on the Mac.
- **Believable bait:** each Mac gets its own made-up person, with a name, email and sites, and decoys are backdated. Their dates move weekly so they look in use.
- **Your own bait:** place a passwords note, wallet file, SSH key, AWS keys or kubeconfig wherever you like.
- **Canary keys:** paste a free canarytokens.org AWS key or kubeconfig as a decoy's content. You get an email if a thief tries it, even if it got past Deadfall.
- **Decoy rewrites:** Deadfall writes each decoy beside its spot and renames it into place, so it never opens a decoy the helper watches.
- **When something trips:** freeze and ask (the default), freeze then end it after N minutes with no answer, alert only, or end it at once.
- **Alarm:** a notification, or a red alert window. It sits in the middle of the screen above your other windows without covering them; move it, or close it to decide later. One shows at a time: catches that come while it is open arrive as notifications and wait in the app. Either way, a catch plays the sound you pick: Deadfall's own (two soft bell strikes falling a tritone, played twice; gentle, but it doesn't sound like good news) or one of macOS's built-in alert sounds.
- **Critical catches** (bait taken, a fake password prompt, ransomware) never hide behind Focus. If Apple grants Deadfall critical alerts (the `com.apple.developer.usernotifications.critical-alerts` entitlement), they arrive as critical alerts that break through Focus and mute. Until then they always get the red alert window, even when the alarm is set to a notification.
- **Learning mode:** alerts only for 24 hours. Alerts about decoys, guarded files and browser stores offer **Trust this app**.
- **Trusted apps,** such as backup tools, may read decoys, browser stores and guarded files. Trust is pinned to the developer team that signed the app.
- **Applying:** settings reach the root helper when you apply them, with one admin password prompt.

## Guarded files

These are your real secrets, and only their own app and Apple's services may open them:
- the login keychain (signed apps may read it too, since many use it through macOS);
- Apple Notes;
- Telegram (both the Mac app and Telegram Desktop);
- Exodus, Electrum, Atomic, Ledger Live, Trezor Suite and Bitcoin Core wallets.

Each guard applies only when that app is installed. You can guard any file or folder in your home and choose which apps may read it.

Apple's copy and script tools (`cp`, `osascript`, `curl`, `python3`…) count as outsiders, because stealers drive them.

## Ransomware guard

The same helper freezes any process that rewrites 8 or more files in Documents, Desktop, Pictures or iCloud Drive with ciphertext within 20 seconds. Ciphertext here means high entropy with no known file-format header. Zip-based documents, images, media, hidden folders and Apple's own services don't count.

## Crypto miners

- The helper freezes anything started with a mining pool address or as a known miner such as XMRig.
- Even with the helper off, the app checks your processes every 5 seconds. It flags miner settings at once, and flags an unsigned program that keeps more than 1.5 cores busy for a minute.

## Clipboard guard

Clipper malware waits for you to copy a crypto address, then swaps in the attacker's.
- Deadfall checks the clipboard's change counter ten times a second and reads the text only after a change. It keeps only the last crypto address it saw, and a copied command it warned you about until you dismiss it.
- It flags a different address of the same kind appearing within 2 seconds, or two changes inside a tenth of a second ending on an address. It alerts you and offers to put your address back.
- It covers Bitcoin, Ethereum, Monero, Tron, Litecoin, Dogecoin and Solana addresses.
- macOS asks before an app reads the clipboard in the background. Until you set Deadfall to Allow under Privacy & Security, Paste from Other Apps, it doesn't read it.
- **Paste-into-Terminal guard** (on unless you turn it off): a command copied from a browser, chat or mail app that would download and run a script, decode base64 into a shell, strip macOS's download mark, or run shell commands through AppleScript gets an alert at once, naming where it downloads from. **Make it harmless** swaps it for a note that does nothing when pasted. Homebrew's real install line passes; look-alikes are named.

## Mic, camera & keys

- Names each process recording from the microphone, through CoreAudio's process objects.
- Shows when a camera turns on.
- Lists every program with an event tap on key presses, the way keyloggers work.
- Sends an alert when something starts listening or an unsigned program taps the keyboard, and gives unsigned keyboard watchers an End it button.

## Telling your other apps

- **Other apps.** Settings › Apps connects three apps you may already use. Each is off until you set it up.
  - **Shortcuts:** pick one of your shortcuts and it runs for every catch, with the details (title, program, rule, severity, action, date) as a JSON input it can read with Get Dictionary from Input. Text yourself, flash a light, log it anywhere.
  - **Telegram:** make a bot with @BotFather, paste its token (kept in the keychain), send the bot `/start`, and every catch arrives as a message on your phone.
  - **Obsidian:** pick a folder in your vault and each catch becomes a note with properties (date, program, rule, severity, action) you can sort and query.
