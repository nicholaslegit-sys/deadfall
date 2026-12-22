<sub>[← Deadfall](../README.md) · [Install](install.md) · [Real-time protection](real-time-protection.md) · [Scanning and analysis](scanning.md) · [The Cage](cage.md) · [Your Mac's weak spots](weak-spots.md) · [Fire drill](fire-drill.md) · **How it defends itself** · [Privacy](privacy.md)</sub>

---

# How it defends itself

The first thing smart malware does is switch the antivirus off. Deadfall expects that.

## Installing and running safely

- The root helper is installed by one admin script:
  - It writes the LaunchDaemon plist inline; nothing goes through a user-writable temp file.
  - It copies the helper to a root-owned path first. It then checks that copy with `codesign -R`, and won't install a helper that fails. For a build signed by a developer team, the check is the helper's identifier and that team. For an ad-hoc build, such as a release, it's the helper's exact code hash, which is stricter. The app is checked the same way.
- The installer package sets protection up from a copy of the app it checks first. It copies the app into a folder only root can change and checks that copy's code hash against the one written into the package when it was built. Only that copy prints the root script, so a program with admin rights can't swap in its own app between the install and the setup.
- The one-line installer downloads, checks and installs the package as root, in a folder only root can open. An update from inside Deadfall checks the download, then root copies it somewhere only root can change and checks it again before installing it.
- The helper, the app and the fire drill are built with the hardened runtime.
- The helper refuses to write unless its support folder is a real directory owned by root and not group- or world-writable. It appends incidents with `O_NOFOLLOW`.
- Before freezing a process, the helper checks that its pid still runs the program the event named, so a reused pid is never frozen.
- API keys stay in the login keychain. SQL is parameterized. Hashes are validated as hex before they go into a URL.
- `scripts/build.sh` fails if the app or the helper carries `get-task-allow`, `allow-dyld-environment-variables` or `disable-library-validation`.

## Keeping malware off Deadfall

Deadfall has no Endpoint Security entitlement of its own, so it can't block anything before it happens. It sees what happened a moment later and freezes the program that did it. "Frozen" below means while **When something trips** is set to freeze: in learning mode, or set to Only alert me, these catches only alert, and set to End it right away, the program is ended. Within that limit:

### The app belongs to root

Turning protection on makes `/Applications/Deadfall.app` root's and closed to writes, with no access lists left on it, then checks its signature before the helper is copied out of it. The helper checks this every 30 seconds and warns if it changes, and it reopens Deadfall by path only while the app is root's, closed to writes and signed the same way as the helper. Otherwise it records "Deadfall's app was replaced. Don't type your password into it." For an ad-hoc build, such as a release, "signed the same way" proves little, since anyone can sign ad hoc. There, root owning the app is what protects it.

### Nothing may stop Deadfall quietly

A signal or suspend aimed at the app, the helper or its `eslogger` is a critical catch, and the sender is frozen. Deadfall resumes itself if paused and reopens itself if killed. Allowed: Deadfall itself, launchd, Force Quit, the Dock and Activity Monitor. Any other Apple program gets an alert, and Apple's shells, `kill`, `killall`, `pkill`, `launchctl`, `osascript` and the like are frozen, since a script can drive them. They're known by signature as well as name, so a renamed copy, or `pkill` saved as `pgrep`, is frozen too, and a copy of an Apple program saved as `Dock` or `Finder` outside the sealed system isn't spared as one. The helper also wakes the app every 30 seconds if something paused it. The app refuses Apple Events asking it to quit, except from its own Quit, the Dock and logging out.

### Its pieces stay put

Renaming, deleting, truncating or re-permissioning the app, the helper, its LaunchDaemon plist, the catch log, the status file or root's copy of the settings is a critical catch. So is anything but Deadfall changing its scan memory, rules or quarantine, including through a hard link, a clone or an access list. "Deadfall" here means the installed app or the helper, by path: a copy signed the same way somewhere else doesn't count. `launchctl`, `defaults`, `tccutil` and friends run against Deadfall are frozen too. Scripts Deadfall itself runs as root (installing, applying, turning off) write `/Library/Application Support/Deadfall/.applying` first; the helper allows that script's process group for two minutes. Only one of macOS's own shells, running as root and writing the marker, opens that window: reading it, or any other program writing it, opens nothing. If macOS dropped that event in a flood, or it came before the helper could see, the helper looks for the marker itself, and lets one of macOS's own programs running as root through while a marker of root's less than two minutes old is there. The catch log, its archives and root's copy of the settings are root's, closed to every other account, with read access for you alone. Apple's Installer updating the app is allowed. Installing or updating registers the helper with macOS; that isn't reported as a new startup item when the helper at its path, started by its own LaunchDaemon, is exactly the code the installed app carries (by code hash) and only root can change either. The name decides nothing: a file called Deadfall's anywhere else, or changed, is reported like any other.

A startup item is reported once per place and developer: the helper remembers the ones signed by a developer Apple knows (or by Apple) in a file only root can change, so an app that registers its login item each time it starts isn't reported after every restart. Limit: a developer whose signing key was stolen, or who turned bad, can swap the program at a remembered place without a second alert; the first one already named the place. Unsigned, ad hoc and hidden items are reported every time.

### Frozen stays frozen

Anything but Deadfall or root sending SIGCONT to a frozen program is frozen too, and the program is stopped again. That includes `launchctl kill`, which has launchd send it. The shell that started it (`fg`, or closing its Terminal window) is left alone, and the program stays frozen. It must be a shell by its signature as well as its name: a copy of `kill` named `zsh` is frozen. The helper remembers what's frozen across restarts.

### A dead helper shows

The helper writes its status every 30 seconds and says "stopped" when it's told to quit. It says "stalled" when it has been stuck on one event for a minute, and warns when macOS drops events because they come faster than it reads them, or when it can't write a catch to the log. The app counts protection as on only while that's fresh, the pid is the helper and it isn't paused, and it notifies you when protection drops without you turning it off. It also notifies you when the catch log gets shorter, and when Full Disk Access for the helper or Deadfall's login item is removed.

### Settings in force come from root

Turning on or applying writes the settings to `/Library/Application Support/Deadfall/settings.json`, owned by root. At launch Deadfall puts those back over its own preferences, so `defaults write` can't trust an app or switch the lock off behind your back. Changes you made but never applied are dropped too, except the lock: switched on in either copy, it stays on. Before root has a copy, the installer package takes only your decoy choices from your preferences, and turning on from the app names any trusted apps, approvals or alert-only mode in the password dialog, so settings planted there before Deadfall ever ran are seen.

### Optional Touch ID lock

Settings › Ask for Touch ID to change settings. While it's on, every control that changes a setting is locked until you unlock it with Touch ID, or your password on a Mac without it. It stays open for two minutes of use and closes when you switch to another app. Trusting an app and letting a frozen program continue always ask, lock or not.

## Optional components for testing

See [experimental macOS builds](native.md) for the separately signed Endpoint Security client, network extension and disposable virtual Mac. The limitations below describe the default build.

## What it can't do yet

- It still acts a moment after the fact. Whatever a program sends between touching the bait and being frozen is gone. The fire drill measures that gap on your Mac. Freezing the whole family and locking what it packed narrow the gap. Closing it takes Endpoint Security AUTH events or a network filter extension, and both need Apple's paid developer program and Apple's approval.
- A catch doesn't cut the network. A pf rule would cut off the whole Mac, would leave connections that are already open running, and would fight Apple's own pf rules.
- The program that started the one caught is frozen when it shares its process group. Outside the group, for a stealer's or ransomware's catch, it's frozen up to three steps back only when it's a script or a program with no developer, runs as you, and isn't at a terminal prompt: otherwise it could be your shell or Terminal. How it happened shows it.
- The helper sees the commands programs run, not their environment. An Electron app told to run as plain Node through a variable looks like the app itself.
- Anything running as you can read your settings, so it can learn where your decoys are; other accounts can't open your home folder to reach them. A file whose download mark a script removed is remembered until the helper restarts.
- Files the family wrote and closed before the catch aren't locked, and neither are files it keeps outside the temporary folders or gives a second name. Programs it had launchd start for it (`launchctl`) aren't part of its family. Startup items flags those.
- Malware running as root can still win in the end. It can write the marker itself, or unload the helper faster than Deadfall reacts. An Endpoint Security entitlement (a system extension that can deny events) is the real fix.
- Deadfall never acts on its own app in /Applications while only root can change every folder down to it, and only when it's signed as the app (reading your keychain for the keys you saved in it, for one). A copy anywhere else, or another program put at its path, gets no such pass. Check for tampering in Settings › About, or the Terminal check in [Install](install.md#check-it-hasnt-been-tampered-with), tells you whether that app is still the release.
- Releases are signed ad hoc. They aren't notarized or signed with a developer certificate, so Gatekeeper can't vouch for them. Developer ID signing and notarization would fix that.
- Reading another program's memory (`get_task`), injecting threads into it and posting fake clicks aren't watched yet. The lock's Touch ID check is what stops fake clicks on the buttons that matter.
- The catch log could also be made append-only with `chflags sappnd`.
