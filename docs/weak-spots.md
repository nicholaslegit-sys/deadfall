<sub>[← Deadfall](../README.md) · [Install](install.md) · [Real-time protection](real-time-protection.md) · [Scanning and analysis](scanning.md) · [The Cage](cage.md) · **Your Mac's weak spots** · [Fire drill](fire-drill.md) · [How it defends itself](security-model.md) · [Privacy](privacy.md)</sub>

---

# Your Mac's weak spots

The places malware hides and the doors it uses: startup items, permissions, wallet apps, browser extensions, backups.

## Startup places, not just launchd

The Startup items page groups by place: launch agents and daemons, login and background items (from `sfltool dumpbtm`, read by the helper), apps reopened at login, shell startup files, cron and at jobs, periodic scripts, login and logout hooks, login screen, directory services, Spotlight and Quick Look plugins, and browser and managed policies. Every list shows the items to check first and the rest as plain lines behind "+N more". It flags unsigned, hidden or shared-folder programs, and shell lines that download, decode base64, run AppleScript, open a raw connection, stand in for `sudo`, move zsh's startup files or start a hidden program; a login item whose app was deleted is a quiet leftover. Folder Actions and screen savers aren't covered.

The helper alerts (never freezes) when something adds to those places, apps reopened at login aside: macOS rewrites that list at every logout. New launchd items, login and background items, cron and at jobs, login hooks and risky shell lines alert whoever adds them, you included. Periodic scripts, plugins and policies alert only when something other than their usual writer (macOS itself, such as Finder or Installer, or MDM) adds to them. The helper also re-reads the shell files, and the files in your home folder they `source`, every half minute, which catches one swapped for a link or written through a hard link, and alerts at medium when a program nobody verifiable signed changes one, even with nothing risky in it. Your own edits with nothing risky in them, and Homebrew's own programs, stay quiet.

## Git, AI tools, logins and network

Malware no longer needs a launch agent to come back. The helper reads these as well, lists them on the Startup items page, and alerts when one changes:
- **Git:** settings that run a program whenever you use Git, in every project: a hooks folder (`core.hooksPath`, as LawfulRAT sets), the template folder, `core.fsmonitor`, `core.sshCommand`, credential helpers, pagers, editors, diff and merge tools, filters, `!` aliases, and the files an `include` pulls in. The usual credential helpers are listed quietly. A hook dropped into a global hooks folder alerts too.
- **AI tools:** the MCP servers and hooks Claude Code, Claude, Cursor, VS Code, Windsurf, Gemini CLI and Codex start, with their arguments (tokens shown as •••, environment variables never read). A new server or hook alerts; one running from a temporary or hidden folder, or one that downloads, alerts as high. So does one running a program from your Library folder, unless Apple notarized that program, as it did GitKraken's `gk`: then it's a developer's own tool, and listed like any other.
- **Logins:** keys in `~/.ssh/authorized_keys` and root's, sshd settings that hand logins to a program or allow empty passwords, sudo rules (`NOPASSWD` is high), and password modules (PAM) loaded from outside macOS.
- **Network:** the hosts file (a redirect is high; a block of Apple, GitHub, VirusTotal or Objective-See medium), web and SOCKS proxies, proxy scripts, DNS servers, and certificates trusted for every user. `networksetup` setting a proxy, `security add-trusted-cert` and `profiles install` alert as they run, unless you typed them.

Claude Code plugins' hooks and MCP servers are read too, and so are curl's and wget's own settings files (`~/.curlrc`, `~/.wgetrc`), for a proxy, switched-off certificate checks or an address that goes elsewhere. A settings file that won't parse, or names a key twice so two programs read it differently, is flagged rather than skipped, and so is one too deep or too large to read whole.

These alert; none freezes. Changes you make yourself in a settings window or a terminal still alert, quietly when the change is everyday (a new DNS server you typed, a credential helper).

## Permissions

The Permissions list on the Mic, camera & keys page shows every app holding Full Disk Access, Accessibility, Screen Recording, Input Monitoring, the camera, the microphone, Automation or Developer Tools, read-only from macOS's own records, and flags unsigned apps and apps that aren't the copy macOS recorded the permission for; a removed app's leftover is listed quietly. The helper alerts when an app gains one, naming who gave it; high when the app is unsigned or the grant didn't come from you in System Settings or a prompt, and also when such a grant names an app Deadfall can't find. An app you build in Xcode stays medium.

## Wallet apps

Ledger Live, Exodus, Trezor Suite, Atomic Wallet, Electrum, Sparrow, Wasabi, Bitcoin Core, Guarda and Coinomi are checked file by file (`codesign --verify --deep --strict`) and held to the developer team first seen. A broken seal, a missing signature or a new team shows on the Overview as "This isn't the real <wallet>." The helper raises a critical alert when anything but the installer, the app's own updater (same team as when the helper first saw the app) or Finder writes inside one, and the Overview checks again right away. Finder doesn't count within ten minutes of `osascript`, which can drive it. Removing a wallet app is quiet.

## Time Machine check

Time Machine check on the Hardening page: whether it's set up, how old the last backup is (over a week is a warning), whether the disk is connected, and local snapshots. With the disk connected, **Verify latest backup** checks every file against the checksum Time Machine recorded, in the background.

## Hardening, network and startup audits

Hardening, network and startup audits with one-click fixes. The Startup page also lists system extensions and third-party kernel extensions, with each one's team and whether macOS loaded it, as Objective-See's KextViewr does. Startup items in your own LaunchAgents can be stopped and moved to Quarantine, and restored from there. Fixes that need admin rights go through the macOS password dialog; Deadfall never sees the password.


## Encrypted DNS

Network › Encrypted DNS sets up DNS-over-HTTPS with Quad9, Cloudflare (plain, malware blocking, or for families), AdGuard DNS (plain, family, or non-filtering), or any provider whose DNS-over-HTTPS address you paste, such as NextDNS or Control D. Icons show what each one does: encrypted, blocks malware, blocks ads, blocks adult sites, keeps no IP address, non-profit, or your own lists; point at one for what it means. Each claim is from the provider's own policy or setup page.

Deadfall makes a configuration profile and hands it to macOS, which asks you to approve it in System Settings › General › Device Management. It needs no extension, and Deadfall never sees your lookups. A new choice replaces Deadfall's last profile, and "Go back to regular DNS" removes it with your administrator password. The page says which encrypted DNS is on now, from a profile or an app such as NextDNS's, and which are set up but off.
## Browser extensions

For Chrome, Brave, Edge, Vivaldi, Opera, Arc and Chromium, Deadfall lists every extension with what it can do. That covers reading every site, talking to programs on the Mac, controlling tabs, rerouting traffic and reading cookies.
- It flags extensions that didn't come from a browser's store: loaded unpacked, forced on by policy, installed by another program, or updating from a server of their own.
- It also flags "External Extensions" files, which make a browser install an extension on its next start.
- macOS may keep Deadfall out of some browsers' folders. The page says which, and Full Disk Access lets it in.

## Safety & recovery

Choose a project before opening it in an editor. The review reads selected manifests and settings at the project root, including local AI tool configuration. It reports automatic scripts, broad permissions to review, dependency sources and missing integrity values. It doesn't install anything, evaluate scripts, check advisories or recurse into dependencies. A review item can be legitimate.

The same page keeps an identity recovery checklist for one incident at a time. Use a separate trusted device to revoke sessions. Catch details compare recent catches and sampled network history within two minutes of the incident by executable path. A shared path alone cannot establish that a particular process sent data.

Use **Create snapshot** before changes. Local snapshots require Time Machine support and can be purged. Keep independent offline backups. **Restore a copy** takes a single regular file you select from a backup and a destination folder. It creates a new private subfolder and checks the copy against the source with SHA-256. It never replaces the current document. Confirm the backup date and scan the restored copy before use.

### Automatic ransomware recovery

In Safety & recovery choose **Protect documents** and enroll trusted, non-executable documents in the folders covered by the ransomware guard. Each selected path gets one fixed baseline. A later edit never replaces it. Deadfall verifies each encrypted copy when it is saved. Enable **Recover automatically** to recover files listed in a new ransomware incident. Leave the app running with real-time monitoring active. Individual copies can also be recovered manually.

The app stores enrolled paths in local preferences. AES-GCM authenticates the backup contents and original path using a device-only key in the login keychain. Keep the login keychain available. Deadfall cannot recover a missing backup or a lost key. The vault under Library/Application Support/Deadfall/DocumentVault holds up to 512 MiB, with a 64 MiB limit per document. Recovered files are plaintext in separate private folders inside the vault. Review them and move clean copies to safe storage. The vault limits exclude recovered copies.

The helper reports the affected paths in each group of writes that triggered detection. Only exact enrolled paths in those groups are eligible. Renamed files, additional damage and events missed while monitoring was unavailable may need manual recovery. This local vault does not survive deletion by another program or a disk failure. Maintain an independent offline backup.

### Project and extension monitoring

After choosing a project, turn on **Watch for changes**. While Deadfall is open it compares the supported files every 30 seconds against the reviewed baseline. Settings changes, including new or removed files, stay flagged until accepted. The watcher handles one project per session. It never runs an agent or invokes a package manager. Detection cannot establish who made an edit. Changes made and reverted between polls can be missed.

The review highlights automatic MCP approvals, server commands, remote URLs, credential headers, broad execution permissions, and possible embedded credentials. It checks the permission bits of .env, .env.local, .env.production, .npmrc and .pypirc without opening those files. It does not check ACLs, git history, remote repositories or whether any credentials are valid. **Check npm archive against lockfile** compares a selected local package of up to 64 MiB to SHA-512 values in a reviewed npm lockfile. A matching hash says nothing about the trustworthiness of the lockfile.

Every two minutes Deadfall compares Chromium-family extensions by profile and ID. Changes include new extensions, new declared permissions, changed author or update metadata and reactivation. Review changes in Browser extensions. The locally saved baseline holds hashes of identifiers and declarations. Actual changes in store ownership are not available from local manifests. An extension installed before the first inspection is part of the initial baseline.

On an installed Mac with the helper running, Deadfall checks local app signatures, ownership, permissions and the installed helper at startup and every 30 minutes. Review warnings before approving changes. This supplements the helper’s live monitoring.
