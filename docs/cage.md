<sub>[← Deadfall](../README.md) · [Install](install.md) · [Real-time protection](real-time-protection.md) · [Scanning and analysis](scanning.md) · **The Cage** · [Your Mac's weak spots](weak-spots.md) · [Fire drill](fire-drill.md) · [How it defends itself](security-model.md) · [Privacy](privacy.md)</sub>

---

# The Cage

A box full of fake secrets for anything you don't trust yet. Watch what it reaches for, and let it take only trash.

Drop a sketchy app or script on the Cage page to run it inside Apple's own sandbox (`sandbox-exec`), with no entitlement needed.

- Its home folder is a fake one stocked with trash browser passwords, cookies, keychain, wallets, SSH and AWS keys.
- Your real home and drives are walled off, and so are your SSH agent and Deadfall's own incident log.
- The keychain, Apple Events, `security`, `dscl`, `osascript`, `sudo`, `launchctl` and `open` are blocked.
- It can write only inside its fake home, plus `/dev` and macOS's per-user temporary folders under `/private/var/folders`. It can't write anywhere else, such as `/tmp`, `/Users/Shared`, `/Applications` or `/opt/homebrew`.
- It can't ask macOS to open another app or document, and can't hand a job to launchd.
- It starts with only the basics in its environment (path, language, terminal, user name), so none of your tokens or settings come along.
- Its internet is your choice: none, real, **through Tor**, or a **fake internet** in the style of [INetSim](https://www.inetsim.org). With none, the sandbox blocks every connection the app makes itself. With the fake one, the only connection it may make is to a local web proxy inside Deadfall. Every request gets a harmless made-up answer (a page, a picture, an empty script, a dummy download) and is listed on the Cage page: method, address, and how much the app tried to send, which you can save and inspect. Plain HTTP is seen in full; for HTTPS only the site's name. Programs that honor the proxy settings (curl, Python, Go, most scripts) go through it and show up; an app that ignores them can't connect out by itself.
- If you run INetSim yourself, for example in a Linux VM or container (REMnux ships it), set its `service_bind_address` so the Mac can reach its HTTP service and enter `host:port` on the Cage page. Plain web requests are then handed to INetSim and its answers come back to the app.
- **Through Tor** works like the fake internet, except the requests really go out, through Tor. Each one is still listed first, and plain HTTP uploads are still seen in full. Sites see a Tor address, not yours. HTTPS stays encrypted end to end; plain HTTP can be read by the Tor relay it leaves from. `.onion` sites work. Each caged app gets its own Tor circuits.
  - Deadfall runs its own private copy of the `tor` inside Tor Browser, but only after macOS confirms it's signed by the Tor Project. It never runs a `tor` it can't check, such as Homebrew's. Without Tor Browser it uses a Tor already running on port 9050 or 9150, but not one of your own programs listening there that isn't the Tor Project's signed `tor`: any program running as you could be.
  - Tor starts when you pick this mode and takes 10 to 60 seconds to connect; the Cage page shows how far along it is. It stops when you switch away and no caged app is using it, and when Deadfall quits.
  - Most Mac apps ignore proxy settings, so in Tor and fake modes they can't connect out by themselves. Tor mode is for scripts and command-line tools.
- Whenever its internet isn't real, the app can't look up web addresses either: both of macOS's ways of looking up names are walled off, so nothing leaks out as a DNS lookup.
- **What the walls blocked:** every wall is tagged, and Deadfall follows the kernel's sandbox reports in the system log, so each app's row lists what it tried and was stopped from doing, with counts. For example: read `~/Library/Keychains/login.keychain-db`, open your keychain, use your SSH keys, look up a web address, run `osascript`. A try at your keychain or SSH keys sends one alert per app.
- Each trash file's last-read time starts at the year 2000, so Deadfall sees exactly what the app reached for and tells you it got trash.

## What it can't stop

- Apps you open outside the cage. Deadfall's tripwire and other rules still watch those.
- An app showing its own fake password window. Deadfall's fake-prompt rule catches only `osascript` dialogs, so don't type a password into anything a caged app shows.
- Reading files outside your home folder, such as in `/Users/Shared` and `/tmp`. With real internet or Tor, it could send them out.
- Reading your clipboard.
