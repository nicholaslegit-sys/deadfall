<sub>[← Deadfall](../README.md) · [Install](install.md) · [Real-time protection](real-time-protection.md) · [Scanning and analysis](scanning.md) · [The Cage](cage.md) · [Your Mac's weak spots](weak-spots.md) · [Fire drill](fire-drill.md) · [How it defends itself](security-model.md) · **Privacy**</sub>

---

# Privacy

Deadfall sends nothing about you or your Mac unless you switch it on. There are two switches, in Settings › Privacy, and both start off. The welcome window asks once; after that, Deadfall never nags. Each switch has **Show exactly what's sent**, which shows the bytes that would go out right now. A request carries that report and Deadfall's version as its user agent: no cookies, no saved logins, no language settings.

## Share threat counts

*Off until you turn it on.* It feeds the [threat map](https://nicholaslegit-sys.github.io/deadfall/) and the README's "threats caught" and "tripwires sprung" badges.

At most once a day, and only when Deadfall has caught something since its last report, it sends this and nothing more:

```json
{"v": 1, "app": "0.9.0", "counts": {"stealer": 2, "malware": 1}, "tripwires": {"wallet": 1, "browser": 1}}
```

That's the number of threats it caught of each kind, how many of those sprang a tripwire and what kind of bait it was, and Deadfall's own version. No file names, paths, hashes, program names, device or account identifiers, or times of day.

| Kind | What Deadfall caught |
|---|---|
| `stealer` | Something going for passwords, cookies, wallets or the keychain: a decoy taken, a guarded file or browser store read, a fake password prompt. |
| `ransomware` | Files being encrypted en masse, or backups being deleted. |
| `dropper` | A downloaded program or script run without your say: first-run catches, `curl \| sh`, disk image tricks, loader chains. |
| `miner` | A crypto miner. |
| `clipper` | A copied crypto address swapped, or a poisoned paste-into-Terminal command. |
| `spyware` | An unsigned or untrusted program starting to listen to the keyboard or the microphone. |
| `persistence` | Something setting itself up to start on its own, that you then removed through Deadfall. |
| `malware` | A scan matching known malware. |
| `tamper` | Something trying to stop, pause or change Deadfall itself. |

A catch counts when it's high or critical severity. The same file found again by a later scan doesn't count twice, and the fire drill's fakes never count: not while it runs, not in the two minutes after, and not its program or files however it was started. Neither does the EICAR file that tests whether an antivirus is listening. If a report can't get through (offline, say), its counts wait and go out with the next day's.

Some counts never reach the map. A report carries at most 50 of each kind and tripwire; anything over that is dropped. And when two Macs share an internet address on the same day (one home network, or a mobile carrier's shared address), only the first one's report is counted. The second Mac's counts are dropped, not kept for later.

| Tripwire | What was taken |
|---|---|
| `browser` | A decoy browser password store, cookie jar or encryption key. |
| `wallet` | A decoy crypto wallet. |
| `devkey` | Decoy developer keys: AWS, SSH, Kubernetes, GitHub CLI or Google Cloud. |
| `messaging` | A decoy Telegram session. |
| `custom` | A decoy you laid yourself. |
| `guarded` | One of your real secret files that the tripwire guards. Only the word `guarded` is sent, never which file. |

A sprung tripwire is also counted among the catches above, as a `stealer`. The tripwire numbers show how the bait was taken. They aren't extra catches.

### What the collector does with it

Reports go to a small Cloudflare Worker. It reads the country from the connection, which Cloudflare works out at its edge, and adds the counts and tripwires to that country's tally for the day. Then the report is gone. Only daily totals by country, kind and tripwire are kept.

To stop one Mac counting twice in a day, or someone inflating the map, the Worker keeps a hash of the connection's address (for IPv6, its /64 network) mixed with a random value made fresh each day. That value lives only in memory and in a store that deletes it when the day ends; it never goes into the database, so not even the database's backups can turn a hash back into an address. The hashes themselves are deleted within the hour after the day ends. The IP address itself is never stored, and request logging is off.

The public numbers, on the map and from the collector, are rebuilt once an hour rather than live, so they don't show a single report arriving to the minute.

## Send crash reports

*Off until you turn it on.* When an installed copy of Deadfall or its helper crashes, macOS writes a crash report. With this on, Deadfall sends a stripped-down version the next time it opens. With it off, Deadfall shows you the exact text once per crash and asks: **Send** or **Don't send**. macOS keeps the helper's crash reports where only administrator accounts can read them, so on a standard account only the app's own crashes come up.

```json
{"v": 1, "app": "0.9.0", "os": "26.2", "arch": "arm64", "process": "deadfalld",
 "exception": "EXC_BAD_ACCESS (SIGSEGV)",
 "frames": ["deadfalld Engine.onExec(_:_:script:cwd:by:) + 412", "libsystem_kernel.dylib", "…"]}
```

**Kept:** Deadfall's version, the macOS version, the chip, which of Deadfall's programs crashed, the kind of crash, and the stack: Deadfall's own function names, and other libraries by name only.

**Dropped:** everything else macOS puts in its report. That includes your user name, every path, the Mac's serial number and hardware identifiers, the crash reporter key, timestamps, other running programs, memory contents and register values.

So that one connection can't flood the list, the collector takes at most five crash reports from it a day. To count them it keeps a hash made with the same daily value as above but different from the threat-count one, so a crash report can't be matched to a Mac's counts. It's deleted within the hour after the day ends.

Crashes are grouped by where they happened. Each new kind opens a GitHub issue labelled `crash` holding the stripped report. The stripped reports are public, which is why everything above is dropped before anything is sent.

## Turning it off

Switching off stops sending at once. What's already been sent is anonymous totals, with nothing that leads back to you, so there's nothing to delete.

## Everything else Deadfall talks to

Updates only download: threat lists from MalwareBazaar, ThreatFox and YARA-Forge (through GitHub), MITRE ATT&CK (through GitHub) and CISA's catalog of exploited vulnerabilities, and ClamAV's database if you use ClamAV. They send nothing about your Mac or your files.

**Check for tampering** (Settings › About) asks GitHub for the code hash published with your version's release, only when you press it, to compare with the copy on your Mac. It sends nothing else.

**Updates**, if you say yes when Deadfall asks, ask GitHub for its newest release once a day. GitHub sees your Mac's internet address and that it's Deadfall asking, as with any download. Nothing about your Mac or your files is sent, and nothing installs until you press Update.

Everything else is a service you set up yourself. A VirusTotal lookup sends a file's hash, not the file; uploading the file is a separate button that warns you first. **Check other sources** sends the same hash, only when you press it, to CIRCL hashlookup and AlienVault OTX, and to MalwareBazaar, ThreatFox, URLhaus and MetaDefender if you've added their keys. Telegram gets the catch alerts you asked for, and Tor carries what you send through it.
