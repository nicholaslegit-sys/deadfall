<sub>[← Deadfall](../README.md) · [Install](install.md) · [Real-time protection](real-time-protection.md) · [Scanning and analysis](scanning.md) · [The Cage](cage.md) · [Your Mac's weak spots](weak-spots.md) · **Fire drill** · [How it defends itself](security-model.md) · [Privacy](privacy.md)</sub>

---

# Fire drill

Every antivirus says it works. Deadfall ships a fire drill so you can check.

`deadfall-drill` is a separate program, signed ad hoc on the default build and with the app's identity on Developer ID distribution builds. It re-enacts fourteen real malware behaviors, aimed only at fake data:

- dropping a stealer and the EICAR test file into Downloads;
- stealing inside the cage;
- sweeping decoys;
- faking a password prompt, wrapped so it never shows;
- testing a password against an account that doesn't exist;
- asking for a browser key that doesn't exist;
- uploading a zip to 127.0.0.1's discard port;
- setting an uploader loose that breaks away from the program that reads a decoy, then timing how long it kept running after the read (in your own temporary folder);
- writing a startup item that's never loaded;
- leaving a file that tells a Chrome-family browser to install an extension from a package that doesn't exist;
- encrypting its own test files;
- tapping the keyboard without recording anything;
- copying a made-up crypto address and swapping in another, with your clipboard saved first and put back after;
- and mining against a pool on this Mac, where none runs.

The Fire drill page runs the steps one at a time, shows which protection caught each, then deletes everything the drill made. A scan and the drill never run at once, or the scan would list the drill's test files as threats. The drill's catches show in Deadfall but send no notifications and no reports to Telegram, Shortcuts or Obsidian.

The summary separates detections, macOS blocks, misses and skipped tests. A detection includes alerts. Skipped steps do not count toward the percentage. The timing line shows the median, 95th and 99th percentile of up to 100 recent successful synthetic uploader measurements, stored locally in milliseconds. A handful of results cannot establish typical protection speed. Misses are listed separately.

If a step gets through on your Mac, [tell us](https://github.com/nicholaslegit-sys/deadfall/issues/new?template=detection.yml).

## Testing with real malware

The drill only re-enacts what malware does. To see what Deadfall does against the real thing, use [`scripts/vm-sample-test.sh`](../scripts/vm-sample-test.sh) in a macOS virtual machine you throw away afterwards, never on your Mac. Anything that connects the VM to your Mac lets malware reach it, so before the first sample and again before each one, the script checks that:
- it's in a macOS VM;
- no network adapter, socket device, shared folder (even one not mounted) or second disk is attached;
- no guest tools are installed and no clipboard channel to your Mac exists;
- the VM has one account, never signed in to an Apple ID, without sudo that skips the password, and the script isn't running as root.

If any of these fails, or can't be checked, it stops. Samples never get a network, so some VM apps can't be used; Tart always adds one.

Set up a fresh VM. Install Deadfall, turn protection on, set the response to Freeze. Download the samples inside the VM, never on your Mac, and unpack them there. Then remove the network adapter and take a snapshot. Run the script in the VM's Terminal on the samples' folder. It scans the folder, then runs each sample alone for up to a minute. It writes which samples the scanner flagged and which ones real-time protection caught, with the rule and how many seconds it took, to `~/deadfall-results.tsv`. Read the results on screen, then revert the VM to its snapshot or delete it.
