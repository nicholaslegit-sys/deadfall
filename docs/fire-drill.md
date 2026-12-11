<sub>[← Deadfall](../README.md) · [Install](install.md) · [Real-time protection](real-time-protection.md) · [Scanning and analysis](scanning.md) · [The Cage](cage.md) · [Your Mac's weak spots](weak-spots.md) · **Fire drill** · [How it defends itself](security-model.md) · [Privacy](privacy.md)</sub>

---

# Fire drill

Every antivirus says it works. Deadfall ships a fire drill so you can check.

`deadfall-drill` is a separate program, signed ad hoc on purpose so it looks like the unsigned code it imitates. It re-enacts fourteen real malware behaviors, aimed only at fake data:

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

The Fire drill page runs the steps one at a time, shows which protection caught each, then deletes everything the drill made.

If a step gets through on your Mac, [tell us](https://github.com/nicholaslegit-sys/deadfall/issues/new?template=detection.yml).
