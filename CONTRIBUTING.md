# Contributing

Thanks for helping. Deadfall is small, so the process is too.

## Build and test

You need a Mac with Apple silicon, macOS 26, Xcode 26 and `brew install yara`.

```bash
./scripts/build.sh            # build, sign, run both self-tests
./scripts/build.sh --install  # same, then copy to /Applications, owned by root
```

`build.sh` fails if either self-test fails, the helper's or the app's. CI runs the same script on every pull request. To run them again on a build you already have:

```bash
build/Deadfall.app/Contents/Resources/deadfalld --selftest
build/Deadfall.app/Contents/MacOS/Deadfall --selftest
```

New behaviour comes with a check that fails without it: in the app's or the helper's self-test, or in [Tests/Portable](Tests/Portable/main.swift) if it builds without macOS. A new parser of outside text also goes into [Tests/Fuzz](Tests/Fuzz/main.swift). The build stays free of compiler warnings.

A rule that's meant to stop short of something says so in a `// Limit:` comment beside it, with what it doesn't cover.

Docs live in [docs/](docs/). The wiki is built from them, so change them there.

Run bash scripts/test-portable.sh on Linux or macOS with Swift 6 and Python 3 for coverage, project review, recovery, activity, IP policy and signing metadata checks. See [native testing](docs/native.md) for the additional Mac-only checks.

The parsers that read outside text (update attestations, lockfiles, project files, addresses, pages) are fuzzed: `scripts/fuzz.sh 60` runs [Tests/Fuzz](Tests/Fuzz/main.swift) for a minute. It needs swift.org's Swift on Linux, since Xcode's has no libFuzzer; CI runs it for two minutes on every pull request.

## Changelog

A change people install (anything in `Sources/`, `Resources/`, `scripts/` or `install.sh`) needs a line in [CHANGELOG.md](CHANGELOG.md) under `## Unreleased`. Put it below its kind's badge and start it with its icon, the way the lines already there do; the file's top comment shows each badge and icon. Add the badge if the section doesn't have it yet. `node .github/scripts/changelog.mjs check` says what's wrong, if anything.

A change nobody would notice can go without one: a maintainer labels the pull request `no changelog`.

## Security bugs

Never in an issue or a pull request. Report them privately, as [SECURITY.md](SECURITY.md) describes, and get credit for the find.

## License

Deadfall is [GPL-3.0](LICENSE). What you contribute is shared under the same license.
