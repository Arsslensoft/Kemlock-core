<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/klavidor-wordmark-dark.svg">
    <img alt="Klavidor" src=".github/assets/klavidor-wordmark-light.svg" width="360">
  </picture>
</p>

<h3 align="center">Klavidor-core</h3>

<p align="center">
  The pure-Dart core that the Klavidor app and the Klavidor browser extension share.
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: AGPL-3.0-only" src="https://img.shields.io/badge/licence-AGPL--3.0--only-blue"></a>
  <a href="https://github.com/Arsslensoft/Klavidor-core/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/Arsslensoft/Klavidor-core?display_name=tag&include_prereleases"></a>
  <img alt="Status: in development" src="https://img.shields.io/badge/status-in%20development-orange">
  <br>
  <a href="https://github.com/Arsslensoft/Klavidor-core/actions/workflows/checks.yml"><img alt="Checks" src="https://github.com/Arsslensoft/Klavidor-core/actions/workflows/checks.yml/badge.svg"></a>
  <a href="https://github.com/Arsslensoft/Klavidor-core/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/Arsslensoft/Klavidor-core/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Arsslensoft/Klavidor-core"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/Arsslensoft/Klavidor-core/badge"></a>
  <a href="https://www.bestpractices.dev/projects/17111"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17111/badge"></a>
  <br>
  <img alt="Dart 3.13" src="https://img.shields.io/badge/Dart-3.13-0175C2?logo=dart&logoColor=white">
  <img alt="dart2wasm" src="https://img.shields.io/badge/dart2wasm-supported-654FF0?logo=webassembly&logoColor=white">
  <img alt="ML-KEM-1024" src="https://img.shields.io/badge/ML--KEM--1024-post--quantum-success">
</p>

<p align="center">
  <a href="#what-it-holds">What it holds</a> ·
  <a href="#using-it">Using it</a> ·
  <a href="#checks">Checks</a> ·
  <a href="#releases">Releases</a> ·
  <a href="#the-byte-format-rule">Byte formats</a> ·
  <a href="https://github.com/Arsslensoft/Klavidor-browser">Browser extension</a> ·
  <a href="https://github.com/Arsslensoft/Klavidor">Klavidor app</a> ·
  <a href="https://github.com/Arsslensoft/Klavidor-Server">Klavidor Server</a>
</p>

---

The project was called Kemlock until December 2026. The package name, the code and the stored formats keep the old name.

Klavidor is a post-quantum encrypted authenticator and password manager. Klavidor-core is the part of
it that has no screen: the code that keeps a vault safe and in sync, written once in Dart with no
Flutter in it.

> **In development.** The code moved in from the Klavidor app on 23 November 2026, at the paths it
> had under the app's `lib/`, so `package:kemlock_core/crypto/ml_kem.dart` is the app's old
> `lib/crypto/ml_kem.dart`. Each of those app files now exports its file from here.

## What it holds

- 🔐 **Crypto**: ML-KEM-1024 and ML-DSA, scrypt, AES-GCM, OPAQUE and the account crypto.
- 🗄️ **The vault**: its models and its store.
- 🔄 **Sync engines** for WebDAV and Klavidor Server, and the one-way move from Vaultwarden.
- 🔢 **One-time codes** (OTP) and the **password generator**.
- 🌐 **Site matching**: which login or code belongs to which website.

## Who uses it

Two programs depend on it:

- The [Klavidor app](https://github.com/Arsslensoft/Klavidor) for iOS and Android, a Flutter app that
  runs the package on the Dart VM. Its repository is private for now.
- The [Klavidor browser extension](https://github.com/Arsslensoft/Klavidor-browser) for Chrome, Edge
  and Firefox, which compiles the package to WebAssembly with dart2wasm.

So the code is pure Dart, with no Flutter and no `dart:ui`, and what reaches the extension has no
unguarded `dart:io`. The tests run both on the VM and, compiled with dart2wasm, in Chrome.

## Using it

The package is not on pub.dev. Depend on it as a git dependency pinned to a commit, so that a build
is the same on any day. In `pubspec.yaml`:

```yaml
dependencies:
  kemlock_core:
    git:
      url: https://github.com/Arsslensoft/Klavidor-core.git
      ref: <the full 40-character commit SHA>
```

Each [release](https://github.com/Arsslensoft/Klavidor-core/releases) names the commit to pin in its
notes. Use the full SHA, not a branch or a tag: a tag can be moved, a commit cannot. Then
`import 'package:kemlock_core/kemlock_core.dart';`.

## Checks

```bash
dart pub get
dart format --output=none --set-exit-if-changed .   # the page width is 140
dart analyze --fatal-infos
dart test                                           # on the Dart VM
dart test -p chrome -c dart2wasm                    # compiled to WebAssembly, run in Chrome
node .github/scripts/check-licences.mjs            # after dart pub get
```

On GitHub, [`checks.yml`](.github/workflows/checks.yml) runs them as the jobs Lint, Test and Test
(wasm), with Dependencies, DCO, Licences and Security beside them; the pull request's title is
checked by `title.yml`. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Releases

Every push to `main` is released by [`release.yml`](.github/workflows/release.yml) once the checks
pass. The next version comes from the
[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/#specification) since the last
`v*` tag: a `feat` is a minor release, a `fix`, `perf` or `revert` (or git's `Revert "..."`) a
patch, and a `!` or a `BREAKING CHANGE` a major one (a minor one while the major is 0). A push of
`docs`, `chore`, `test`, `ci`, `style`, `refactor` or `build` commits alone releases nothing. The
first release is the version `pubspec.yaml` holds, and a later one is the last tag bumped by the
commits, or `pubspec.yaml`'s version when you have set it higher by hand (a release that needs a
jump, to 1.0.0). Nothing is committed for a release: the version is its tag's (`v0.2.0`).

A release is an annotated tag and a GitHub release whose notes group the changes by type. It has no
files to download, since the app and the extension pin a commit: its notes end with the full commit
SHA to pin.

## The byte-format rule

The formats that other versions of Klavidor read (the vault, exports, sync files, `kem1`, manifests,
OPAQUE messages, the account crypto) stay byte for byte what they were, or vaults and backups
already on people's devices stop opening. The test vectors and fixtures in `test/fixtures/` are what older versions wrote: they are never regenerated
or edited, and a change to a format comes
with a version label and a fixture that proves the old data still opens. CodeRabbit and the review
hold every pull request to this.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for a security problem; the
crypto lives here, so a report about it matters most. Every commit is signed off
([DCO](CONTRIBUTING.md#signing-off-dco)), and the [Code of Conduct](CODE_OF_CONDUCT.md) applies.

## Licence

Klavidor-core is free software under the [GNU Affero General Public License v3.0 only](LICENSE).
