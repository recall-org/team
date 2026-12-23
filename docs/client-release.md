# Release the Recall Team client

Publish each client release only after the release owner approves the build and test checks.
The `recall-team` client and `Recall Team` repository use the [Apache License, Version 2.0](../LICENSE).
`distribution/LICENSE.txt` matches the repository root `LICENSE` file and is embedded in release archives.

## Before the first prerelease

1. Wait for the stable Recall 1.2.0 release. Never override the version check to test a candidate.
2. Inventory earlier pilot builds. Choose a higher workspace version than every deployed build, including prereleases.
3. Make sure that `distribution/LICENSE.txt` matches the root `LICENSE` file byte for byte.
4. Make sure that the [installation guide](../distribution/README.md) and [release notes](../distribution/RELEASE-NOTES.md) match the target version.

Never reuse a version number for different bytes or replace an already published release asset.
Keep the commit SHA, workflow run URL, toolchain version, file digests, and test evidence in the release record.

## Build and audit each candidate

Run **Client archives** on the reviewed commit after CI passes. The workflow builds unsigned Linux archives (`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`) without publishing. Build macOS and Windows archives through `.github/workflows/release.yml` on a tag or locally with `make package-client`.

- Match all five archive names to `recall-team-v<version>-<target>` and the suffixes in the guide.
  Compare all five SHA-256 values with `checksums.txt`. Require only the client executable, `LICENSE.txt`, and `THIRD-PARTY-NOTICES.txt` at each archive root.
- On each native runner, compare `cargo tree --locked -p recall-team --target <target> -e normal,features` with the platform notices.
  The generator includes normal dependencies and procedural macros. It excludes server-only, test, and build-tool dependencies.
  Inspect build scripts for linked code outside this graph. Review changed license files, nested notices, and generated data on every dependency update.
- Compare the bundled SQLite version and AWS-LC archive with the native build outputs. Include the AWS-LC and Fiat notices.
  Review the Rust standard library notices, Unicode terms, root certificate data, and platform-specific notices.
  Retrieve the unmodified MPL-2.0 source for `option-ext` from the printed URL and compare its SHA-256 with `Cargo.lock`.
- Inspect binary imports with `otool -L`, `readelf -d`, or `dumpbin /dependents`. Record OS libraries separately.
  Block the release if you find unexpected linkage, unresolved license obligations, or missing notices.
- Inspect the final files for secrets, local build paths, server binaries, or debug information.
  The packaging script rejects known markers. Run an independent check on the packaged bytes as well.

## Sign and test the final files

Use an isolated signing environment. Sign both macOS executables with Developer ID and the hardened runtime.
Submit the signed macOS builds for notarization. Require acceptance and test Gatekeeper on a fresh Mac with download quarantine.
Verify signatures with `codesign --verify --strict --verbose=2`. Test offline policy separately.
For Windows, require a timestamped Authenticode signature and verify its signer with `Get-AuthenticodeSignature`.
For Linux, verify the detached signature over the final `checksums.txt` with the release public key.

Use only trusted output from the reviewed build for `--binary`. The packager runs that file.
On the matching runner, run `python3 scripts/package-client-archive.py --binary <signed-client> --target <target> --out-dir <empty-directory>`.
Recompute `checksums.txt` from the five final sidecars. Repeat the audit on the final archives.
Never substitute unsigned workflow checksums after signing.

Test each platform in a disposable standard user account. Use an empty index and no Team account.
Record the archive, digest, executable path, version, service state, and worker PID after each switch.

1. Disconnect the network. Follow the guide for direct installation, a higher archive version, and removal.
   Compare `recall team license` with `LICENSE.txt`, one extra LF, and the notices from that archive.
   Core keeps only the executable and metadata. Test without the extracted files.
2. Compare `recall team --version` with `recall services info team`. Test stopped and explicitly enabled services separately.
   Require one matching worker when enabled. Reject stale workers, unauthorized starts, and lost project choices.
3. Test a wrong digest, a downgrade, and different bytes at the same version.
   Interrupt replacement and race two updates. Require a consistent active version after retry.
4. Repeat the guide wrapper comparison with Intune and Jamf deployments when targeting managed fleets.
   Test a clean computer and an upgrade. Compare installed bytes and platform signatures with the official executable.
5. On Recall 1.1.0, install an older offline client. Test bulk upgrade against a catalog with only incompatible Team versions.
   Expect an error on Team and unchanged files.
6. Upgrade Core to 1.2.0. Test both upgrade commands with unknown and manual sources.
   Require both to skip Team until an explicit installation selects a source.
   Test both directions of a source change and independent updates after another extension fails.

## Publish the release

Create and push an annotated Git tag `v<version>` on `recall-org/team` after `Cargo.toml` matches `<version>` on `main`.
The `Release` workflow (`.github/workflows/release.yml`) validates the SemVer tag, `Cargo.toml`, `LICENSE` parity, `recall-team --recall-extension-manifest`, and immutability of any existing release.
It builds all five unsigned platform client archives, publishes multi-arch `ghcr.io/recall-org/team-server` and `ghcr.io/recall-org/team-ui` images to GHCR after all client and image builds succeed, and publishes the GitHub release immediately with `checksums.txt`, `LICENSE.txt`, and the five `THIRD-PARTY-NOTICES-<target>.txt` files.
Prerelease tags mark the GitHub release as `Pre-release` and skip the `:latest` container tag.

Publish a prerelease tag first and test anonymous downloads, digests, and container startup before any stable rollout.
If a release requires platform-signed binaries, do not push a `v<version>` tag or pre-populate a draft for `.github/workflows/release.yml`, because the workflow overwrites existing draft assets with unsigned builds and publishes immediately. Instead, build the five platform candidates locally with `make package-client` (or take the Linux candidates from `Client archives`), complete the signing and local verification steps above, and publish the signed assets manually under a new tag.
After a stable release passes checks, register `team` in `recall-org/extensions` (`registry.json`) and run `catalog-sync.yml` with `team` and the stable tag.
Test `recall ext install team`, `recall ext upgrade team`, `recall ext upgrade`, and `recall ext remove team` without signing in.
