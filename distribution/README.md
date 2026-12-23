# Recall Team client

Use Recall Team to share project sessions and search team history. Access to team data requires an authorized Team Server account.
You can install the client and read its [license](LICENSE.txt) and third-party notices without an account.

## Install from a release

Install Recall 1.2.0 or later first. Download the archive for your computer and `checksums.txt` from the same release.
Use a prerelease only for direct installation. Find the archive name in `checksums.txt`.
Replace ARCHIVE with its path and SHA256 with the corresponding 64 hexadecimal characters.

| Computer | Archive suffix |
| --- | --- |
| Mac with Apple silicon | `aarch64-apple-darwin.tar.gz` |
| Mac with Intel processor | `x86_64-apple-darwin.tar.gz` |
| Linux x86-64 with glibc | `x86_64-unknown-linux-gnu.tar.gz` |
| Linux arm64 with glibc | `aarch64-unknown-linux-gnu.tar.gz` |
| Windows x86-64 | `x86_64-pc-windows-msvc.zip` |

Run these commands as the intended user. They also work offline.

```sh
recall ext install team --from-archive "ARCHIVE" --sha256 SHA256
recall team --version
recall team license
recall services info team
```

For an offline update, repeat these steps with the new archive and its digest.
Use a higher version for different executable files. Recall skips manual installations and installations with an unknown source during catalog upgrades.
The release includes a copy of each platform's notices in `THIRD-PARTY-NOTICES-<target>.txt`.

## Choose catalog updates

Once the stable client appears in the official catalog, run `recall ext install team` to select that source.
Run `recall ext upgrade team` to update Team or `recall ext upgrade` to update all catalog extensions.
An explicit archive installation selects manual updates again.

Installation alone does not enable automatic sync. After a source change, run `recall services info team`.
If you want automatic sync, run `recall services start team`.
Run `recall services stop team` to stop the service and disable startup at sign-in.
Run `recall ext remove team` to remove the client.

## Deploy inside an organization

1. Keep the original archive and trusted release digest together in your internal mirror or offline kit.
2. Include the client license, copyright notices and third-party notices with every copy.
3. For Intune or Jamf, wrap the archive and installation script. Run the installation as the intended standard user.
4. Extract the final wrapper on a test computer. Compare its archive digest with the trusted release digest.
5. Extract both archives. Compare the executable files with `shasum -a 256`, `sha256sum` or PowerShell `Get-FileHash -Algorithm SHA256`.
6. Stop if any digest differs. Never patch or re-sign the executable.
7. Test the offline commands above before rollout. Keep the service disabled unless the user authorizes automatic sync.
