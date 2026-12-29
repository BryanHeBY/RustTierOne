# Release procedure

[简体中文](release.zh-CN.md)

## Before pushing a tag

1. Check the workspace version and the final source commit on `main`. The version tag must match the version in the root `Cargo.toml`.
2. Confirm that [main CI](https://github.com/BryanHeBY/RustTierOne/actions/workflows/ci.yml) passed on that commit. The run's `rusttier-release-assets` artifact verifies the installer, archive, and SDK set. It contains unsigned release APKs. Apple builds run in a separate, optional workflow. macOS and iOS builds are available from source.
3. Review the English release notes and the [download matrix](testing.md#downloads-and-source-revisions). The notes should identify supported architectures, the correct Android edition and package manager, and any compatibility limits.

## Approve the tagged release

1. Push the matching version tag on the reviewed commit. Tag CI checks the source, rebuilds the release assets, and checks which Cargo versions already exist.
2. In the tag run, approve the `release` environment after checking the tag and commit. The signing job uses the release certificate to sign both Android app variants for ARM64 and x86_64.
3. If some SDK versions are absent from crates.io, approve the `crates-io` job after Android signing. It uses GitHub OIDC and publishes only missing versions, in dependency order. Versions already present, including 0.1.0, use the registry's original archive.

The publish job creates the GitHub Release and attaches the signed APKs, applicable KernelSU modules and installers, Linux and OpenWrt packages, SDK archives, and `SHA256SUMS`. The workflow generates default release notes. Edit the title and body after the Release appears, using `RustTierOne v<version>` as the title.

## Verify the public downloads

- On the release page, check the tag, file list, and notes. There should be four signed Android APKs and two KernelSU module ZIPs. The versioned release set also includes the Windows MSI pair, Linux packages and tarballs, OpenWrt packages, C and Kotlin SDK ZIPs, and four Cargo archives. GitHub generates its source downloads automatically.
- Compare downloaded files with `SHA256SUMS`. To verify selected downloads on Linux, put them next to the checksum file and run `sha256sum -c --ignore-missing SHA256SUMS`.
- For an Android APK, run `apksigner verify --verbose --print-certs <apk>` and compare the certificate digest with the configured release certificate. Check [Android install and upgrade instructions](android.md#install) before using it to replace an existing app.
- Check that the expected versions are visible on crates.io. The release's crate archives should match the registry's SHA-256 values. The archive commit may differ from the tag if that version was already published. The workflow checks that the package contents match.

See [CI and release configuration](testing.md#downloads-and-source-revisions) for the environment variables and Trusted Publisher settings.
