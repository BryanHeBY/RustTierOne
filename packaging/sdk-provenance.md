# C SDK ZIP verification

Use `python3 packaging/release.py unpack-sdk TARGET SDK.zip OUT` to check
and unpack a downloaded archive. A directory with exactly one SDK ZIP for the
target is also accepted. This checks the expected members, their SHA-256
digests, and the ABI number declared by the packaged header without relying on
the local checkout or loading the target library. This is an integrity check,
not an authenticity check. Verify the release's external checksum against a
trusted copy before use.

The official writer refuses a dirty tracked checkout and requires the staged
header to match the checkout. The release collector requires an explicit source
commit and a clean matching checkout, then verifies each SDK ZIP's provenance
and header (ignoring checkout line endings). Legacy archives without a clean-source marker can be unpacked
but cannot pass release collection. Do not use official ZIP packaging from a
dirty checkout; commit the intended source before building the library and
packaging it. The release workflow also compiles and runs the public C fixture
against the packaged library on its target platform to check binary agreement
with the header. The ZIP's manifest alone does not prove binary provenance.

For fixed inputs and the same compressor, the SDK ZIP uses sorted entries,
the earliest DOS timestamp and regular-file mode 0644. Linux tarballs use a
zero gzip timestamp and no embedded filename. Binary programs retain mode
0755. Run `python3 -B -m unittest discover -s packaging -p test_release.py`
to compare two synthetic builds with different wall clocks. Compiler output,
signatures and the provenance of independent private SDKs require separate
checks. The workspace's path dependencies and external native source still
require a complete source tree. These archive rules do not enable Cargo publication.

## Android Kotlin SDK ZIPs

From a clean checkout with the [Android toolchain](../docs/android.md) and
both Android Rust targets installed, build the two Hosted libraries and run
the same packaging and R8 consumer checks as CI.

```sh
for abi in arm64-v8a x86_64; do
    sh apps/android/build-native.sh --hosted --output-dir "target/android-hosted-jni/$abi" "$abi"
done
bash packaging/android-sdk.sh target/android-hosted-jni target/android-sdk
for zip in target/android-sdk/*.zip; do
    bash tests/android-sdk.sh "$zip"
done
```

Each [SDK](../docs/android-sdk/README.md) has four shared Kotlin AARs and
one JNI AAR. Packaging compares the JNI bytes against the verified input.
Release collection requires both ABIs from the expected commit and compares
the shared Maven artifacts byte for byte. To verify and extract one archive
without Gradle, run `python3 packaging/release.py unpack-android-sdk SDK.zip OUT`.

The consumer check builds two minified apps using only the extracted
repository for RustTier artifacts. CI adds `--emulator` for the x86_64 ZIP
to check loading and callbacks in an isolated API 36 emulator.
