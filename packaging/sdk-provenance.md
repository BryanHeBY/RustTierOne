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
