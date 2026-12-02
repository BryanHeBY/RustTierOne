#!/usr/bin/env python3
"""Round-trip identities and signatures between RustTier and ZeroTier One 1.16.2."""

import argparse
from pathlib import Path
import subprocess
import tempfile


def run(*command, check=True, timeout=20):
    return subprocess.run(command, capture_output=True, check=check, timeout=timeout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True, type=Path, help="ZeroTier One 1.16.2 executable")
    parser.add_argument("--rusttier-idtool", default=Path("target/debug/rusttier-idtool"), type=Path)
    args = parser.parse_args()
    upstream = args.upstream.resolve(strict=True)
    rust = args.rusttier_idtool.resolve(strict=True)
    if run(upstream, "-v").stdout.strip() != b"1.16.2":
        raise RuntimeError("expected ZeroTier One 1.16.2")

    with tempfile.TemporaryDirectory(prefix="rusttier-idtool-") as temporary:
        directory = Path(temporary)
        stock = directory / "zerotier-idtool"
        stock.symlink_to(upstream)
        message = directory / "message"
        message.write_bytes(bytes(range(256)) + b"RustTier identity fixture\0")
        tampered = directory / "tampered"
        tampered.write_bytes(message.read_bytes() + b"changed")
        signature_file = directory / "signature.hex"

        for author, reader in ((rust, stock), (stock, rust)):
            secret = directory / f"{author.name}.secret"
            public = directory / f"{author.name}.public"
            run(author, "generate", secret, public)
            run(reader, "validate", secret)
            run(reader, "validate", public)
            if run(reader, "getpublic", secret).stdout != public.read_bytes():
                raise RuntimeError(f"{reader.name} could not derive the public identity")

            literal_public = public.read_text(encoding="ascii")
            run(reader, "validate", literal_public)
            wrong_address = ("1" if literal_public[0] != "1" else "2") + literal_public[1:]
            if run(reader, "validate", wrong_address, check=False).returncode == 0:
                raise RuntimeError(f"{reader.name} accepted a key paired with the wrong address")

            for signer, verifier in ((author, reader), (reader, author)):
                signature = run(signer, "sign", secret, message).stdout.decode("ascii")
                signature_file.write_text(signature + "\n", encoding="ascii")
                run(verifier, "verify", public, message, signature)
                run(verifier, "verify", public, message, signature_file)
                if run(verifier, "verify", public, tampered, signature, check=False).returncode == 0:
                    raise RuntimeError(f"{verifier.name} accepted a signature for different data")
            if run(rust, "sign", public, message, check=False).returncode == 0:
                raise RuntimeError("Rust idtool allowed signing with only a public key")

        secret = directory / f"{rust.name}.secret"
        public = directory / f"{rust.name}.public"
        if secret.stat().st_mode & 0o777 != 0o600:
            raise RuntimeError("Rust idtool did not write the secret privately")
        private_before = secret.read_bytes()
        public_before = public.read_bytes()
        rejected = run(rust, "generate", secret, public, check=False)
        if rejected.returncode == 0 or secret.read_bytes() != private_before or public.read_bytes() != public_before:
            raise RuntimeError("Rust idtool replaced an existing identity")
        rejected = run(rust, "generate", directory / "reserved.secret", directory / "reserved.public", "ff", check=False)
        if rejected.returncode == 0:
            raise RuntimeError("Rust idtool accepted a reserved address prefix")
        vanity_secret = directory / "vanity.secret"
        vanity_public = directory / "vanity.public"
        run(rust, "generate", vanity_secret, vanity_public, "a", timeout=90)
        if not vanity_public.read_bytes().startswith(b"a"):
            raise RuntimeError("Rust idtool generated an address outside the requested prefix")
        run(stock, "validate", vanity_public)

    print("Both tools validated identities and verified signatures produced by the other tool")


if __name__ == "__main__":
    main()
