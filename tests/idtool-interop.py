#!/usr/bin/env python3
"""Round-trip identities, signatures, and world files with ZeroTier One 1.16.2."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def run(*command, check=True, timeout=20, cwd=None):
    return subprocess.run(command, capture_output=True, check=check, timeout=timeout, cwd=cwd)


def test_worlds(directory, rust, stock):
    rust_dir = directory / "rust-worlds"
    rust_dir.mkdir()
    stock_dir = directory / "stock-worlds"
    stock_dir.mkdir()
    config = directory / "world.json"
    signed_payload = directory / "world-payload"
    templates = []
    for tool in (rust, stock):
        public = (directory / f"{tool.name}.public").read_text(encoding="ascii")
        data = json.loads(run(tool, "initmoon", directory / f"{tool.name}.secret").stdout)
        if (data["objtype"] != "world" or data["worldType"] != "moon"
                or data["id"] != public[:10] or data["signingKey"] != data["updatesMustBeSignedBy"]
                or data["roots"] != [{"identity": public, "stableEndpoints": []}]):
            raise RuntimeError(f"{tool.name} produced an invalid Moon template")
        templates.append(data)

    for base, other in (templates, templates[::-1]):
        template = dict(base)
        template["roots"] = sorted((dict(base["roots"][0]), dict(other["roots"][0])),
                                   key=lambda root: root["identity"], reverse=True)
        template["roots"][0]["stableEndpoints"] = [
            "2001:db8::2/9993", "198.51.100.3/10001", "198.51.100.2/9993", "2001:db8::1/9993",
        ]
        template["updatesMustBeSignedBy"] = other["signingKey"]
        world_id = int(template["id"], 16)
        filename = f"{world_id:016x}.moon"
        # The signature verifier reads the public key from the identity string.
        public_signer = f"{template['id']}:0:{template['signingKey']}"
        for kind, discriminator in (("moon", 127), ("planet", 1)):
            template["worldType"] = kind
            config.write_text(json.dumps(template), encoding="utf-8")
            worlds = []
            for tool, destination in ((rust, rust_dir), (stock, stock_dir)):
                reported = run(tool, "genmoon", config, cwd=destination).stdout
                world = (destination / filename).read_bytes()
                timestamp = int.from_bytes(world[9:17], "big")
                if (world[0] != discriminator or int.from_bytes(world[1:9], "big") != world_id
                        or world[17:81].hex() != template["updatesMustBeSignedBy"]
                        or str(timestamp).encode("ascii") not in reported):
                    raise RuntimeError(f"{tool.name} produced an invalid {kind} header")
                signed_payload.write_bytes(b"\x7f" * 8 + world[:81] + world[177:] + b"\xf7" * 8)
                verifier = stock if tool == rust else rust
                run(verifier, "verify", public_signer, signed_payload, world[81:177].hex())
                # Times are sampled separately. Only the timestamp and its signature may differ.
                worlds.append(world[:9] + world[17:81] + world[177:])
            if worlds[0] != worlds[1]:
                raise RuntimeError(f"{kind} serialization differs between tools")

    extended = {**templates[0], "moonEndpoints": ["tcp://moon.example.net:443"]}
    extended["roots"] = [dict(root) for root in extended["roots"]]
    extended["roots"][0]["stableEndpoints"] = [
        "udp://moon.example.net:9993", "tcp://192.0.2.1:443",
        "udp://192.0.2.1:9993", "udp://[2001:db8::1]:9993",
    ]
    config.write_text(json.dumps(extended), encoding="utf-8")
    projected = directory / "stock-moon.json"
    run(rust, "export-zerotier-moon", config, "-o", projected)
    compatible = json.loads(projected.read_text(encoding="utf-8"))
    assert compatible["roots"][0]["stableEndpoints"] == ["192.0.2.1/9993", "2001:db8::1/9993"]
    assert compatible["signingKey_SECRET"] == extended["signingKey_SECRET"]
    assert "moonEndpoints" not in compatible
    stock_projection_dir = directory / "stock-projected"
    stock_projection_dir.mkdir()
    run(stock, "genmoon", projected, cwd=stock_projection_dir)
    assert (stock_projection_dir / f"{int(compatible['id'], 16):016x}.moon").is_file()

    published = rust_dir / filename
    before = published.read_bytes()
    rootless = {**template, "worldType": "moon", "roots": []}
    for invalid in (rootless, {key: value for key, value in rootless.items() if key != "roots"}):
        config.write_text(json.dumps(invalid), encoding="utf-8")
        if run(rust, "genmoon", config, cwd=rust_dir, check=False).returncode == 0:
            raise RuntimeError("Rust idtool signed a Moon without a root")
    template["signingKey_SECRET"] = other["signingKey_SECRET"]
    config.write_text(json.dumps(template), encoding="utf-8")
    if run(rust, "genmoon", config, cwd=rust_dir, check=False).returncode == 0:
        raise RuntimeError("Rust idtool signed a world with mismatched keys")
    if published.read_bytes() != before:
        raise RuntimeError("Rust idtool replaced a world after rejecting its new definition")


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
                collision = directory / signature
                wrong = "0" * len(signature)
                collision.write_text(wrong, encoding="ascii")
                run(verifier, "verify", public, message, signature, cwd=directory)
                if run(verifier, "verify", public, message, f"./{signature}", cwd=directory, check=False).returncode == 0:
                    raise RuntimeError(f"{verifier.name} ignored an explicit signature path")
                fallback = directory / wrong
                fallback.write_text(signature, encoding="ascii")
                run(verifier, "verify", public, message, wrong, cwd=directory)
                run(verifier, "verify", public, message, f"./{wrong}", cwd=directory)
                fallback.unlink()
                collision.unlink()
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
        alias = directory / "alias"
        alias.symlink_to(directory, target_is_directory=True)
        output = directory / "identical-output"
        rejected = run(rust, "generate", output, alias / output.name, check=False)
        if rejected.returncode == 0 or output.exists():
            raise RuntimeError("Rust idtool published a partial identity to aliases of the same destination")
        rejected = run(rust, "generate", directory / "reserved.secret", directory / "reserved.public", "ff", check=False)
        if rejected.returncode == 0:
            raise RuntimeError("Rust idtool accepted a reserved address prefix")
        vanity_secret = directory / "vanity.secret"
        vanity_public = directory / "vanity.public"
        run(rust, "generate", vanity_secret, vanity_public, "a", timeout=90)
        if not vanity_public.read_bytes().startswith(b"a"):
            raise RuntimeError("Rust idtool generated an address outside the requested prefix")
        run(stock, "validate", vanity_public)
        test_worlds(directory, rust, stock)

    print("Both tools cross-validated identities, signatures, and Moon and Planet templates")


if __name__ == "__main__":
    main()
