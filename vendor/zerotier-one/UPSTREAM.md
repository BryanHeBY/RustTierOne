# ZeroTier One source snapshot

This directory contains selected files from ZeroTier One **1.16.2**, commit [`fc5c3ec22090b5b2a0f274e863651fe9ca489bf4`](https://github.com/zerotier/ZeroTierOne/commit/fc5c3ec22090b5b2a0f274e863651fe9ca489bf4).

The [GitHub source archive for that commit](https://codeload.github.com/zerotier/ZeroTierOne/tar.gz/fc5c3ec22090b5b2a0f274e863651fe9ca489bf4) had SHA-256 `5f48e6a9492cc2a31f28f9f15e7fad5e1b4a82e95fe451464ff2b32d6bed9fa4` when imported. The snapshot contains the protocol engine, agent sources, native self-test, and the dependencies for the default Linux core and self-test builds. It also retains the portable host references and TCP relay source. The upstream source-available controller lives outside this snapshot.

After the import, the agent's `service/OneService.cpp` was patched to guard the built-in controller dependency behind its existing build flag. This allows compiling the upstream self-test with the client-only snapshot.

The core initializes complete C ABI network and peer snapshots so Rust can safely convert fixed-size strings and arrays. Network snapshots respect the multicast array's capacity and return null on allocation failure.

`ZT_RustTier_queryMoons` visits borrowed snapshots of the core's loaded Moon definitions. The existing world parser, signature verification, orbit, and deorbit logic supply the data.

See [LICENSE.txt](LICENSE.txt) for the upstream license boundary and [LICENSE-MPL.txt](LICENSE-MPL.txt) for the agent and core. Files under `ext/` retain their original terms and notices. The [OpenTelemetry license](ext/opentelemetry-cpp-1.21.0/LICENSE) accompanies the API-only header snapshot.
