# libwireguard-client

Tunnel an app's TCP, UDP and DNS traffic through one WireGuard peer on
Linux and experimental Windows x64. No root privileges, TUN device or host
route changes are needed.

Only calls through the SDK use the tunnel. Other sockets keep their
usual routes. Denied destinations never fall back to the host network.

**Experimental.** An external engine audit is still [required](docs/release-audit.md).

## Download the Linux SDK

Each [prerelease](https://github.com/LuganoPlanB/libwireguard-client/releases)
contains one archive with four [static musl SDKs](docs/sdk.md#linux-musl-archive),
examples, docs and source. Native tests run on x86_64 with glibc.

## Build the SDK

For native MSVC x64 builds, static CRT requirements and Windows packaging,
see [the Windows SDK guide](docs/sdk.md#windows-x64-sdk). Windows system DLLs
remain required. Linux release downloads retain the layout below.

Put the three archives from `deps.lock` in a separate directory.
Build offline from the repository root.

```sh
cmake -S . -B /absolute/scratch/release -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
  -DWGC_INPUT_DIR=/absolute/verified-archives
cmake --build /absolute/scratch/release --parallel 4
cmake --install /absolute/scratch/release --prefix /absolute/SDK
```

## Connect your app

[Link the SDK](docs/sdk.md), include `wireguard_client.h` and
[configure the tunnel](docs/api.md). Follow the [C, C++ and TLS examples](docs/integration.md)
to replace socket calls, then [check for leaks](docs/verification.md).

See [resource limits](docs/limits.md) and [porting](docs/porting.md).

## License

Copyright (C) 2026-2027 Denis Roio, Plan B foundation

Our code is licensed under the [GNU GPL v3 or later](LICENSE)
(`GPL-3.0-or-later`). Third-party code retains its [original licenses](docs/dependencies.md).
