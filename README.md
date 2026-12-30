# libwireguard-client

Tunnel an app's TCP, UDP and DNS traffic through one WireGuard peer on
Linux and experimental Windows x64. No root privileges, TUN device or host
route changes are needed.

Only calls through the SDK use the tunnel. Other sockets keep their
usual routes. Denied destinations never fall back to the host network.

**Experimental.** An external engine audit is still [required](docs/release-audit.md).

## Download the SDK

Choose an asset from the [latest client prereleases](https://github.com/LuganoPlanB/libwireguard-client/releases).

| App target | Download | Guide |
| --- | --- | --- |
| Static Linux app on x86-64, AArch64, ARMv7 hard-float or RISC-V 64 | `libwireguard-client-VERSION-linux.tar.xz` | [Choose an ABI and link your app](docs/sdk.md#dyneorgmusl-sdk) |
| Windows x64 with MSVC | `libwireguard-client-VERSION-windows-x64.zip` | [Install and link the Windows SDK](docs/sdk.md#windows-x64-sdk) |

The Linux archive contains all four builds made with the
[dyne.org/musl SDK](https://dyne.org/musl), plus examples, docs and source.
Get the [latest Dyne toolchains](https://github.com/dyne/musl/releases/latest)
to build a new app, or [rebuild a release](docs/sdk.md#rebuild-from-the-client-archive)
with the toolchain version recorded in its `build.txt`.

## Build natively on Linux x86-64 with glibc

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
