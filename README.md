# libwireguard-client

Send TCP, UDP and DNS traffic from your C or C++ app through one WireGuard
peer. Only calls through this library use the tunnel. Other sockets keep
their usual routes. You need no root privileges, TUN device or route changes.

**Experimental.** An [external engine audit](docs/release-audit.md) is still required.

## Add it to your app

1. Download a [client prerelease](https://github.com/LuganoPlanB/libwireguard-client/releases).
   Choose the Linux archive for static x86-64, AArch64, ARMv7 hard-float or
   RISC-V 64 builds, or the Windows x64 zip for MSVC Release `/MT`.
2. [Link the SDK](docs/sdk.md) and include `wireguard_client.h`. For static
   Linux builds, get the [dyne.org/musl SDK](https://dyne.org/musl)
   [for your target](docs/sdk.md#dyneorgmusl-sdk).
3. [Open a tunnel and connect by name](docs/start.md). Route DNS, retries
   and redirects through the same tunnel. Never fall back to host sockets.

See the [API reference](https://plan-b.foundation/libwireguard-client/),
[C API guide](docs/api.md), [TCP, UDP and TLS examples](docs/integration.md)
and [resource limits](docs/limits.md). For source builds and tests, see the
[maintainer guide](docs/maintenance.md).

## License

Copyright (C) 2026-2027 Denis Roio, Plan B foundation

Our code is licensed under the [GNU GPL v3 or later](LICENSE)
(`GPL-3.0-or-later`). Third-party code retains its [original licenses](docs/dependencies.md).
