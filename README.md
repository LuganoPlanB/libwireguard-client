# libwireguard-client

Experimental Linux x86_64 static C++20 library with a self-contained C17 API.
It carries cooperating applications' outbound TCP, UDP and DNS through one
provisioned WireGuard peer. Only its pinned numeric outer UDP endpoint uses
host networking. Excluded destinations fail; applications must adapt every
network dependency to the public API.

Production readiness is withheld. The independent engine security review and
known dependency advisory gates in [docs/dependencies.md](docs/dependencies.md)
remain blocking. Local SDK artifacts and passing synthetic tests do not clear
those gates. No other client platform is supported.

Build offline with the exact archives in `deps.lock`:

```sh
cmake -S . -B /absolute/scratch/release -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
  -DWGC_INPUT_DIR=/absolute/verified-archives
cmake --build /absolute/scratch/release --parallel 4
cmake --install /absolute/scratch/release --prefix /absolute/SDK
```

The SDK contains `include/wireguard_client.h`, `lib/libwireguard-client.a`,
the `WireGuardClient::Client` CMake target, pkg-config metadata, and
`share/wireguard-client` with notices, lock, SBOM, build information, patches,
hashes, documentation and the migration example. Use a separate prefix per ABI
and build configuration. See [SDK quickstart](docs/sdk.md) for consuming it,
[API ownership](docs/api.md), [application migration](docs/integration.md),
[portability](docs/porting.md) and [release checklist](docs/release.md).
The [qualification ledger](docs/release-audit.md) keeps local pass/fail/unverified
results separate from production readiness and the remaining external audit.
