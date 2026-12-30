# Adding libwireguard-client to an app

Use this guide when wiring an app to the SDK. Start with the app's network
entry points and the [public API](docs/api.md). The only public header is
`wireguard_client.h`. Keep the app independent of the engine, lwIP, private
headers and test fixtures.

## Check the fit

- Native Linux tests cover x86_64 with glibc. For a static Linux app,
  [match the client library to the target ABI](docs/sdk.md#dyneorgmusl-sdk)
  and use the [dyne.org/musl SDK](https://dyne.org/musl). Read the
  [release assessment](docs/release-audit.md) before proposing a deployment.
- The experimental Windows x64 SDK uses native MSVC and a separate prefix for
  Release `/MT` and Debug `/MTd`. Set `CMAKE_MSVC_RUNTIME_LIBRARY` before
  creating consumer targets. See the [Windows SDK guide](docs/sdk.md#windows-x64-sdk)
  for required system libraries and DLLs. It needs no driver or elevation.
- One process can open one tunnel to one provisioned peer. Share it across
  outbound TCP streams and connected UDP flows. There is no system VPN
  interface or socket descriptor to hand to an existing network stack.
- Trace each request from name resolution through redirects and retries.
  Find background traffic too, including proxies, telemetry, crash reporters,
  certificate downloads, plugins and subprocesses. Adapt or disable each path.
  If a dependency insists on opening its own socket, report that gap.

## Link the app

Use the [SDK build and link instructions](docs/sdk.md). In a CMake project
with C and CXX enabled, configure with `-DCMAKE_PREFIX_PATH="/path/to/SDK"`.
For an existing target called `app`, add these lines after creating the target.

```cmake
find_package(WireGuardClient 0.1 CONFIG REQUIRED)
target_link_libraries(app PRIVATE WireGuardClient::Client)
set_property(TARGET app PROPERTY LINKER_LANGUAGE CXX)
```

Compile C sources as C17 and link with the C++ driver. For a working adapter,
see `examples/portable-client/network.cpp` and `c17.c`. Their loopback
profiles and stdin format are for the test lab only.

## Own the connection in one place

1. Load trusted provisioning data in the app. Never commit or log profiles,
   keys or payloads. Decode keys to 32 bytes before passing them to the SDK.
   Zero-initialize `wgc_config`, set `size` to `sizeof(wgc_config)` and
   `version` to `WGC_ABI_VERSION`. Use network-order address bytes, host-order
   ports and a numeric outer peer.
2. Set the inner addresses, allowed prefixes, MTU and optional inner resolver.
   Include the resolver in the allowed routes. Each inner family needs a local
   source and matching routes. Use `0.0.0.0/0` or `::/0` only when policy calls
   for all eligible destinations in that family.
3. Check `wgc_config_validate` and `wgc_open`. Wipe temporary key buffers after
   use, including on failure. Open means local startup succeeded. A status
   snapshot with `authenticated == 1` records a past handshake. Check a real
   application response for current connectivity.
4. Keep blocking calls off the UI thread. Give each request a monotonic
   deadline and pass the remaining nanoseconds to each call. Zero never waits.
   On denial, timeout, DNS failure or disconnect, keep traffic off host sockets.

## Route each operation

| App needs | SDK call and rule |
| --- | --- |
| TCP by name | Use `wgc_dial_hostname` with an explicit family. Pass the byte length without the trailing NUL. |
| Numeric TCP | Use `wgc_dial`. Retry only the unwritten suffix after a partial `wgc_write`. Drain `wgc_read` until the protocol completes. |
| UDP | Resolve names with `wgc_resolve`, then use `wgc_udp_open` per destination. A short receive buffer consumes the message. |
| HTTPS | Drive TLS through stream reads and writes. Verify the chain and original identity. Use `wgc_stream_server_name` for named dials. Recheck each redirect through a fresh dial. |

## Shut down and test

For graceful TCP completion, queue FIN with `wgc_shutdown_write` and read the
response before releasing the stream. To abort, cancel outstanding work and
join app tasks before releasing handles. Release each stream or datagram once,
check `wgc_close`, then call `wgc_release`. Never race release against another
call. On a permanent outer socket error, check `wgc_status` and cancel pending
work explicitly. Rotate keys or change peers by closing and reopening.

Test a permitted request, an excluded destination, a silent peer, cancellation
during a read and a failed TLS identity check. Verify that errors produce no
host DNS or direct retry. Run [egress checks](docs/verification.md) against
the actual application before claiming all its traffic uses the tunnel.
