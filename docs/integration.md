# Route app traffic through the tunnel

Start with [one connection](start.md). Put DNS, connection setup, retries
and redirects in one adapter. Ordinary sockets still use the host network.

In `examples/portable-client`, the C++ client calls `portable_client::Network`.
The C17 client in `c17.c` calls the public API directly.

| Host call | Tunnel equivalent |
| --- | --- |
| `getaddrinfo` | `wgc_resolve` for A or AAAA, or `wgc_dial_hostname` for TCP by name |
| `connect` | `wgc_dial` for a numeric endpoint |
| `send` | `wgc_write` and retry only the unwritten suffix |
| `recv` | `wgc_read` until the protocol completes. Check for EOF, cancellation and timeout. |
| `sendto` | `wgc_udp_open` once per destination, then `wgc_udp_send` |
| `recvfrom` | `wgc_udp_recv` consumes one message even if the buffer is too short |
| `shutdown` | `wgc_shutdown_write` queues FIN and leaves reads open |
| `close` | Join callers and release the flow. Close the tunnel after the last flow. |

## Request lifetime

Share one tunnel per process. Keep blocking calls off the UI thread.
Use one monotonic deadline for the request. Pass the remaining nanoseconds
to each call, including retries. Zero polls once.

Cancel pending work before joining tasks. [Release each handle](api.md#sharing-handles)
once. Check `wgc_close` for errors before calling `wgc_release`.

## Optional TLS over the same streams

WireGuard protects traffic as far as the peer. Use TLS to authenticate the
service. The `portable-tls` example uses OpenSSL 3 with two memory BIOs.

1. Feed ciphertext from `wgc_read` into TLS. Drain outgoing ciphertext through
   `wgc_write`. On WANT_READ or WANT_WRITE, keep the same plaintext arguments.
2. Use `wgc_stream_server_name` for SNI and hostname checks. Verify IP literals
   as IP addresses. Verify the chain and identity before sending a request.
3. Load trusted roots locally. Disable automatic certificate downloads and
   proxy discovery. Open a fresh stream and verify each HTTPS redirect.
4. Treat truncation, timeout and cancellation as failures. Never retry directly.

[Build the lab examples](maintenance.md#build-the-examples) with disposable
keys. Enable `-DWGC_BUILD_TLS_EXAMPLE=ON` for the [TLS lab](maintenance.md#tls-lab).

## Check for paths around the tunnel

Check telemetry, updaters, crash reporters, plugins, subprocesses, QUIC and
WebRTC. Adapt or disable each independent network path. Test the
[actual app for leaks](verification.md) before claiming full coverage.
