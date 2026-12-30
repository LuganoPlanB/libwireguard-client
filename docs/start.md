# Connect your app through WireGuard

<div class="intro">
<div class="kicker">LINUX + WINDOWS &nbsp; / &nbsp; C ABI 1</div>
<div class="headline">Tunnel traffic from your app</div>
<div>Only calls through wireguard_client.h use the tunnel. Other sockets and host DNS calls keep their usual routes.</div>
</div>

The library is experimental and still needs an external engine audit.

## Link the library

Download a [client prerelease](https://github.com/LuganoPlanB/libwireguard-client/releases).
Use the Windows x64 archive with MSVC Release `/MT`. For static Linux builds,
choose the directory for your CPU and the matching
[dyne.org/musl SDK](https://dyne.org/musl)
[toolchain](https://github.com/dyne/musl/releases/latest).
Compile C as C17 and link with the C++ driver.
See the [SDK guide](https://github.com/LuganoPlanB/libwireguard-client/blob/main/docs/sdk.md)
for compiler commands.

## Open one tunnel per process

Zero-initialize wgc_config and set its size and version. Supply the numeric
peer, raw keys, inner addresses, allowed prefixes and MTU. To dial by name,
include an inner DNS resolver on an allowed route. Check wgc_config_validate()
and wgc_open(), then wipe your temporary key buffers even on failure.

## Connect by name

This C function borrows an open tunnel. On success the caller owns the stream.
Replace the example name with a service reachable through your peer.

```c
#include "wireguard_client.h"

wgc_error connect_service(wgc_tunnel *tunnel, wgc_stream **out)
{
    const char host[] = "api.example.org";
    return wgc_dial_hostname(tunnel, host, sizeof host - 1, WGC_IPV4,
                             443, UINT64_C(5000000000), out);
}
```

The five-second budget covers DNS and TCP. For HTTPS, run your TLS library
over wgc_read() and wgc_write(). Verify the certificate against the original
name from wgc_stream_server_name(). Never retry a failed request on a host socket.

- **TCP** — Use wgc_dial() for numeric addresses. Retry only unwritten bytes.
  Call wgc_shutdown_write() to finish sending while you read the response.
- **UDP** — Call wgc_udp_open() once per destination. Each wgc_udp_send()
  or wgc_udp_recv() handles one message. A short buffer loses the reply.
- **DNS** — Use wgc_resolve() for a separate IPv4 or IPv6 lookup.

Use wgc_error_name() to report errors without logging secrets.

## Shut down

Call wgc_cancel() to wake blocked tasks. Join them before calling
wgc_stream_release() or wgc_udp_release() on each handle. Check wgc_close()
for errors, then call wgc_release().
