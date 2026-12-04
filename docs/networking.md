# Networking

| Mode | What the cell has | Reaches | Does not reach |
|---|---|---|---|
| `none` (default) | new netns, loopback up | its own loopback | everything else; the host's loopback services and abstract unix sockets |
| `host` | the host's netns | everything the user can, including host loopback services and the host's abstract unix sockets (X11, D-Bus sessions) | raw/packet sockets (no capability) |
| `shared:NAME` | the netns of a holder process; cells with the same NAME share loopback | each other over 127.0.0.1 | the outside; a cell keeping `net_raw`/`net_admin` gets no rights over the shared namespace (tested) |
| `nat` | own netns with an `eth0` configured by `pasta` (10.0.2.15/24, gateway 10.0.2.2, DNS forwarder 10.0.2.3); needs `pasta` in PATH | the public internet; DNS through the forwarder | RFC 1918 ranges, 100.64.0.0/10, 169.254.0.0/16, 192.0.0.0/24, multicast, 240.0.0.0/4, the gateway, the host's loopback |
| `nat:lan` | as `nat` | additionally the private and CGNAT ranges (LAN, docker bridges, VPN/mesh) | link-local, multicast, the gateway, the host's loopback |
| `nat:host` | as `nat:lan`, and 10.0.2.2 maps to the host's loopback | additionally host loopback services through 10.0.2.2 | link-local, multicast |

Measured on a host with a loopback-only service, a wildcard service and a LAN address (`tests/adversarial.sh` `net-*`): `none` refused all; `nat` connected to the LAN address's wildcard service and to 169.254.169.254, refused 127.0.0.1 and 10.0.2.2; `nat:host` connected to the loopback service through 10.0.2.2.

IPv4 only (`pasta -4`). Inbound connections to a `nat` cell are not forwarded; use `--publish`.

## Shared networks

`juno run --net shared:demo --name s1 -d -- sleep 20` starts a holder process; `juno net ls` shows it:
```
NAME PID CELLS
demo 96179 1
```
The holder exits about 3 seconds after the last member is gone. `juno net rm NAME` ends it at once. Shared cells cannot use `--idmap full`.

## Published ports

`--publish [ADDR:]HOSTPORT:CELLPORT` makes the supervisor (the process that runs the cell) listen on the host at ADDR (default 127.0.0.1) and, per connection, open a TCP connection to `127.0.0.1:CELLPORT` inside the cell's network namespace. It needs `none`, `shared` or `nat`. Ports below 1024 need the usual host privilege. Verified:
```
$ juno run --name web -d --publish 39777:8080 -- python3 -m http.server 8080 --bind 127.0.0.1
$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:39777/
200
```
The forwarder serves all ports of a cell from one process. Each connection first waits, without blocking the others, for a helper inside the cell to connect (3 s limit), then relays through two 16 KB buffers; at most 256 connections are open at once, and when the process runs out of descriptors it stops accepting for 200 ms instead of spinning. Do not bind a published port to a public address without a limit in front of it.

## Egress policy (`nat`)
The rules are `unreachable` routes installed in the cell's own network namespace by the cell's root before its capabilities are dropped (rtnetlink, no external tool), plus more specific routes for exceptions. The payload cannot change them: it has no `CAP_NET_ADMIN`, and a spec that keeps `net_admin` together with `net = nat` is refused. Connections to a denied address fail at once with "No route to host". The DNS forwarder 10.0.2.3 keeps working, so the cell can resolve any name; it cannot connect to what the policy denies.

`--egress-deny CIDR` adds a denied prefix, `--egress-allow ADDR/N` opens one (longest prefix wins; at an equal prefix allow wins). Example: `juno run --net nat --egress-allow 192.168.1.10/32 -- ...` opens exactly that LAN address.

## Egress proxy (`--egress-proxy-allow HOST:PORT`)
For a cell that needs a few HTTPS endpoints and nothing else (it works with `net none`). Repeatable; spec key `egress-proxy-allow`. A process on the host side listens **inside the cell's network namespace** on `127.0.0.1:3128` and answers `CONNECT host:port` only for exact allowlisted pairs: host names match case-insensitively and ignore one trailing dot, a leading `*.` matches subdomains (not the bare domain), IP literals only if listed literally (an IPv6 literal is refused); names are resolved on the host. Ports must be plain digits in 1-65535. Everything else gets `403` (`400` for a malformed request, `431` for a head over 8 KB, plain `GET http://...` is refused). `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY` and `http_proxy` are set in the cell. Each decision is written to the cell log (`proxy: CONNECT host:port allowed up=N down=M bytes` or `denied`). With no entries there is no listener. The proxy ends with the cell. Not supported with `shared:` networks.

## Named routes and secret injection (`--egress-route`)
For an API that needs a credential the cell must not hold. Spec keys: `egress-route = NAME=https://HOST[:PORT][/BASEPATH]` (port defaults to 443, https only), `egress-route-header = NAME:Header-Name=secret:SECRETNAME` (repeatable, several headers per route), `secret-source = file:DIR | env:PREFIX`. The cell sends plain HTTP to the same listener: `curl http://127.0.0.1:3128/route/NAME/v1/x?q=1`. The proxy, on the host side, opens a TLS connection to HOST, sends `METHOD BASEPATH/v1/x?q=1`, sets `Host`, adds the injected headers and forwards. CONNECT behaviour is unchanged; the listener exists when either `egress-proxy-allow` or `egress-route` is present, and `HTTPS_PROXY` is only set for the former.

- Request: any header of the client with the name of an injected header (any capitalisation) is dropped, as are `Host`, `Connection`, `Proxy-Connection`, `Keep-Alive` and `Upgrade`; the client side is one request per connection. The rest of the head and the body pass byte for byte. A request with both Content-Length and Transfer-Encoding, two Content-Length headers or a coding other than `chunked` gives 400. A `..` segment, a percent escape decoding to `.`, `/`, `\` or a control byte, a backslash or a bare CR/LF in the head give 400; an unknown name gives 404.
- Response: relayed as it arrives, nothing is buffered beyond one 16 KB read, so event streams and chunked bodies flow. A failed TLS leg (untrusted certificate, wrong host name, no connection) gives 502 and nothing is sent upstream.
- Secrets: `file:DIR` reads `DIR/SECRETNAME` (a regular file, not a symlink, owned by the caller, no group/other permission bits, so 0600 or 0400); `env:PREFIX` reads the supervisor's variable `PREFIX` + SECRETNAME. Names are `[A-Za-z0-9_.-]`. Both are checked when the cell starts (a bad mode, a missing secret or an unknown route in a header refuses the start). The value is read again for each request (also on a reused connection), written to the TLS helper, and the buffers are zeroed. It never enters the cell, the spec file, the saved spec or the log; the log line per request is `proxy: route NAME METHOD /route/NAME/path status=NNN up=N down=M bytes [reused]` (no query, no header values). Sources are rows of a small table in `src/secret.c`; another backend is one more row. Keep a `file:` directory out of what the cell's root exposes (a `dir:` root, or `mask = DIR` on a host-ro root), since a host-ro cell could otherwise read the file itself.
- TLS: libjuno links no TLS library. The proxy runs `openssl s_client -quiet -verify_return_error -verify_quiet -verify_hostname HOST|-verify_ip HOST -servername HOST -connect HOST:PORT` (TLS 1.2 or later) as a child with a cleared environment (only `SSL_CERT_FILE` and `SSL_CERT_DIR` are passed through) and talks to it over a socketpair. The certificate chain and the host name are verified against the host's CA store. The binary is looked up in `PATH` when the cell starts; without it the start fails with an error naming openssl. Limits: needs the openssl command line tool on the host; HTTP/1.1 only, no Upgrade/WebSocket; name resolution is the host's, so the route host decides where traffic goes (restrict hosts with `egress-allow`). `JUNO_TEST_ROUTE_CA=FILE` in the supervisor's environment adds a trust anchor; it exists for tests/secrets.sh only and must not be set in production.
- Keep-alive: the proxy's serving process keeps the `s_client` children in a pool (32 in all, 4 idle per route) and lends one to each request handler over a private socket pair. The handler frames both messages (request: Content-Length or chunked; response: Content-Length, chunked with extensions and trailers, none for HEAD/204/304, interim 1xx skipped) and returns the connection only when both ended exactly on a message boundary and the response did not say `Connection: close`; anything else (read-until-close bodies, an idle cut, an error, extra bytes) kills the helper. An idle pooled connection is dropped when the upstream closes it or after `JUNO_ROUTE_IDLE_MS` (default 300000, also the per-request stall limit). When a reused connection turns out dead before any response byte and the whole request is still in hand, it is sent once more on a new connection. Header injection is per request, so nothing of one request's head reaches another. Why not an in-engine TLS client: the engine links no TLS library and should not gain a hard dependency; the pool keeps the verified `s_client` leg and removes its per-request cost (50 small sequential requests through one route: 421 ms with one helper per request, 44 ms pooled, `ROUTE_BENCH=1 tests/route_keepalive.sh`).
- Policy: a route needs its NAME in a policy `egress-route` entry and its HOST:PORT covered by `egress-allow`; otherwise the start fails with POLICY_DENIED. Not supported with `shared:` networks.
