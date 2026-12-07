# qrypton-gateway

A post-quantum API gateway written in Go on top of [qrypton](https://github.com/code-alchemica/qrypton), built to test the library in a realistic service.

It is a reverse proxy that speaks **only qrypton**. A client serialises an HTTP request, protects it with its hybrid keys, and posts the ciphertext. The gateway verifies who sent it, decrypts it, forwards the request to an upstream chosen by path, and returns the upstream's answer protected the same way.

```mermaid
sequenceDiagram
    participant C as Client (alice)
    participant G as Gateway
    participant U as Upstream
    C->>G: POST /v1/envelope: request signed with Ed25519 + ML-DSA-87, sealed with X25519 + ML-KEM-1024
    Note over G: check timestamp and replay cache,<br/>verify signature, then decrypt
    G->>U: GET /orders/42 with X-Qgw-Client: alice
    U-->>G: 200 OK
    G-->>C: response signed by the gateway, sealed for alice, bound to her request
```

> **Status: a test bed.** qrypton has not had an independent cryptographic audit, and neither has this gateway. Use it to exercise qrypton, not to protect anything that matters.

## Quick start

You need Go 1.22 or newer, Rust 1.88 or newer (qrypton's minimum) and a C compiler.

```bash
git clone --recurse-submodules https://github.com/fabrianivan/qrypton-gateway.git
```

```bash
make build
```

```bash
make demo
```

`make demo` generates keys for a gateway and two clients in `./demo`, then starts an echo upstream, the gateway and three local tunnels. In another terminal:

```bash
curl -i 'http://127.0.0.1:9090/api/echo/hello?name=you'
```

That request left `curl` as plain HTTP, crossed to the gateway as a signcrypted envelope, and came back from the echo upstream, which reports what it saw: the routed path and `X-Qgw-Client: alice`.

```bash
curl -i 'http://127.0.0.1:9092/api/admin/users'
```

`403`: this tunnel holds bob's keys, and the route is reserved for alice.

```bash
curl -i 'http://127.0.0.1:8443/api/echo/hello'
```

`404`: the gateway itself serves no plaintext route.

```bash
bin/qgw call -session -n 6 -ratchet-every 3 /api/echo/hello
```

Six requests over one PQ Double Ratchet session; the printed epoch rises as each side takes KEM ratchet steps.

To run everything unattended, including the Postman collection when the `postman` CLI is installed:

```bash
make e2e
```

```bash
make test
```

## Two ways to carry a request

| | Envelope mode | Session mode |
| :--- | :--- | :--- |
| Endpoint | `POST /v1/envelope` | `POST /v1/session`, then `POST /v1/session/{id}` |
| qrypton API | `SealAuthenticated` / `OpenAuthenticated` (suite `0x0002`) | `InitiateSessionAuthenticated` / `RespondSessionAuthenticated`, then `Session.Encrypt` / `RatchetSend` / `Decrypt` (suite `0x0004`) |
| State on the gateway | none besides a replay cache | one ratchet per session, in memory |
| Overhead per message | 6,378 bytes | 104 bytes; 3,304 bytes when the frame carries a KEM ratchet step |
| Setup | none | one handshake, 7,891 bytes each way |
| Replay protection | timestamp window + replay cache | the ratchet itself |
| Forward secrecy | per message, through the ephemeral KEM share | per message; KEM ratchet steps add post-compromise security |

Timings from one run on the Apple Silicon laptop this was written on, client to echo upstream over loopback (an indication, not a benchmark): 4 to 6 ms per envelope exchange, about 0.3 to 0.4 ms per session exchange, about 2 ms for an exchange that carries a KEM ratchet step, and about 4 ms for the handshake.

### What the gateway checks, in order

For an envelope:

1. Media type is `application/vnd.qgw.envelope`.
2. The per-address rate limit (`pre_auth_rate_limit`).
3. `X-Qgw-Timestamp` is within `clock_skew_seconds` of the gateway's clock.
4. The message is not larger than the wire limit derived from `max_body_bytes`.
5. `X-Qgw-Client` names a registered client.
6. The message's SHA-512 is not in the replay cache.
7. qrypton verifies the client's hybrid signature and only then decrypts. The client identity and the timestamp are bound into the envelope as associated data, so changing either header makes this step fail.
8. The message is added to the replay cache. Two racing copies cannot both pass.

Steps 1 to 6 cost no cryptography. Nothing the caller sent is parsed before step 7 succeeds.

After that the request is authenticated, and every outcome travels inside the protected channel: the per-client rate limit (`429`), body size (`413`), path normalisation (`400`), route lookup (`404`), the route's client list (`403`) and method list (`405`), and upstream failures (`502`, `504`). The response envelope is signed by the gateway, sealed for the client, and bound to the SHA-512 of the request envelope, so an old or foreign response cannot be passed off as the answer.

Session mode starts with a handshake that both sides sign; its context binds the client identity and timestamp the same way, and steps 1 to 6 and 8 apply to it. Frames then rely on the ratchet: a forged, replayed or out-of-order frame is refused and leaves the session untouched.

### What a refusal looks like

Everything that depends on a secret or on the gateway's configuration gets one answer, `401 {"error":"unauthorized"}`: an unknown client, a bad signature, a replay, an unknown session. The reason is only written to the gateway's log. Refusals that depend on public data alone are specific: `415 unsupported_media_type`, `400 bad_timestamp`, `401 stale_timestamp`, `400 bad_handshake`, `413 too_large`, `429 rate_limited`.

### What the upstream receives

The forwarded request plus three headers the gateway vouches for: `X-Qgw-Client`, `X-Qgw-Mode` and `X-Qgw-Request-Id`. A client cannot set them: any `X-Qgw-*`, `X-Forwarded-*`, `Forwarded`, `Host` or hop-by-hop header it sends is dropped. Redirects are returned to the client, not followed.

## Protocol reference

| Endpoint | Purpose |
| :--- | :--- |
| `GET /healthz` | liveness |
| `GET /.well-known/qrypton-gateway` | the gateway's public keys and fingerprints, protocol, limits and clock |
| `POST /v1/envelope` | one signcrypted request, one signcrypted response |
| `POST /v1/session` | mutually authenticated handshake; the response carries `X-Qgw-Session` |
| `POST /v1/session/{id}` | one ratchet frame in, one out |

The well-known document is not authenticated. Compare its fingerprints with a trusted copy before pinning them (`qgw pin` prints them).

The plaintext inside an envelope or frame is a JSON record, defined in [`wire/wire.go`](wire/wire.go):

```json
{"v": 1, "id": "32 hex characters", "method": "POST", "path": "/api/echo/orders?expand=items",
 "header": {"Content-Type": ["application/json"]}, "body": "base64"}
```

```json
{"v": 1, "id": "the request's id", "status": 200, "source": "upstream",
 "header": {"Content-Type": ["application/json"]}, "body": "base64"}
```

`source` is `gateway` when the gateway produced the response itself; `error` then holds a stable code such as `forbidden` or `no_route`.

Associated data, with `LP(x) = u64_be(len(x)) || x`:

| Ciphertext | Associated data |
| :--- | :--- |
| request envelope | `LP("qgw/1/envelope/request") \|\| LP(client id) \|\| u64_be(timestamp ms)` |
| response envelope | `LP("qgw/1/envelope/response") \|\| LP(client id) \|\| SHA-512(request envelope)` |
| handshake context | `LP("qgw/1/session/handshake") \|\| LP(client id) \|\| u64_be(timestamp ms)` |
| request frame | `LP("qgw/1/session/request") \|\| LP(session id)` |
| response frame | `LP("qgw/1/session/response") \|\| LP(session id)` |

## Configuration

`qgw init` writes a working file. All fields:

```json
{
  "listen": "127.0.0.1:8443",
  "key_file": "keys/gateway.key.json",
  "max_body_bytes": 1048576,
  "clock_skew_seconds": 30,
  "upstream_timeout_seconds": 15,
  "pre_auth_rate_limit": {"rps": 50, "burst": 100},
  "session": {"idle_timeout_seconds": 300, "max_sessions": 1024, "max_per_client": 8, "ratchet_every": 32},
  "clients": [
    {"id": "alice", "public_file": "keys/alice.pub.json", "rate_limit": {"rps": 20, "burst": 40}},
    {"id": "bob", "public_file": "keys/bob.pub.json"}
  ],
  "routes": [
    {"prefix": "/api/echo", "upstream": "http://127.0.0.1:9001", "strip_prefix": true},
    {"prefix": "/api/admin", "upstream": "http://127.0.0.1:9001", "methods": ["GET"], "clients": ["alice"]}
  ]
}
```

- Relative paths are resolved against the configuration file's directory.
- A route prefix matches whole path segments, and the longest prefix wins. Without `clients` a route is open to every registered client; without `methods` it allows GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS.
- `ratchet_every` makes the gateway take a KEM ratchet step on every Nth response of a session; a negative value turns that off.
- `max_body_bytes` applies to request and response bodies and may not exceed 32 MiB.
- The configuration is read once at start. Changing clients or routes needs a restart.

## Command line

```text
qgw init    -dir DIR                 create demo keys and a gateway configuration
qgw keygen  -id NAME -out DIR        create one identity (NAME.key.json, NAME.pub.json)
qgw serve   -config FILE             run the gateway (-tls-cert/-tls-key for HTTPS)
qgw echo    -listen ADDR             run the echo upstream
qgw call    [flags] PATH             send a request through the gateway
qgw tunnel  [flags]                  local plaintext door to the gateway (curl, Postman)
qgw pin     -gateway URL -out FILE   fetch the gateway's public keys for pinning
```

`qgw tunnel` exists because tools like curl and Postman cannot produce post-quantum envelopes. It listens on loopback, takes ordinary HTTP, and carries each request to the gateway with the keys it was given. Whoever can reach its port acts as that identity, so it refuses non-loopback listen addresses unless told otherwise, and it rejects requests a browser makes on behalf of another site.

## Using the client from Go

```go
identity, _ := keys.LoadIdentity("demo/keys/alice.key.json")
gateway, _ := keys.LoadPublic("demo/keys/gateway.pub.json")
c, _ := client.New(client.Config{GatewayURL: "http://127.0.0.1:8443", Identity: identity, Gateway: gateway})
defer c.Close()

// Envelope mode.
resp, err := c.Do(ctx, &client.Request{Method: "GET", Path: "/api/echo/hello"})

// Session mode.
s, err := c.OpenSession(ctx)
s.RatchetEvery = 8
resp, err = s.Do(ctx, &client.Request{Method: "POST", Path: "/api/echo/orders", Body: []byte(`{"qty":3}`)})
s.Close(ctx)
```

`Do` returns `client.ErrBadResponse` when the answer does not verify against the pinned gateway keys or does not belong to the request, and a `*client.GatewayError` when the gateway refused the message before authenticating it. A session whose exchange fails is broken (`client.ErrSessionBroken`) and has to be reopened, because the two ratchets may no longer agree.

## What the tests cover

`make test` runs the unit tests and, in [`internal/gateway`](internal/gateway/gateway_test.go), a live gateway in front of an echo upstream, under the race detector:

- Round trips in both modes, including KEM ratchet steps from both sides and concurrent clients and sessions.
- Envelope forgeries: unknown client, unregistered key claiming a registered identity, one registered client claiming to be another, bit flips in the KEM ciphertext, AEAD ciphertext and signature, truncation, trailing bytes, a moved timestamp header, an envelope sealed for another gateway, stale and future timestamps, replays, and racing copies of one envelope.
- Session attacks: replayed, tampered, truncated, out-of-order and cross-session frames (and that the session still works afterwards), replayed and tampered handshakes, stale handshakes.
- Client side: a replayed genuine response, a modified response, and wrongly pinned gateway keys are all rejected.
- Policy: route client lists, method lists, segment-aware prefixes, nine path spellings that try to reach a restricted route, header injection, spoofed identity headers.
- Limits: body and wire size, upstream response size, upstream timeout and outage, both rate limits, session caps, idle and unconfirmed-session expiry.
- The tunnel in both modes, its recovery after the gateway loses a session, and its refusal of cross-site and DNS-rebinding requests.

`make e2e` then exercises the built binary from the outside with `qgw call`, `curl` and the [Postman collection](postman/qrypton-gateway.postman_collection.json) (25 requests, 59 assertions).

## What this exercise found about qrypton

Everything the gateway uses behaved as documented: signcrypted envelopes, the mutually authenticated handshake, symmetric and KEM ratchet steps from both sides, seed export and import, fingerprints, and process hardening. A rejected frame really does leave a session unchanged, and a frame withheld behind a later one is accepted once it arrives in order. Sharing key handles across goroutines held up under the race detector.

Integrating the Go binding into another module surfaced three things worth knowing:

1. **The binding cannot be linked from a module that contains the qrypton tree when `libqrypton_ffi.a` is present.** The Go toolchain (seen with Go 1.27.4) inspects every library below a `-L` directory that lies inside the module and refuses archives with LLVM bitcode: `disallowed LTO section __LLVM,__bitcode in #cgo LDFLAGS: …/libqrypton_ffi.a`. The static library that `cargo build -p qrypton-ffi` produces carries that section. qrypton's own `go test` does not hit this because it runs from `bindings/go`, which puts `target/` outside the module. This repository builds the shared library only (`cargo rustc --crate-type cdylib`, see the [Makefile](Makefile)).
2. **The binding is tied to the qrypton source tree.** Its cgo flags point at `${SRCDIR}/../../include` and `${SRCDIR}/../../target/release`, which are outside the Go module rooted at `bindings/go`. A consumer therefore needs the whole repository, here as a submodule with a `replace` directive, rather than `go get`.
3. **On macOS the shared library's install name is its absolute build path** (`…/target/release/deps/libqrypton_ffi.dylib`), so the `-rpath` the binding passes is not used and a binary only runs while that path exists.

One documentation gap: RNG and session handles keep mutable state and must not be used by two threads at once (the C ABI takes them as `*mut`), while key handles may be shared. Neither `qrypton.h` nor the Go binding says so. The gateway borrows RNG handles from a pool and holds a lock per session.

## Limits

- **Metadata is visible.** qrypton protects the request and response; the client identifier, session identifier, message sizes and timing travel in the clear unless the listener also uses TLS (`-tls-cert`, `-tls-key`).
- **Bodies are buffered**, up to `max_body_bytes`. There is no streaming, WebSocket or server-sent-event support.
- **State is in memory and per process**: sessions, the replay cache and rate limits. A restart drops every session, and running several instances behind a load balancer would need a shared replay cache and session affinity.
- **A session does not survive a failed exchange.** qrypton has no skipped-message window, so a lost frame breaks the session and the client opens a new one.
- **Keys are seed files with mode 0600.** There is no rotation, revocation or hot reload; changing a client means editing the configuration and restarting.
- **An unknown client is refused faster than a known one with a bad signature**, which reveals whether an identifier is registered to someone measuring response times.

## Layout

```text
cmd/qgw/            the qgw command
client/             Go client: envelope mode and sessions
keys/               identities, key files, RNG pool
wire/               paths, headers, records and associated data
internal/gateway/   the reverse proxy and its tests
internal/config/    configuration file
internal/tunnel/    local plaintext door
internal/echo/      echo upstream
postman/            Postman collection
scripts/demo.sh     demo stack and end-to-end run
third_party/qrypton qrypton, pinned as a submodule
```

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), like qrypton.
