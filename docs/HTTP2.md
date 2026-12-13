# Managed HTTP/2 CONNECT (updated for 0.115.0)

HTTP/2 CONNECT is now a managed TCP rule. Set `inbound_http2_connect` and an empty `targets` array. The controller, agent, templates, revision history and rule editor carry the same configuration. Upgrade the controller before the agents: older releases reject the new rule and telemetry fields.

A managed tunnel uses the ordinary engine path for persistent upload/download accounting, combined quotas, hierarchical budgets, rule/owner/node throttling, destination DNS/IP/port policy, source ACLs, outbound binding and expiry. HTTP/2 framing and TLS overhead are not counted as application payload. Requests share their rule owner's identity; individual Bearer tokens are not separate billed users. Give different owners separate rules.

## Configuration

| Field | Meaning |
|---|---|
| `username`, `password` | Optional paired Basic credentials. |
| `bearer_token_sha256` | Up to eight distinct 64-character SHA-256 hexadecimal digests. No raw Bearer tokens are stored. |
| `allow_private_destinations` | Defaults to false. Destination ACLs still apply when true. Since 0.155.0 loopback, link-local, the cloud metadata addresses and IPv6 forms carrying them are refused even when true, here and in `relay http2-connect` (see [DESTINATION_ACL.md](DESTINATION_ACL.md#客户端自选目的地的保留集合q601510)). |
| `max_concurrent_streams` | 1–4096; default 128. Shared across every TCP connection and listen port of the rule, including pending destination connects. |
| `socket_buffer_bytes` | Optional 16 KiB–4 MiB request for each send/receive OS buffer, on ingress and destination TCP sockets. Omit for OS autotuning. Linux normally doubles the requested size for accounting. |

`max_connections` separately limits physical TCP connections. A multiplexed client cannot bypass the rule's stream limit. New tunnels over the limit receive 429. Authentication failures receive 407, unsupported methods 405, malformed authorities 400, and failed destination setup 502. ACL and private-address rejection also fail destination setup and never establish a tunnel.

`inbound_tls` selects a local certificate profile. TLS listeners require ALPN `h2`; `client_ca` enables mutual TLS. Without `inbound_tls`, the listener uses HTTP/2 prior knowledge (`h2c`). Use TLS on public networks. This version does not combine an HTTP/2 rule with an outer WebSocket listener, multipath transport or fixed-target health checks. Web traffic transported inside a CONNECT tunnel is opaque.

## Credential lifecycle

The UI can create a random 256-bit token and calculate its digest in the browser. The plaintext appears only in the current dialog. Save it before closing. Add the new digest alongside the old one for a rotation overlap, deploy the revision, migrate clients, then remove the old digest. A credential/configuration security change closes existing tunnels, so revoked credentials cannot retain an old connection. Disabling a rule, expiry and engine shutdown also release its tunnels and permits.

Basic and Bearer can coexist. Leaving both empty explicitly creates an unauthenticated proxy; restrict its source network. Mutual TLS may be required in addition to either scheme. This is per-rule credential management, not OAuth/OIDC or per-token user accounting.

## Low-memory settings

The default is OS autotuning. A constrained profile can start with `max_connections=64` and `max_concurrent_streams=64`; choose an explicit socket buffer only after measuring the actual workload. Automatic TCP buffer growth can consume substantial kernel memory when many clients read slowly. A cgroup limit must include that memory, not just process RSS. Smaller buffers can reduce throughput and interact poorly with the host congestion control and path MTU.

The earlier 32 KiB recommendation is withdrawn: repeated 64-reader tests on the one-vCPU Debian 13 / BBR host produced intermittent incomplete transfers, and socket traces showed retransmissions and severely reduced TCP pacing without a cgroup OOM. This is not evidence of a universally safe minimum buffer. The capacity harness now defaults to a 128 KiB per-direction request, supports `--socket-buffer-bytes 0` for autotuning, and records three independent slow-reader rounds. Use the versioned verification report for the measured outcomes and memory caps; neither the script default nor a passing short profile certifies a whole-VM hardware minimum. No host-wide TCP settings need to be changed by this harness.

The verification package records both the exploratory failure under automatic socket buffers and subsequent tests with explicit buffers. Do not turn the smallest successful short batch into a general minimum-memory claim.

## Clients and observations

A curl HTTPS proxy example is:

```sh
curl --proxy-http2 --proxytunnel \
  --proxy https://PROXY_HOST:PORT \
  --proxy-cacert proxy-ca.pem \
  --proxy-user USER:PASSWORD \
  https://DESTINATION/
```

Bearer clients send `Proxy-Authorization: Bearer TOKEN` using curl's `--proxy-header` option. Keep actual credentials in a private curl configuration or secret store. The server only implements CONNECT. Browsers can tunnel HTTPS sites; ordinary HTTP requests sent as forward-proxy GET requests are not implemented. A successful HTTPS browser check does not certify every browser, operating system or proxy client.

Telemetry adds `active_http2_streams`, a node-detail UI row, and the Prometheus gauge `relay_node_active_http2_streams`. TCP connection counters remain physical connections. Existing standalone `http2-connect` CLI commands retain their Basic-auth compatibility interface; managed rules provide the new credential and resource controls.

## Reproduce

- `cargo test --locked --test managed_http2 -- --test-threads=1` checks metering/quota, multi-connection limits, ACLs, shared rates, rotation, TLS/mTLS/ALPN, expiry/disable/idle cleanup and templates.
- `node scripts/test_web_http2.cjs web/app.js` checks editor serialization and invalid input.
- `scripts/check_linux_capacity.py` creates isolated systemd units, a real controller/agent pair, test certificates, curl loads and private fixture credentials. It needs root on a test host with systemd/cgroup v2, Python, curl with HTTP/2 support and OpenSSL. Read its arguments first. It does not upgrade an existing installation or alter the firewall. It requires `--private-address` (an RFC 1918 IPv4 address such as `10.255.77.1`): from 0.155.0 Relay refuses loopback destinations, so the HTTP/2 CONNECT and gateway origins listen on that address, which the lab places on `lo` (with `sudo -n` unless root) and removes afterwards; before measuring, a Strict self-check requires a CONNECT to a loopback canary to be refused.
- `scripts/check_browser_http2.cjs PRIVATE_LAB_JSON OUTPUT [--proxy]` exercises a fresh Chromium profile through CDP. The normal mode tests panel interactions; `--proxy` tests an HTTPS origin on the lab's private address through the HTTP/2 proxy. Certificate pinning applies only to the generated test certificate.
- Create `WORKDIR/start-soak` after external probes to release the bounded soak gate. The lab stops its own service units at completion. Test credential files and browser profiles are private fixtures and must not be included in public packages.

Protocol references: [HTTP/2 CONNECT and resource considerations](https://www.rfc-editor.org/rfc/rfc9113.html), [Basic authentication](https://www.rfc-editor.org/rfc/rfc7617.html), [curl HTTPS proxy options](https://curl.se/docs/manpage.html).
