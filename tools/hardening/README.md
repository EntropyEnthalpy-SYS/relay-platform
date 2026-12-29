# Relay hardening acceptance

Run from the repository root on Linux. Nothing in this directory is installed on a node. Use an isolated test machine, no live databases. Set `OLD154` and `OLD151` to the two original Relay executables. The test virtual environment needs `h2`, PyYAML and `scripts/requirements-interop.txt`. Use OpenSSH, OpenSSL, iproute2, util-linux, GNU patch and diffutils, sing-box 1.14.4 and mihomo 1.19.34 with its two data files. `verify.sh` runs `sh tools/hardening/check-russh.sh` to check the [local russh source](../../third_party/russh/README.md) against the original archive and one patch.

```sh
sh scripts/verify.sh
export RELAY_TEST_PROTOCOL_ENGINE=/usr/local/lib/relay-engines/sing-box-1.14.4/sing-box
m=$HOME/.local/lib/mihomo-1.19.34
export RELAY_TEST_MIHOMO=$m/mihomo RELAY_TEST_MIHOMO_GEOIP=$m/geoip.metadb RELAY_TEST_MIHOMO_GEOSITE=$m/geosite.dat
cargo test --locked --test ssh -- --include-ignored --test-threads=1
cargo test --locked --test managed_mptcp --test connections -- --ignored --test-threads=1
unshare -Urn sh -ec 'ip link set lo up; ip addr add 10.255.77.1/32 dev lo; RELAY_TEST_PRIVATE_ADDRESS=10.255.77.1 cargo test --locked --offline --test managed_gateways -- --ignored --skip _worker --skip hysteria2_bulk_transfer_rate_and_cpu --test-threads=1'
python3 scripts/check_subscriptions.py --binary target/release/relay
python3 tools/hardening/upgrade.py target/release/relay "$OLD154" "$OLD151"
sh tools/hardening/mutations.sh
sh tools/hardening/policy-mutations.sh
unshare -Urn sh -ec 'ip link set lo up; ip addr add 10.255.77.1/32 dev lo; ip addr add 10.255.77.2/32 dev lo; cargo test --locked --offline --test egress_proxy tenant_destination_ports -- --ignored'
RELAY_TRUSTED_PROXIES=127.0.0.1 python3 tools/hardening/upgrade.py target/release/relay "$OLD154" "$OLD151"
export RUN=$(mktemp -d)
unshare -Urn sh -ec 'ip link set lo up; python3 tools/hardening/inc1a-probe.py --relay "$PWD/target/release/relay" --singbox "$RELAY_TEST_PROTOCOL_ENGINE" --work "$RUN/work" --out "$RUN/results"'
```

`upgrade.py` uses the same local URL for baseline, upgrade and rollback to compare Surge headers too. It checks every byte of 15 responses after upgrading 0.154.0 and after each rollback. It reports differences on upgrade from 0.151.0, which predates routing templates and subscription DNS. `mutations.sh` uses temporary copies, requires the named Q6 tests to fail, and prints the location of the logs. The address probe runs with no external interfaces, uses a private mount namespace for DNS and removes its temporary working directory. Check `summary.json` for the split between refusals with and without a record, and `results.jsonl` for the individual observations. Do not publish process logs.

## Migration and link monitoring

Use a build with the current web assets, GnuPG and tar. The migration test uses disposable keyrings, databases and a local subscription hostname. The second command creates a private bridge and six Agent namespaces. The monitoring mode does not launch the old binary. Allow about 90 seconds for the first history flush and restart.

```sh
unshare -Urn sh -ec 'ip link set lo up; cargo test --locked --test subscriptions encrypted_backup'
unshare -Urnm python3 tools/hardening/path-routing.py "$PWD/target/release/relay" "$OLD154" --monitoring
```

Check the measured upload against 8 Mbit/s, and the count of unique UDP packets received out of 100 against 25% random loss. The test stops every Agent before restarting the controller, so new reports cannot repopulate the historical readings.

## WireGuard exit prototype

`scripts/verify.sh` also runs `sh tools/hardening/check-smoltcp.sh` to reconstruct the [local smoltcp source](../../third_party/smoltcp/README.md) from the pinned crate and compare every file. The `wireguard_egress` tests cover TCP reassembly across resizing and the peak allocation budget, including the temporary overlap of both buffers.

Linux only, with kernel WireGuard, `wg`, `ip`, `tc` (netem), util-linux and Python 3.12 or newer. Build once before going offline. Run from the repository root:

```sh
cargo test --locked --lib wireguard_egress
unshare -Urn python3 tools/hardening/wireguard-egress.py
```

The script requires an empty network namespace. It places the kernel client and echo target in two additional namespaces. The target addresses exist only on this isolated link. It checks source addresses and payloads for TCP and UDP over both IP families, resets the kernel peer ten times, then drops all outer traffic for 30 seconds and tests recovery without touching the peers. The private key goes to `wg` over stdin. The fixture does not test a production listener or measure throughput.

## Managed WireGuard exit

Use the same prerequisites as the prototype, plus `ss` and `taskset`. Set `OLD155` to the original 0.155.0 executable. The release tests start a controller and an enrolled agent in the isolated namespace. The client uses kernel WireGuard. No test listener replaces the production exit.

```sh
cargo build --locked --release --bin relay
export OLD155
for mode in policy quota budget rate rekey restart rollback outage memory up1 down1 up8 down8; do
  unshare -Urn python3 tools/hardening/wireguard-managed.py target/release/relay "$mode" || exit 1
done
```

`policy` checks both IP families, the ledger, forbidden destinations with live receivers, server firewall changes and revocation. `rollback` generates pending traffic before restarting the controller on the old version. `outage` drops traffic for 30 seconds, then suspends only the controller past lease expiry. Neither it nor `restart` resets the client peer. `memory` needs a file descriptor limit above 2,500. Benchmarks pin the agent to CPUs 4–7 and use a shared 1 Gbit/s netem queue with 7 ms one-way delay. After 5 seconds of warmup, measure received payload for 60 seconds. `MEASURE_SECONDS` overrides the sample length for diagnostics. Client retransmits measure only the client TCP sender, not the exit's inner download stream.

### Browser exports and basic AmneziaWG

Use the managed exit prerequisites above, plus Python Playwright, a Chromium installation with working fonts, `/dev/net/tun`, mihomo 1.19.34 and [the pinned amneziawg-go build](../../docs/WIREGUARD_EGRESS.md). Set `CHROMIUM` to the browser executable, `MIHOMO_HOME` to the directory with `mihomo`, `geoip.metadb` and `geosite.dat`, `AWG_GO` to `amneziawg-go`, and `RELAY_TEST_PROTOCOL_ENGINE` to sing-box 1.14.4 with WireGuard support. No external connectivity is needed. Isolate `/run` for each client's control socket.

```sh
for mode in browser browser-udp mihomo mihomo-clean mihomo-cold amneziawg-go; do
  unshare -Urnm sh -ec 'mount -t tmpfs tmpfs /run; python3 tools/hardening/wireguard-managed.py target/release/relay "$1"' sh "$mode" || exit 1
done
```

`browser` starts with the feature off. Chromium enables it, creates the exit, registers a device, reads the five download blobs without writing profiles to disk, decodes both lossless QR canvases and checks that closing the dialog removes the private profile. It sets policy and enables both switches. The kernel client and amneziawg-go use decoded settings; mihomo and sing-box use exported fragments with a local SOCKS test input and a route to the exported peer. Each must reach the target through the exit over TCP and UDP and advance the same ledger by exactly the payload size. `browser-udp` reverses the order and reports a local retry if the target has not received the first UDP request after two seconds. These tests do not exercise a phone camera, public network or system DNS.

`mihomo` and `amneziawg-go` inject faults and a 30-second outage. `mihomo-clean` retains the outage without corrupting packets or dropping the first handshake response. `mihomo-cold` reproduces the pinned client's initial TCP failure when the first handshake response is lost and checks recovery on an immediate fresh connection. Count logged UDP retries separately from first-attempt successes. Never infer a public loss rate from these runs.

## SSH throughput

Use a release binary. The following compares plain TCP and OpenSSH `-L` with each allowed cipher. The second and third runs add 7 ms in each direction on the client leg only. The last run shares one SSH connection across four independent transfers. Keep the `tc` commands inside `unshare` so they cannot affect the host.

```sh
unshare -Urn sh -ec '
  ip link set lo up
  ip addr add 10.255.77.1/32 dev lo
  bench() { python3 tools/hardening/ssh-throughput.py target/release/relay "$@"; }
  bench --mib 512
  tc qdisc add dev lo root handle 1: prio
  tc qdisc add dev lo parent 1:3 handle 30: netem delay 7ms
  for dir in sport dport; do
    for port in 17771 17773; do
      tc filter add dev lo protocol ip parent 1:0 prio 1 u32 match ip "$dir" "$port" 0xffff flowid 1:3
    done
  done
  bench --mib 32
  bench --mib 32 --channels 4
  tc -s qdisc show dev lo
'
```

The script checks the data and reports the median and individual runs in MiB/s after connecting. Echo counts the payload once, even though it travels both ways. Rates sum all channels. Compare like sizes, channel counts and delays, check for dropped packets and repeat with the binaries in reverse order. These are local comparisons, not production speed guarantees.

For release acceptance run each binary with `bench --mib 4096 --runs 1 --cipher chacha20-poly1305 --mode up`, then `down` and `echo`, each in a fresh namespace so the Relay process memory peak covers one transfer only. Use `TOKIO_WORKER_THREADS=4` for both builds. Replace `delay 7ms` with `delay 40ms`, `delay 75ms`, `loss 1% seed 1109` and `delay 7ms loss 1% seed 1109` in turn. The loss setting applies to packets in both directions on Linux loopback, including acknowledgments. A seed does not ensure identical loss positions across different packet streams.
