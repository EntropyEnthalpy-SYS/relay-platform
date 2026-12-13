# Relay hardening acceptance

Run from the repository root on Linux. Nothing in this directory is installed on a node. Use an isolated test machine, no live databases. Set `OLD154` and `OLD151` to the two original Relay executables. The test virtual environment needs `h2`, PyYAML and `scripts/requirements-interop.txt`. Use OpenSSH, OpenSSL, iproute2, util-linux, sing-box 1.14.4 and mihomo 1.19.34 with its two data files.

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
