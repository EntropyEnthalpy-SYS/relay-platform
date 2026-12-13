#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
sh tools/hardening/check-russh.sh
sh tools/hardening/check-smoltcp.sh
sh tools/hardening/check-boringtun.sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
RUST_TEST_THREADS=1 cargo test --locked --all-targets
node --check web/app.js
node --check web/console-ui.js
node --check web/i18n.js
node --check web/i18n-en.js
node --check web/workflows.js
node --check web/globe.js
node scripts/test_web_i18n.cjs
node scripts/test_web_workflows.cjs
node scripts/test_web_dialogs.cjs
node scripts/test_web_runtime.cjs
for RELAY_TEST_LANGUAGE in zh-CN en; do
    export RELAY_TEST_LANGUAGE
    node scripts/test_web_path_setup.cjs
    node scripts/test_web_diagram_editor.cjs
    node scripts/test_web_console.cjs
    node scripts/test_web_editor.cjs web/app.js
    node scripts/test_web_http2.cjs web/app.js
    node scripts/test_web_mptcp.cjs web/app.js
    node scripts/test_web_gateways.cjs web/app.js
    node scripts/test_web_shared_rules.cjs web/app.js
    node scripts/test_web_chains.cjs web/app.js
    node scripts/test_web_reverse_tunnels.cjs web/app.js
    node scripts/test_web_traffic_cycles.cjs web/app.js
    node scripts/test_web_rate_limits.cjs web/app.js
    node scripts/test_web_egress_proxy.cjs web/app.js
    node scripts/test_web_firewall.cjs web/app.js
    node scripts/test_web_speed_tests.cjs web/app.js
    node scripts/test_web_connections.cjs web/app.js
    node scripts/test_web_smtp.cjs web/app.js
    node scripts/test_web_views.cjs web/index.html web/app.js
done
python3 -m py_compile scripts/*.py
python3 -m py_compile scripts/deployment/*.py scripts/tests/*.py
# Deployment tests exercise distributable artifacts. Linux debug binaries can
# exceed the signed-bundle size limit even though the release binary is small.
if [ -z "${RELAY_TEST_BINARY:-}" ]; then
    cargo build --locked --release --bin relay
    RELAY_TEST_BINARY="${CARGO_TARGET_DIR:-target}/release/relay"
    export RELAY_TEST_BINARY
fi
python3 -m unittest discover -s scripts/tests -p 'test_*.py' -v
