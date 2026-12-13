#!/bin/sh
set -eu
base=$(mktemp -d "${TMPDIR:-/tmp}/relay-mutations.XXXXXX")
echo "Mutation logs and copies: $base"
for n in tcp upstream socks ss canonical; do
    dir=$base/mut-$n
    mkdir -p "$dir/third_party"
    cp -r third_party/russh third_party/smoltcp third_party/boringtun "$dir/third_party/"
    cp -r Cargo.toml Cargo.lock crates web clippy.toml "$dir/"
    src=$dir/crates/relay-platform/src
    suite=connections
    case $n in
        tcp) sed -i '/^        if let shadowsocks::Destination::Ip(raw) = destination$/,+4d' "$src/engine.rs";;
        upstream) sed -i '/^    if let shadowsocks::Destination::Ip(raw) = destination$/,+4d' "$src/engine.rs"; suite=egress_proxy;;
        socks) sed -i 's/written \&\& server.permits(address.ip())/server.permits(address.ip())/' "$src/engine.rs";;
        ss) sed -i '/shadowsocks::Destination::Ip(address) if !server.permits(address.ip())/,+2d' "$src/engine.rs";;
        canonical) sed -i '/^pub fn never_a_destination(/,+1s/crate::model::canonical_ip(ip)/ip/; /^pub fn admits(/,+1{ /let ip = crate::model::canonical_ip(ip);/d; }' "$src/shadowsocks.rs";;
    esac
    diff -ur crates/relay-platform/src "$src" >"$dir/delta" || test $? -eq 1
    rc=0
    cargo test --offline --locked --jobs 8 --target-dir "$base/mut-target" --manifest-path "$dir/Cargo.toml" --test "$suite" q6_ -- --test-threads=1 >"$dir/log" 2>&1 || rc=$?
    echo "$n $rc"
    test "$rc" -ne 0 && grep '^test q6_.*FAILED' "$dir/log" || { tail -8 "$dir/log"; exit 1; }
done
