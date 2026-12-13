#!/bin/sh
# Run from the repository root. All network changes are confined to a fresh namespace.
set -eu
export CARGO_NET_OFFLINE=true
cargo test --locked --release --lib --no-run
unshare -Urn sh -ec '
    ip link set lo mtu 1500 up
    for run in 1 2 3; do
        case $run in
            1) order="bare cubic reno bbr";;
            2) order="bbr reno cubic bare";;
            3) order="reno bare bbr cubic";;
        esac
        for delay in 5 25 50; do
            for loss in 0 1; do
                for algo in $order; do
                    tc qdisc replace dev lo root netem limit 10000 delay ${delay}ms loss ${loss}% seed $((1109+run))
                    echo "sample $run rtt_ms $((delay*2)) loss_pct $loss cc $algo"
                    RELAY_BENCH_CC=$algo cargo test --quiet --locked --release --lib udp_congestion_sample -- --ignored --nocapture
                done
            done
        done
    done
'
