# BoringTun 0.7.1

The original crates.io archive (SHA-256 `15dd6a8a89cbe8997f37ca0cf035e6ea4d64cd2ecea4aed83ffb9f99f7126939`) records its upstream commit in `.cargo_vcs_info.json`. The [BSD-3-Clause notice](../../docs/THIRD_PARTY.md#boringtun-071) applies. No new dependencies.

`types.patch` selects four fixed on-wire message types per tunnel. It classifies without changing the input, writes handshake types before both MACs, and covers cookies, data, keepalives and retries. It does not change the Noise transcript, replay checks, cookie algorithm or rate limit. Padding is outside the authenticated WireGuard frame and handled by Relay.

`scripts/verify.sh` checks both hashes, reconstructs the package and compares all files. On upgrade, check upstream support first, rebase the patch, verify the original archive against the registry and regenerate the hashes. Recheck licenses, audit without exemptions and run both client tests before release.
