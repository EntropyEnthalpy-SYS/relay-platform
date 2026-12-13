# smoltcp 0.14.0 in Relay

Cargo's workspace `[patch.crates-io]` selects `smoltcp-0.14.0/`. The adjacent [original package](https://static.crates.io/crates/smoltcp/smoltcp-0.14.0.crate) has registry SHA-256 `b6f8b28ad56c6e35524a37dd492af5d1a47e31e1a4d175cd12f89c075f01980f` and records [upstream commit cbfe05f](https://github.com/smoltcp-rs/smoltcp/commit/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3). Its [0BSD license](smoltcp-0.14.0/LICENSE-0BSD.txt) is unchanged.

Relay's `window.patch` lets a listener negotiate a scale before allocating a large buffer. The receive window still depends on actual capacity. Buffer replacement preserves logical byte order across wraparound, including out-of-order TCP data. Shrinking must wait for advertised receive credit, gaps and queued data; a quiet peer may retain its receive allocation until close. The caller must budget both allocations during replacement. The patch does not set allocation policy.

`scripts/verify.sh` runs `sh tools/hardening/check-smoltcp.sh` to verify the archive, license and patch, extract a clean copy, apply the patch without fuzz and compare the whole tree. Keep the upstream lockfile even if Git ignores it. Never copy a Cargo build or cache directory into this tree.

On upgrade, check for equivalent upstream support first. Verify the new crate against the registry before changing the override. Rebase only the necessary changes, regenerate `window.patch` with `diff -u --label a/PATH --label b/PATH ORIGINAL/PATH MODIFIED/PATH` for the two files, update versions and hashes, review the license and regenerate the notices. Check `cargo tree --locked -i smoltcp`, run the normal advisory audit without exceptions and repeat the verification and isolated WireGuard tests.
