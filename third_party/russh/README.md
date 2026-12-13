# russh 0.65.1 in Relay

Cargo uses the unpacked `russh-0.65.1/` via the workspace `[patch.crates-io]`. The archive beside it is the unmodified [crates.io package](https://static.crates.io/crates/russh/russh-0.65.1.crate), SHA-256 `94be3d86c71b9ed220a675c405e35c7a02565a009bf8da2e9cc13a700320a5c5`. The package declares Apache-2.0 but omits the license file. `LICENSE.txt` is from [the upstream commit named by `.cargo_vcs_info.json`](https://github.com/warp-tech/russh/blob/b33092aad1e51c66258a12e8b83fc473a68d9d34/LICENSE.txt).

`window.patch` changes only when `src/session.rs` sends `SSH_MSG_CHANNEL_WINDOW_ADJUST`. Upstream waits for consumption of more than half the window. On a long link the sender then runs out of credit waiting for the adjustment. Relay returns credit after consumption of more than one eighth. This trades more small control packets for fewer stalls. The adjustment still returns exactly the consumed bytes, up to the same target. The method is shared by the library's client and server. It does not change the peer's receive window, packet size, queues, authentication or ciphers.

## Upgrade or reproduce

1. Check upstream for an equivalent fix first. If still needed, pin the new exact dependency and obtain the corresponding `.crate` and its registry checksum before applying the Cargo override. Compare its SHA-256 with the registry checksum. Fetch `LICENSE.txt` at the commit recorded in the archive and review license changes.
2. In this directory, extract the archive into a fresh directory and apply the patch. For this version:

```sh
tar -xzf russh-0.65.1.crate
patch --batch --fuzz=0 -d russh-0.65.1 -p1 < window.patch
```

3. If the implementation has moved, reapply just the timing change and modification notice. Generate `window.patch` with `diff -u --label a/src/session.rs --label b/src/session.rs ORIGINAL/src/session.rs MODIFIED/src/session.rs` against a clean extraction. Keep every other file unchanged. Never use a Cargo cache directory as the source tree: Cargo adds files there.
4. Update the root patch path, this document, the hashes and paths in `tools/hardening/check-russh.sh`, and the notice in `docs/THIRD_PARTY_NOTICES.md`. From the repository root run `cargo update -p russh --offline`, review the lockfile and check `cargo tree --locked --offline -i russh` points here. Regenerate `docs/THIRD_PARTY.md` with `scripts/generate_sbom.py`.
5. Run [the hardening checks](../../tools/hardening/README.md), including the long transfers against an unmodified build. `scripts/verify.sh` verifies the archive, license and patch hashes and compares the entire tree to a freshly patched extraction.
