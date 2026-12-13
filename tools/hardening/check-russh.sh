#!/bin/sh
# Reconstruct the only permitted source tree without using Cargo's cache.
set -eu
cd "$(dirname "$0")/../../third_party/russh"
sha256sum -c <<'EOF'
94be3d86c71b9ed220a675c405e35c7a02565a009bf8da2e9cc13a700320a5c5  russh-0.65.1.crate
cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30  LICENSE.txt
22f18cc6f35cfc4a7c57b2c3908946f260211777d3d3272136002fcb6821751b  window.patch
EOF
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar -xzf russh-0.65.1.crate -C "$tmp"
patch -d "$tmp/russh-0.65.1" -p1 --batch --fuzz=0 < window.patch
diff --no-dereference -r "$tmp/russh-0.65.1" russh-0.65.1
