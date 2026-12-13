#!/bin/sh
# Verify the crate before extraction and reject any extra or altered files.
set -eu
cd "$(dirname "$0")/../../third_party/smoltcp"
sha256sum -c <<'EOF'
b6f8b28ad56c6e35524a37dd492af5d1a47e31e1a4d175cd12f89c075f01980f  smoltcp-0.14.0.crate
beb2cad88fab8447f7975564e21f9506e733e14c344836f146fa02e811216694  smoltcp-0.14.0/LICENSE-0BSD.txt
a85fda57482c12518f54fad8b3718e58b8adc1dfcc72f85630642b37aa044356  window.patch
EOF
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar -xzf smoltcp-0.14.0.crate -C "$tmp"
patch -d "$tmp/smoltcp-0.14.0" -p1 --batch --fuzz=0 < window.patch
diff --no-dereference -r "$tmp/smoltcp-0.14.0" smoltcp-0.14.0
