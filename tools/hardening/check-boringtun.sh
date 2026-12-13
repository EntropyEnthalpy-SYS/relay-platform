#!/bin/sh
set -eu
cd "$(dirname "$0")/../../third_party/boringtun"
sha256sum -c <<'EOF'
15dd6a8a89cbe8997f37ca0cf035e6ea4d64cd2ecea4aed83ffb9f99f7126939  boringtun-0.7.1.crate
09faa1016863abaac6ef51919cd226e8341db133b5761be715923c04caa31b61  types.patch
EOF
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar -xzf boringtun-0.7.1.crate -C "$tmp"
patch -d "$tmp/boringtun-0.7.1" -p1 --batch --fuzz=0 < types.patch
diff --no-dereference -r "$tmp/boringtun-0.7.1" boringtun-0.7.1
