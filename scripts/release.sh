#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Build release archives and SHA256SUMS into dist/.
#   scripts/release.sh v0.1.0
# Builds are reproducible: same source and Go version give the same bytes
# (static, -trimpath, no build id, fixed archive timestamps and owners).
# Signing happens in .github/workflows/release.yml (Sigstore, keyless).
set -eu
VERSION=${1:?usage: scripts/release.sh vX.Y.Z}
case $VERSION in v[0-9]*) ;; *) echo "version must look like v1.2.3" >&2; exit 1 ;; esac
cd "$(dirname "$0")/.."
OUT=dist
rm -rf "$OUT"; mkdir -p "$OUT"
# Archive timestamps come from the last commit, or a fixed date outside git.
EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 1767225600)}
STAMP=$(date -u -d "@$EPOCH" +%Y%m%d%H%M.%S 2>/dev/null || date -u -r "$EPOCH" +%Y%m%d%H%M.%S)

TARGETS=${TARGETS:-"linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64"}
case $TARGETS in *windows*) command -v zip >/dev/null || { echo "zip is needed for Windows archives" >&2; exit 1; } ;; esac
for target in $TARGETS; do
  os=${target%/*}; arch=${target#*/}
  name=hookward_${VERSION#v}_${os}_${arch}
  dir=$OUT/$name; mkdir -p "$dir"
  exe=hookward; [ "$os" = windows ] && exe=hookward.exe
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -buildid= -X main.Version=$VERSION" -o "$dir/$exe" ./cmd/hookward
  for f in README.md LICENSE NOTICE THIRD_PARTY_NOTICES.md; do [ -f "$f" ] && cp "$f" "$dir/"; done
  chmod -R u+rwX,go+rX,go-w "$dir"
  find "$dir" -exec touch -t "$STAMP" {} +
  if [ "$os" = windows ]; then
    (cd "$OUT" && find "$name" | LC_ALL=C sort | zip -qX "$name.zip" -@)
  else
    tar -C "$OUT" --sort=name --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' --mtime="@$EPOCH" \
      -cf - "$name" | gzip -n > "$OUT/$name.tar.gz"
  fi
  rm -rf "$dir"
done
(cd "$OUT" && sha256sum hookward_* > SHA256SUMS)
cat "$OUT/SHA256SUMS"
