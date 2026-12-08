#!/bin/sh
# Builds guard-node for every platform, lists the sha256 sums and (with a key) signs the list in minisign's format.
#   sh scripts/build.sh OUT_DIR [SIGNING_KEY_FILE]
# Reproducible: CGO off, -trimpath, no VCS stamp, empty build id; the version comes from VERSION. The same source and
# Go version give byte-identical binaries, so anyone can rebuild a release and compare with its SHA256SUMS.
set -eu
cd "$(dirname "$0")/.."
out=$1 key=${2:-}
v=$(cat VERSION)
mkdir -p "$out"
for t in linux/amd64 linux/arm64 linux/arm darwin/amd64 darwin/arm64 windows/amd64; do
  os=${t%/*} arch=${t#*/} name=${t%/*}-${t#*/} ext=
  [ "$arch" = arm ] && name=$os-armv7
  [ "$os" = windows ] && ext=.exe
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch GOARM=7 go build -trimpath -buildvcs=false \
    -ldflags "-s -w -buildid= -X main.version=$v" -o "$out/guard-node-$name$ext" .
done
(cd "$out" && sha256sum guard-node-* > SHA256SUMS && echo "# version $v" >> SHA256SUMS)
if [ -n "$key" ]; then
  go run ./cmd/guard-sign sign "$key" "$out/SHA256SUMS" "version:$v	file:SHA256SUMS"
fi
ls -l "$out"
