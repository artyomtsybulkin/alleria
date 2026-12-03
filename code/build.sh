#!/usr/bin/env sh
# Cross-compiles alleria into ../release as single static executables.
# usage: ./build.sh [version]
set -e
cd "$(dirname "$0")"
VERSION="${1:-0.2.0}"
OUT=../release
mkdir -p "$OUT"
for target in windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  os=${target%/*}; arch=${target#*/}
  ext=""; [ "$os" = windows ] && ext=".exe"
  name="alleria-$os-$arch$ext"
  echo "building $name"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$OUT/$name" .
done
