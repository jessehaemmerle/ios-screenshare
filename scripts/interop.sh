#!/usr/bin/env bash
# Cross-language interop: Go viewer + Go relay against the Swift iPhone code.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
"$root/scripts/swift-test-linux.sh" >/dev/null 2>&1 || true # warm the build volume
docker run --rm --network host -v "$root:/src" -v screenbridge-swift-build:/src/ios/ScreenBridgeKit/.build \
  -w /src/ios/ScreenBridgeKit swift:6.0-noble swift build --product sbphone
export SB_SWIFT_PHONE="docker run --rm --network host -v /tmp:/tmp -v screenbridge-swift-build:/build swift:6.0-noble /build/debug/sbphone"
cd "$root" && go test -tags interop -count=1 -run TestInteropWithSwiftPhone -v ./internal/viewer
