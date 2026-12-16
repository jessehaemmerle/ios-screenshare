#!/usr/bin/env bash
# Runs the ScreenBridgeKit tests on Linux in the official Swift image.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
proxy_args=()
for v in HTTPS_PROXY HTTP_PROXY https_proxy http_proxy NO_PROXY no_proxy; do
  [[ -n "${!v:-}" ]] && proxy_args+=(-e "$v")
done
ca_args=()
[[ -f /root/.ccr/ca-bundle.crt ]] && ca_args+=(-v /root/.ccr/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro)
exec docker run --rm --network host "${proxy_args[@]}" "${ca_args[@]}" \
  -v "$root:/src" -v screenbridge-swift-build:/src/ios/ScreenBridgeKit/.build \
  -w /src/ios/ScreenBridgeKit swift:6.0-noble swift test "$@"
