#!/bin/bash
set -euo pipefail

if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
    echo "Run this check from a native Apple silicon macOS terminal." >&2
    exit 2
fi
cd "$(dirname "$0")"
root="$(cd ../.. && pwd)"
derived="$root/.build/metal"
xcodebuild -scheme MetalRunner -configuration Release \
    -destination 'platform=macOS,arch=arm64' -derivedDataPath "$derived" build
runner="$derived/Build/Products/Release/MetalRunner"
model="$root/Tests/Fixtures/TinyQwen"
actual="$(printf 'Apple\n' | "$runner" "$model")"
if [[ "$actual" != " Silicon üzerinde MLX ile token üretimi." ]]; then
    printf 'Unexpected Metal continuation: %s\n' "$actual" >&2
    exit 1
fi
printf 'Apple%s\n' "$actual"
printf 'Apple\n' | "$runner" "$model" --compare
printf 'Apple\n' | "$runner" "$model" --cpu --compare
