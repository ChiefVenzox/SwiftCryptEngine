#!/bin/bash
# Compile a real Objective-C caller against the generated Swift header.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
deploy="${MACOSX_DEPLOYMENT_TARGET:-$(sw_vers -productVersion)}"
triple="arm64-apple-macosx${deploy}"
header_dir="$root/.build/objc-header"
mkdir -p "$header_dir"
cd "$root"
swift build --triple "$triple" --target SwiftCryptEngine
header=""
while IFS= read -r candidate; do
    if grep -q 'SCECrypto' "$candidate"; then
        header="$candidate"
        break
    fi
done < <(find "$root/.build" -path '*SwiftCryptEngine-t.build/Objects-normal/arm64/SwiftCryptEngine-Swift.h' -print)
if [[ -z "$header" ]]; then
    echo "SwiftCryptEngine Objective-C header was not generated." >&2
    exit 1
fi
cp "$header" "$header_dir/SwiftCryptEngine-Swift.h"
bin="$(swift build --triple "$triple" --show-bin-path)"
sdk="$(xcrun --sdk macosx --show-sdk-path)"
toolchain="$(dirname "$(dirname "$(xcrun -f swiftc)")")"
xcrun clang -fobjc-arc -fmodules -isysroot "$sdk" \
    -mmacosx-version-min="$deploy" \
    -I "$header_dir" \
    "$here/main.m" \
    -L "$bin" -lSwiftCryptEngine \
    -L "$toolchain/usr/lib/swift/macosx" \
    -framework Foundation \
    -Wl,-rpath,"$toolchain/usr/lib/swift/macosx" \
    -o "$header_dir/objc-smoke"
"$header_dir/objc-smoke"
