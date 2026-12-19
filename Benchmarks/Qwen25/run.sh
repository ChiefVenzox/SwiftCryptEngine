#!/bin/bash
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
python="${PYTHON:-python3}"
if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    exec "$python" "$here/benchmark.py" --help
fi
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
    echo "Qwen2.5 Metal measurements require a native Apple silicon macOS terminal." >&2
    exit 2
fi
"$python" -c 'import platform,sys
if platform.machine() != "arm64" or sys.version_info < (3,11):
    sys.exit("Set PYTHON to a native arm64 Python 3.11+ executable.")'
venv="$root/.build/qwen25-venv"
if [[ ! -x "$venv/bin/python" ]]; then
    "$python" -m venv "$venv"
fi
"$venv/bin/python" -m pip install --disable-pip-version-check -q -r "$here/requirements.txt"
derived="$root/.build/metal"
# The package still declares macOS 14, but the macOS 27 SDK makes Span
# iteration available only at a 27.0 deployment target. Default to the host
# OS when it is newer so MetalRunner can compile on current Xcode.
deploy="${MACOSX_DEPLOYMENT_TARGET:-$(sw_vers -productVersion)}"
(cd "$root/Examples/MetalRunner" && xcodebuild -quiet -scheme MetalRunner \
    -configuration Release -destination 'platform=macOS,arch=arm64' \
    -derivedDataPath "$derived" MACOSX_DEPLOYMENT_TARGET="$deploy" build)
exec "$venv/bin/python" "$here/benchmark.py" "$@"
