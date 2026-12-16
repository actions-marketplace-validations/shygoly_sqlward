#!/usr/bin/env bash
set -euo pipefail

# Run the public contracts with the JS entry point, worker and WASM from the tarball.
root=$(cd "$(dirname "$0")/.." && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
package="$stage/packages/wasm"
mkdir -p "$package/test"
tar -xzf "$1" -C "$package" --strip-components=1
test -s "$package/wasm/sqlward_wasm.wasm"
cp "$root"/packages/wasm/test/*.test.js "$package/test/"
ln -s "$root/examples" "$stage/examples"
ln -s "$root/native" "$stage/native"
if [[ -d "$root/packages/sqlward" ]]; then ln -s "$root/packages/sqlward" "$stage/packages/sqlward"; fi
if [[ -d "$root/benchmarks" ]]; then ln -s "$root/benchmarks" "$stage/benchmarks"; fi
if [[ -n "${2:-}" ]]; then
  version=$(node -p 'require(process.argv[1]).version' "$package/package.json")
  if [[ "$2" != "v$version" ]]; then
    echo "Release tag $2 does not match packed version $version" >&2
    exit 1
  fi
fi
SQLWARD_WASM_PATH="$package/wasm/sqlward_wasm.wasm" node --test "$package"/test/*.test.js
