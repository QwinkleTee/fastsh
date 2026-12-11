#!/bin/bash
# Build a relocatable universal executable from any working directory.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd -P)
cd "$repo"
targets_dir=$(cargo metadata --no-deps --format-version 1 --locked | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
output="$targets_dir/universal-apple-darwin/release"
mkdir -p "$output"

# Keep host-specific source locations out of diagnostics embedded by rustc.
# Use Cargo's argument separator so directories containing spaces remain intact.
sep=$'\x1f'
flags=${CARGO_ENCODED_RUSTFLAGS:-}
if [[ -n ${RUSTFLAGS:-} && -z $flags ]]; then
    flags=${RUSTFLAGS// /$sep}
fi
for mapping in "$repo=fastsh" "${CARGO_HOME:-$HOME/.cargo}=cargo" "$(rustc --print sysroot)=rust" "$HOME=home"; do
    flags="${flags:+$flags$sep}--remap-path-prefix=$mapping"
done
export CARGO_ENCODED_RUSTFLAGS="$flags"
export CARGO_PROFILE_RELEASE_STRIP=none
for target in aarch64-apple-darwin x86_64-apple-darwin; do
    cargo build --locked --release --target "$target"
done
stage=$(mktemp "$output/.fastsh.XXXXXXXX")
trap 'rm -f -- "$stage"' EXIT
lipo -create "$targets_dir/aarch64-apple-darwin/release/fastsh" \
    "$targets_dir/x86_64-apple-darwin/release/fastsh" -output "$stage"
strip -S -x "$stage"
chmod 755 "$stage"
codesign --force --sign - --identifier fastsh "$stage"
codesign --verify --strict --all-architectures "$stage"
case "$(lipo -archs "$stage")" in
    'arm64 x86_64'|'x86_64 arm64') ;;
    *) echo "Expected a universal arm64 and x86_64 executable" >&2; exit 1 ;;
esac
mv -f -- "$stage" "$output/fastsh"
zip -Xjq - "$output/fastsh" "$repo/LICENSE" > "$stage"
unzip -tq "$stage"
mv -f -- "$stage" "$output/fastsh-macos-universal.zip"
echo "$output/fastsh"
