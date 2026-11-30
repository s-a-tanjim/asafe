#!/bin/sh
# Installs asafe into ~/.local/bin (override with ASAFE_INSTALL_DIR).
# Downloads the latest release binary, or builds with cargo when none fits.
set -eu

repo=s-a-tanjim/asafe
dir=${ASAFE_INSTALL_DIR:-$HOME/.local/bin}

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) asset=asafe-linux-x86_64 ;;
    Darwin-arm64) asset=asafe-macos-arm64 ;;
    *) asset= ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if [ -n "$asset" ] &&
    curl -fsSL "https://github.com/$repo/releases/latest/download/$asset.tar.gz" -o "$tmp/asafe.tar.gz" 2>/dev/null &&
    tar -xzf "$tmp/asafe.tar.gz" -C "$tmp" asafe; then
    bin=$tmp/asafe
elif command -v cargo >/dev/null 2>&1; then
    echo "No release binary for this platform, building with cargo..." >&2
    cargo install --locked --git "https://github.com/$repo" --root "$tmp/cargo"
    bin=$tmp/cargo/bin/asafe
else
    echo "asafe: no release binary for this platform and cargo is not installed" >&2
    exit 1
fi

mkdir -p "$dir"
install -m 755 "$bin" "$dir/asafe"
rules=$HOME/.asafe/rules.json
if [ ! -f "$rules" ]; then
    "$dir/asafe" init
fi
echo "Installed $dir/asafe"
echo "Global rules file: $rules"
case ":$PATH:" in
    *":$dir:"*) ;;
    *) echo "Add $dir to your PATH." ;;
esac
echo "For automatic checks across projects, add the hook to your agent's user settings (see README)."
