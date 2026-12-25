#!/usr/bin/env sh
set -eu

REPO="KalarisLabs/memolatch"
INSTALL_DIR="${MEMOLATCH_BIN_DIR:-$HOME/.local/bin}"

echo "Installing MemoLatch (local, zero-LLM agent memory)..."

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  arm64|aarch64) ARCH="aarch64" ;;
  *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

mkdir -p "$INSTALL_DIR"
TARGET_BIN="$INSTALL_DIR/memolatch"

# Try prebuilt release binary first; fall back to local cargo install if no release exists yet.
ASSET="memolatch-${OS}-${ARCH}.tar.gz"
DOWNLOAD_URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"

if command -v curl >/dev/null 2>&1 && curl -fsSL --head "$DOWNLOAD_URL" >/dev/null 2>&1; then
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  curl -fsSL "$DOWNLOAD_URL" -o "$TMP_DIR/$ASSET"
  tar -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR"
  install -m 755 "$TMP_DIR/memolatch" "$TARGET_BIN"
elif command -v cargo >/dev/null 2>&1; then
  echo "No prebuilt release found for ${OS}-${ARCH}; building native binary via cargo..."
  cargo install --git "https://github.com/${REPO}.git" --locked --root "${HOME}/.local"
else
  echo "Error: No prebuilt binary available yet and Rust/cargo is not installed."
  echo "Install Rust (https://rustup.rs) and re-run, or download a release from https://github.com/${REPO}/releases"
  exit 1
fi

export PATH="$INSTALL_DIR:$HOME/.cargo/bin:$PATH"

# Zero-ceremony global setup: auto-bootstrap ~/.memolatch, install universal SKILL.md, wire detected harnesses.
memolatch connect all
memolatch doctor

echo ""
echo "Done! Ensure $INSTALL_DIR is on your PATH."
