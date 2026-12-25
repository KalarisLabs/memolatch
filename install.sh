#!/bin/sh
# MemoLatch POSIX installer for macOS and Linux
# Verifies SHA-256 checksums against SHA256SUMS.txt before installing.
set -eu

REPO="${MEMOLATCH_REPO:-KalarisLabs/memolatch}"
VERSION="${MEMOLATCH_VERSION:-latest}"
INSTALL_DIR="${MEMOLATCH_INSTALL_DIR:-$HOME/.local/bin}"

say() {
  printf '%s\n' "$*"
}

err() {
  printf 'memolatch install error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || err "required command '$1' not found in PATH"
}

validate_repo() {
  if ! printf '%s' "$1" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then
    err "invalid MEMOLATCH_REPO '$1' (expected 'owner/repo')"
  fi
}

validate_version() {
  case "$1" in
    latest) return 0 ;;
    v[0-9]*)
      if printf '%s' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$'; then
        return 0
      fi
      ;;
  esac
  err "invalid MEMOLATCH_VERSION '$1' (expected 'latest' or semver tag like 'v0.1.0')"
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) printf '%s' "x86_64-unknown-linux-musl" ;;
        aarch64|arm64) printf '%s' "aarch64-unknown-linux-musl" ;;
        *) err "unsupported Linux architecture: $arch" ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64|amd64) printf '%s' "x86_64-apple-darwin" ;;
        arm64|aarch64) printf '%s' "aarch64-apple-darwin" ;;
        *) err "unsupported macOS architecture: $arch" ;;
      esac
      ;;
    *)
      err "unsupported OS '$os' (on Windows, use install.ps1 in PowerShell)"
      ;;
  esac
}

download_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only --secure-protocol=TLSv1_2 -O "$dest" "$url"
  else
    err "either 'curl' or 'wget' is required to download MemoLatch"
  fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    err "either 'sha256sum' or 'shasum' is required to verify release integrity"
  fi
}

main() {
  validate_repo "$REPO"
  validate_version "$VERSION"
  need_cmd uname
  need_cmd tar
  need_cmd mktemp
  need_cmd awk

  target="$(detect_target)"
  archive="memolatch-${target}.tar.gz"

  if [ "$VERSION" = "latest" ]; then
    base_url="https://github.com/${REPO}/releases/latest/download"
  else
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  tmp_dir="$(mktemp -d)"
  tmp_dest=""
  cleanup() {
    rm -rf "$tmp_dir"
    if [ -n "$tmp_dest" ] && [ -e "$tmp_dest" ]; then
      rm -f "$tmp_dest"
    fi
  }
  trap cleanup EXIT INT TERM

  tmp_archive="${tmp_dir}/${archive}"

  say "Downloading MemoLatch (${target}, ${VERSION})..."
  if ! download_file "${base_url}/${archive}" "$tmp_archive"; then
    err "failed to download ${base_url}/${archive}. If no binary release exists yet, build from source with: cargo install --git https://github.com/${REPO} --locked memolatch-cli"
  fi

  if ! download_file "${base_url}/SHA256SUMS.txt" "${tmp_dir}/SHA256SUMS.txt"; then
    err "failed to download ${base_url}/SHA256SUMS.txt — refusing to install unverified binary"
  fi

  expected_hash="$(awk -v file="$archive" '
    {
      name = $2
      sub(/^\*/, "", name)
      sub(/^\.\//, "", name)
      if (name == file) {
        print tolower($1)
        exit
      }
    }
  ' "${tmp_dir}/SHA256SUMS.txt")"

  if [ -z "$expected_hash" ]; then
    err "checksum entry for '${archive}' not found in SHA256SUMS.txt"
  fi

  actual_hash="$(sha256_file "$tmp_archive" | tr '[:upper:]' '[:lower:]')"
  if [ "$actual_hash" != "$expected_hash" ]; then
    err "SHA-256 mismatch for ${archive}: expected ${expected_hash}, got ${actual_hash}"
  fi
  say "Verified SHA-256 checksum (${actual_hash})."

  tar_list="${tmp_dir}/tar_list.txt"
  tar -tzf "$tmp_archive" > "$tar_list"

  bin_entry=""
  while IFS= read -r entry; do
    [ -z "$entry" ] && continue
    case "$entry" in
      /*|-*|*..*)
        err "refusing to extract archive with unsafe path entry: ${entry}"
        ;;
    esac
    norm="${entry#./}"
    case "$norm" in
      memolatch|*/memolatch)
        case "$norm" in
          */*/*) ;;
          *)
            if [ -z "$bin_entry" ]; then
              bin_entry="$entry"
            fi
            ;;
        esac
        ;;
    esac
  done < "$tar_list"

  if [ -z "$bin_entry" ]; then
    err "archive did not contain a 'memolatch' binary"
  fi

  extract_dir="${tmp_dir}/extract"
  mkdir -p "$extract_dir"
  tar -xzf "$tmp_archive" -C "$extract_dir" -- "$bin_entry"

  bin_src="${extract_dir}/${bin_entry#./}"
  if [ -L "$bin_src" ]; then
    err "refusing to install symlinked 'memolatch' binary from archive"
  fi
  if [ ! -f "$bin_src" ]; then
    err "extracted archive did not contain a regular 'memolatch' binary"
  fi

  mkdir -p "$INSTALL_DIR"
  dest="${INSTALL_DIR}/memolatch"
  tmp_dest="$(mktemp "${INSTALL_DIR}/.memolatch.tmp.XXXXXX")"
  cp "$bin_src" "$tmp_dest"
  chmod 0755 "$tmp_dest"
  mv -f "$tmp_dest" "$dest"
  tmp_dest=""

  say "Installed MemoLatch to ${dest}"
  "$dest" --version

  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      say ""
      say "NOTE: ${INSTALL_DIR} is not currently in your PATH."
      say "Add it to your shell profile (~/.zshrc or ~/.bashrc):"
      say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac

  say ""
  say "Next step: run 'memolatch init' to create ~/.memolatch and connect your coding agents."
}

main "$@"
