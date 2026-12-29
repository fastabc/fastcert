#!/bin/sh
set -eu

# FastCert CLI zero-compile installer
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/fastabc/fastcert/master/get.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/fastabc/fastcert/master/get.sh | sh -s -- --lite
#   curl -fsSL https://raw.githubusercontent.com/fastabc/fastcert/master/get.sh | sh -s -- --version cmd/fastcert/v0.3.7 --dir /usr/local/bin

REPO="${FASTCERT_REPO:-fastabc/fastcert}"
VARIANT="${FASTCERT_VARIANT:-full}"
VERSION="${FASTCERT_VERSION:-latest}"
INSTALL_DIR="${FASTCERT_INSTALL_DIR:-}"
BASE_URL="${FASTCERT_RELEASE_BASE_URL:-}"
NO_VERIFY="${FASTCERT_NO_VERIFY:-0}"

usage() {
  cat <<'EOF'
FastCert CLI Installer

Usage:
  get.sh [options]

Options:
  --full                Install full CLI with all 32 built-in libdns providers (default)
  --lite                Install lite CLI with 26 lightweight libdns providers (no cloud SDKs)
  --version <tag>       CLI Release tag cmd/fastcert/vX.Y.Z (default: latest)
  --dir <path>          Destination directory (default: /usr/local/bin if writable, else ~/.local/bin)
  --repo <owner/repo>   GitHub repository (default: fastabc/fastcert)
  --base-url <url>      Custom mirror base URL hosting release archives and SHA256SUMS
  --no-verify           Skip SHA-256 checksum verification (not recommended)
  -h, --help            Show this help message

Environment variables:
  FASTCERT_VARIANT, FASTCERT_VERSION, FASTCERT_INSTALL_DIR,
  FASTCERT_REPO, FASTCERT_RELEASE_BASE_URL
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --full)
      VARIANT="full"
      shift
      ;;
    --lite)
      VARIANT="lite"
      shift
      ;;
    --version)
      [ "$#" -ge 2 ] || { echo "error: --version requires a value" >&2; exit 1; }
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      shift
      ;;
    --dir)
      [ "$#" -ge 2 ] || { echo "error: --dir requires a value" >&2; exit 1; }
      INSTALL_DIR="$2"
      shift 2
      ;;
    --dir=*)
      INSTALL_DIR="${1#*=}"
      shift
      ;;
    --repo)
      [ "$#" -ge 2 ] || { echo "error: --repo requires a value" >&2; exit 1; }
      REPO="$2"
      shift 2
      ;;
    --repo=*)
      REPO="${1#*=}"
      shift
      ;;
    --base-url)
      [ "$#" -ge 2 ] || { echo "error: --base-url requires a value" >&2; exit 1; }
      BASE_URL="$2"
      shift 2
      ;;
    --base-url=*)
      BASE_URL="${1#*=}"
      shift
      ;;
    --no-verify)
      NO_VERIFY="1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1' (run with --help)" >&2
      exit 1
      ;;
  esac
done

case "$VARIANT" in
  full) PREFIX="fastcert" ;;
  lite) PREFIX="fastcert-lite" ;;
  *)
    echo "error: invalid variant '$VARIANT' (expected 'full' or 'lite')" >&2
    exit 1
    ;;
esac

detect_os() {
  raw_os="$(uname -s 2>/dev/null | tr '[:upper:]' '[:lower:]')"
  case "$raw_os" in
    linux*) echo "linux" ;;
    darwin*) echo "darwin" ;;
    msys*|mingw*|cygwin*) echo "windows" ;;
    *)
      echo "error: unsupported operating system '${raw_os}'" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  raw_arch="$(uname -m 2>/dev/null | tr '[:upper:]' '[:lower:]')"
  case "$raw_arch" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "error: unsupported CPU architecture '${raw_arch}'" >&2
      exit 1
      ;;
  esac
}

download_file() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --retry-delay 1 -o "$out" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    echo "error: either curl or wget is required" >&2
    exit 1
  fi
}

resolve_latest_tag() {
  latest_url="https://github.com/${REPO}/releases/latest"
  tag=""
  if command -v curl >/dev/null 2>&1; then
    final_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "$latest_url" 2>/dev/null || true)"
    case "$final_url" in
      */releases/tag/*)
        # GitHub can URL-encode the slash-separated nested module tag.
        tag="$(printf '%s' "${final_url##*/releases/tag/}" | sed 's/%2[Ff]/\//g')"
        ;;
    esac
  fi
  if [ -z "$tag" ]; then
    api_url="https://api.github.com/repos/${REPO}/releases/latest"
    tmp_json="${TMP_DIR}/latest.json"
    download_file "$api_url" "$tmp_json"
    tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp_json" | head -n 1)"
  fi
  if [ -z "$tag" ]; then
    echo "error: unable to resolve latest release tag for ${REPO}; pass --version <tag> explicitly" >&2
    exit 1
  fi
  printf '%s' "$tag"
}

compute_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    return 1
  fi
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
EXT="tar.gz"
BIN_NAME="fastcert"
if [ "$OS" = "windows" ]; then
  EXT="zip"
  BIN_NAME="fastcert.exe"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

if [ "$VERSION" = "latest" ] || [ -z "$VERSION" ]; then
  if [ -n "$BASE_URL" ]; then
    echo "error: --version is required when using --base-url" >&2
    exit 1
  fi
  TAG="$(resolve_latest_tag)"
else
  TAG="$VERSION"
fi

# CLI Releases use nested module tags; root vX.Y.Z tags are SDK-only and carry no archives.
case "$TAG" in
  cmd/fastcert/v[0-9]*) ;;
  *)
    echo "error: unsupported release tag '${TAG}'; use cmd/fastcert/vX.Y.Z" >&2
    exit 1
    ;;
esac
ARCHIVE_VER="${TAG#cmd/fastcert/v}"
ARCHIVE_BASE="${PREFIX}_${ARCHIVE_VER}_${OS}_${ARCH}"
ARCHIVE_FILE="${ARCHIVE_BASE}.${EXT}"

if [ -n "$BASE_URL" ]; then
  DOWNLOAD_BASE="${BASE_URL%/}"
else
  DOWNLOAD_BASE="https://github.com/${REPO}/releases/download/${TAG}"
fi

ARCHIVE_URL="${DOWNLOAD_BASE}/${ARCHIVE_FILE}"
CHECKSUM_URL="${DOWNLOAD_BASE}/SHA256SUMS"

echo "Downloading ${ARCHIVE_FILE} (${TAG})..."
download_file "$ARCHIVE_URL" "${TMP_DIR}/${ARCHIVE_FILE}"

if [ "$NO_VERIFY" != "1" ]; then
  download_file "$CHECKSUM_URL" "${TMP_DIR}/SHA256SUMS"
  expected="$(awk -v f="$ARCHIVE_FILE" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
  if [ -z "$expected" ]; then
    echo "error: checksum for ${ARCHIVE_FILE} not found in SHA256SUMS" >&2
    exit 1
  fi
  actual="$(compute_sha256 "${TMP_DIR}/${ARCHIVE_FILE}")" || {
    echo "error: sha256sum or shasum is required to verify download (or pass --no-verify)" >&2
    exit 1
  }
  if [ "$actual" != "$expected" ]; then
    echo "error: SHA-256 mismatch for ${ARCHIVE_FILE}" >&2
    echo "  expected: ${expected}" >&2
    echo "  actual:   ${actual}" >&2
    exit 1
  fi
  echo "Verified SHA-256 checksum."
fi

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
if [ "$EXT" = "zip" ]; then
  if command -v unzip >/dev/null 2>&1; then
    unzip -q "${TMP_DIR}/${ARCHIVE_FILE}" -d "$EXTRACT_DIR"
  else
    echo "error: unzip is required to extract ${ARCHIVE_FILE}" >&2
    exit 1
  fi
else
  tar -xzf "${TMP_DIR}/${ARCHIVE_FILE}" -C "$EXTRACT_DIR"
fi

SRC_BIN="${EXTRACT_DIR}/${ARCHIVE_BASE}/${BIN_NAME}"
if [ ! -f "$SRC_BIN" ]; then
  echo "error: binary '${BIN_NAME}' not found in archive ${ARCHIVE_FILE}" >&2
  exit 1
fi

if [ -z "$INSTALL_DIR" ]; then
  if [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

mkdir -p "$INSTALL_DIR"
DEST="${INSTALL_DIR}/${BIN_NAME}"
STAGE_DEST="${INSTALL_DIR}/.${BIN_NAME}.tmp.$$"
cp "$SRC_BIN" "$STAGE_DEST"
chmod 0755 "$STAGE_DEST"
mv -f "$STAGE_DEST" "$DEST"

echo "Installed fastcert to ${DEST}"
"$DEST" version || true

case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Note: ${INSTALL_DIR} is not currently in your PATH."
    echo "Add it to your shell profile:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
