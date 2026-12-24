#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${DIST_DIR:-${ROOT_DIR}/dist}"
VERSION="${VERSION:-dev}"
# Strip optional submodule tag prefix (e.g. cmd/fastcert/v0.1.0 -> v0.1.0)
CLEAN_VERSION="${VERSION#cmd/fastcert/}"
ARCHIVE_VERSION="${CLEAN_VERSION#v}"

PLATFORMS="${PLATFORMS:-linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64}"
VARIANTS="${VARIANTS:-full lite}"
GOPROXY_VAL="${GOPROXY:-direct}"
GOPRIVATE_VAL="${GOPRIVATE:-github.com/fastabc/*}"
GO="${GO:-go}"

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

STAGE_ROOT="$(mktemp -d)"
trap 'rm -rf "$STAGE_ROOT"' EXIT

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}

echo "Building FastCert CLI release artifacts (version=${CLEAN_VERSION})..."

for variant in $VARIANTS; do
  case "$variant" in
    full)
      prefix="fastcert"
      build_tags=()
      ;;
    lite)
      prefix="fastcert-lite"
      build_tags=(-tags fastcert_lite)
      ;;
    *)
      echo "ERROR: unsupported variant '$variant' (expected full or lite)" >&2
      exit 1
      ;;
  esac

  for platform in $PLATFORMS; do
    goos="${platform%/*}"
    goarch="${platform#*/}"
    bin_name="fastcert"
    if [ "$goos" = "windows" ]; then
      bin_name="fastcert.exe"
    fi

    archive_base="${prefix}_${ARCHIVE_VERSION}_${goos}_${goarch}"
    stage_dir="${STAGE_ROOT}/${archive_base}"
    mkdir -p "$stage_dir"

    echo "  -> ${archive_base} (${variant}, ${goos}/${goarch})"
    (
      cd "${ROOT_DIR}/cmd/fastcert"
      CGO_ENABLED=0 \
      GOOS="$goos" \
      GOARCH="$goarch" \
      GOWORK=off \
      GOPROXY="$GOPROXY_VAL" \
      GOPRIVATE="$GOPRIVATE_VAL" \
      "$GO" build \
        -trimpath \
        "${build_tags[@]}" \
        -ldflags="-s -w -X main.version=${CLEAN_VERSION}" \
        -o "${stage_dir}/${bin_name}" \
        .
    )

    cp "${ROOT_DIR}/LICENSE" "${stage_dir}/LICENSE"
    cp "${ROOT_DIR}/cmd/fastcert/README.md" "${stage_dir}/README.md"
    cp "${ROOT_DIR}/cmd/fastcert/README.zh.md" "${stage_dir}/README.zh.md"

    if [ "$goos" = "windows" ]; then
      (
        cd "$STAGE_ROOT"
        zip -q -r "${DIST_DIR}/${archive_base}.zip" "${archive_base}"
      )
    else
      tar -C "$STAGE_ROOT" -czf "${DIST_DIR}/${archive_base}.tar.gz" "${archive_base}"
    fi
  done
done

(
  cd "$DIST_DIR"
  files=()
  for f in *.tar.gz *.zip; do
    [ -e "$f" ] && files+=("$f")
  done
  if [ "${#files[@]}" -eq 0 ]; then
    echo "ERROR: no release archives produced" >&2
    exit 1
  fi
  LC_ALL=C sha256_file "${files[@]}" | sort -k2 > SHA256SUMS
)

echo "Release artifacts written to ${DIST_DIR}:"
ls -lh "${DIST_DIR}"
