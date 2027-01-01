#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Uirapia standalone binary installer (Linux & macOS, x86_64 & ARM64).
# Downloads the official GitHub Release archive, verifies SHA256SUMS.txt,
# honors standard POSIX PREFIX and DESTDIR staging conventions, and installs
# or uninstalls `uirapia` without requiring Rust or Docker.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/fike/uirapia/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/fike/uirapia/main/install.sh | sh -s -- --version v0.4.0 --dir /usr/local/bin
#   sh install.sh --uninstall

set -eu

REPO="${UIRAPIA_REPO:-fike/uirapia}"
VERSION="${UIRAPIA_VERSION:-latest}"
PREFIX="${PREFIX:-$HOME/.local}"
INSTALL_DIR="${UIRAPIA_INSTALL_DIR:-${PREFIX%/}/bin}"
UNINSTALL=0

usage() {
  cat <<'EOF'
Usage: install.sh [--version <vX.Y.Z|latest>] [--dir <install-dir>] [--uninstall]

Options:
  -v, --version <TAG>  Release tag to install (default: latest)
  -d, --dir <DIR>      Destination binary directory (overrides PREFIX/bin)
  -u, --uninstall      Remove installed `uirapia` binary cleanly and exit
  -h, --help           Show this help message

Environment variables:
  PREFIX               Base install prefix (default: $HOME/.local; uses $PREFIX/bin)
  DESTDIR              Optional staging root prepended during installation/removal
  UIRAPIA_VERSION      Release tag to install (default: latest)
  UIRAPIA_INSTALL_DIR  Explicit binary destination directory (overrides PREFIX/bin)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -v|--version)
      [ "$#" -ge 2 ] || { echo "error: --version requires a value" >&2; exit 2; }
      VERSION="$2"
      shift 2
      ;;
    -d|--dir)
      [ "$#" -ge 2 ] || { echo "error: --dir requires a value" >&2; exit 2; }
      INSTALL_DIR="$2"
      shift 2
      ;;
    -u|--uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! printf '%s\n' "$REPO" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
  echo "error: invalid UIRAPIA_REPO '$REPO' (expected owner/repo)" >&2
  exit 2
fi
case "$REPO" in
  ./*|../*|*/.|*/..)
    echo "error: invalid UIRAPIA_REPO '$REPO' (expected owner/repo)" >&2
    exit 2
    ;;
esac

if [ -n "${DESTDIR:-}" ]; then
  TARGET_BIN_DIR="${DESTDIR%/}/${INSTALL_DIR#/}"
else
  TARGET_BIN_DIR="$INSTALL_DIR"
fi

if [ "$UNINSTALL" -eq 1 ]; then
  TARGET_BIN="${TARGET_BIN_DIR}/uirapia"
  if [ -e "$TARGET_BIN" ] || [ -L "$TARGET_BIN" ]; then
    rm -f "$TARGET_BIN"
    echo "==> Uninstalled ${TARGET_BIN}"
  else
    echo "Note: uirapia binary not found at ${TARGET_BIN}" >&2
  fi
  exit 0
fi

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command '$1' not found in PATH" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar
need_cmd uname
need_cmd mktemp

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  Linux)
    OS_TRIPLE="unknown-linux-gnu"
    ;;
  Darwin)
    OS_TRIPLE="apple-darwin"
    ;;
  *)
    echo "error: unsupported OS '$OS_RAW' (use pre-built .zip on Windows or 'cargo install uirapia')" >&2
    exit 1
    ;;
esac

case "$ARCH_RAW" in
  x86_64|amd64)
    ARCH_TRIPLE="x86_64"
    ;;
  aarch64|arm64)
    ARCH_TRIPLE="aarch64"
    ;;
  *)
    echo "error: unsupported CPU architecture '$ARCH_RAW'" >&2
    exit 1
    ;;
esac

TARGET="${ARCH_TRIPLE}-${OS_TRIPLE}"

if [ "$VERSION" = "latest" ]; then
  EFFECTIVE_URL="$(curl --proto '=https' --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  VERSION="${EFFECTIVE_URL##*/}"
else
  case "$VERSION" in
    v*) ;;
    *) VERSION="v${VERSION}" ;;
  esac
fi

if ! printf '%s\n' "$VERSION" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?$'; then
  echo "error: invalid release tag '$VERSION' (expected strict SemVer vMAJOR.MINOR.PATCH[-PRERELEASE])" >&2
  exit 2
fi

STAGE_NAME="uirapia-${VERSION}-${TARGET}"
ARCHIVE="${STAGE_NAME}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

TMP_DIR="$(mktemp -d)"
STAGED_BIN=""
cleanup() {
  rm -rf "$TMP_DIR"
  if [ -n "$STAGED_BIN" ]; then
    rm -f "$STAGED_BIN"
  fi
}
trap cleanup EXIT INT TERM

echo "==> Downloading ${ARCHIVE} (${TARGET})..."
curl --proto '=https' --tlsv1.2 -fL --retry 3 -o "${TMP_DIR}/${ARCHIVE}" "${BASE_URL}/${ARCHIVE}"
EXPECTED_SHA=""
if curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "${TMP_DIR}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt" 2>/dev/null; then
  EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f || $2 == "*"f { print $1; exit }' "${TMP_DIR}/SHA256SUMS.txt")"
elif [ "$OS_RAW" != "Darwin" ]; then
  echo "error: failed downloading SHA256SUMS.txt from ${BASE_URL}/SHA256SUMS.txt" >&2
  exit 1
fi
if [ -z "$EXPECTED_SHA" ] && [ "$OS_RAW" = "Darwin" ]; then
  if curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "${TMP_DIR}/SHA256SUMS.macos.txt" "${BASE_URL}/SHA256SUMS.macos.txt" 2>/dev/null; then
    EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f || $2 == "*"f { print $1; exit }' "${TMP_DIR}/SHA256SUMS.macos.txt")"
  fi
fi
EXPECTED_SHA="$(printf '%s' "$EXPECTED_SHA" | tr 'A-F' 'a-f')"
if ! printf '%s\n' "$EXPECTED_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
  if [ "$OS_RAW" = "Darwin" ]; then
    echo "error: valid SHA-256 entry for '${ARCHIVE}' not found in SHA256SUMS.txt or SHA256SUMS.macos.txt" >&2
  else
    echo "error: valid SHA-256 entry for '${ARCHIVE}' not found in SHA256SUMS.txt" >&2
  fi
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v openssl >/dev/null 2>&1; then
  ACTUAL_SHA="$(openssl dgst -sha256 "${TMP_DIR}/${ARCHIVE}" | awk '{ print $NF }')"
else
  echo "error: none of sha256sum, shasum, or openssl found to verify SHA-256 checksum" >&2
  exit 1
fi

ACTUAL_SHA="$(printf '%s' "$ACTUAL_SHA" | tr 'A-F' 'a-f')"
if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "error: SHA-256 mismatch for ${ARCHIVE}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "==> Verified SHA-256: ${ACTUAL_SHA}"

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
mkdir -p "$TARGET_BIN_DIR"
STAGED_BIN="$(mktemp "${TARGET_BIN_DIR}/.uirapia.tmp.XXXXXX")"
cp "${TMP_DIR}/${STAGE_NAME}/uirapia" "$STAGED_BIN"
chmod 755 "$STAGED_BIN"
mv -f "$STAGED_BIN" "${TARGET_BIN_DIR}/uirapia"
STAGED_BIN=""

INSTALLED_LABEL="$("${TARGET_BIN_DIR}/uirapia" --version 2>/dev/null || echo "uirapia ${VERSION}")"
echo "==> Installed ${INSTALLED_LABEL} to ${TARGET_BIN_DIR}/uirapia"

if [ -z "${DESTDIR:-}" ]; then
  case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      echo ""
      echo "Note: '${INSTALL_DIR}' is not in your PATH. Add it with:"
      echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac
fi
