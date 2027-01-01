#!/usr/bin/env bash
set -euo pipefail

# Verified installer for contributoor (Linux / macOS, x86_64 / aarch64).
# Downloads the release archive and SHA256SUMS over HTTPS and verifies the checksum before installing.
#
# Environment overrides:
#   CONTRIBUTOOR_VERSION      Tag to install (default: latest, e.g. v0.2.0)
#   CONTRIBUTOOR_INSTALL_DIR  Target bin directory (default: $HOME/.local/bin)

REPO_URL="https://github.com/Fibrated/contributoor"
VERSION="${CONTRIBUTOOR_VERSION:-latest}"
INSTALL_DIR="${CONTRIBUTOOR_INSTALL_DIR:-$HOME/.local/bin}"

if ! command -v curl >/dev/null 2>&1; then
  echo "Error: curl is required to install contributoor." >&2
  exit 1
fi
if ! command -v tar >/dev/null 2>&1; then
  echo "Error: tar is required to install contributoor." >&2
  exit 1
fi

if [[ "${VERSION}" != "latest" ]] && [[ ! "${VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$ ]]; then
  echo "Error: invalid CONTRIBUTOOR_VERSION '${VERSION}'; expected 'latest' or a release tag like 'v0.2.0'." >&2
  exit 1
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Linux:x86_64|Linux:amd64)   TARGET="x86_64-unknown-linux-gnu" ;;
  Linux:aarch64|Linux:arm64)  TARGET="aarch64-unknown-linux-gnu" ;;
  Darwin:x86_64|Darwin:amd64) TARGET="x86_64-apple-darwin" ;;
  Darwin:arm64|Darwin:aarch64) TARGET="aarch64-apple-darwin" ;;
  *)
    echo "Error: unsupported platform ${OS}/${ARCH}. Install from source with: cargo install --git ${REPO_URL} --locked" >&2
    exit 1
    ;;
esac

if [[ "${VERSION}" == "latest" ]]; then
  FINAL_URL="$(curl --proto '=https' --tlsv1.2 -fsSL -o /dev/null -w '%{url_effective}' "${REPO_URL}/releases/latest")"
  VERSION="${FINAL_URL##*/}"
  if [[ ! "${VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$ ]]; then
    echo "Error: couldn't resolve latest release version from ${FINAL_URL}." >&2
    exit 1
  fi
fi

ASSET="contributoor-${VERSION}-${TARGET}.tar.gz"
BASE_DL="${REPO_URL}/releases/download/${VERSION}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "${TMPDIR}"' EXIT

echo "Downloading contributoor ${VERSION} (${TARGET})..."
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_DL}/${ASSET}" -o "${TMPDIR}/${ASSET}"
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_DL}/SHA256SUMS" -o "${TMPDIR}/SHA256SUMS"

EXPECTED="$(awk -v f="${ASSET}" '$2 == f || $2 == "*" f { print tolower($1); exit }' "${TMPDIR}/SHA256SUMS")"
if [[ -z "${EXPECTED}" ]]; then
  echo "Error: SHA256SUMS does not list ${ASSET}; aborting install." >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMPDIR}/${ASSET}" | awk '{ print tolower($1) }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMPDIR}/${ASSET}" | awk '{ print tolower($1) }')"
else
  echo "Error: neither sha256sum nor shasum found; cannot verify download integrity." >&2
  exit 1
fi

if [[ "${ACTUAL}" != "${EXPECTED}" ]]; then
  echo "Error: SHA-256 mismatch for ${ASSET} (expected ${EXPECTED}, got ${ACTUAL})." >&2
  exit 1
fi

tar -xzf "${TMPDIR}/${ASSET}" -C "${TMPDIR}"
BIN_SRC="${TMPDIR}/contributoor-${VERSION}-${TARGET}/contributoor"
if [[ ! -f "${BIN_SRC}" ]]; then
  echo "Error: archive ${ASSET} did not contain expected binary." >&2
  exit 1
fi

mkdir -p "${INSTALL_DIR}"
STAGE="${INSTALL_DIR}/.contributoor.$$.tmp"
cp "${BIN_SRC}" "${STAGE}"
chmod 755 "${STAGE}"
mv -f "${STAGE}" "${INSTALL_DIR}/contributoor"

echo "Installed contributoor ${VERSION} to ${INSTALL_DIR}/contributoor (SHA-256 verified)."
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to your PATH to run 'contributoor' directly:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
