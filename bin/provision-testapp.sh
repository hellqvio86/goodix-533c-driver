#!/usr/bin/env bash
# Provision an unprovisioned TESTAPP Goodix 27c6:533c sensor using
# libfprint-tod-goodix-53xc-0.0.6.so.
#
# Prefers the SHA-256-verified vendored copy in vendor/ (works offline).
# Falls back to downloading the Dell/Canonical .deb if vendor/ is absent or --url is passed.
#
# Runs in dry-run mode by default (no USB writes).
# Pass --yes-flash to attempt flashing (EXPERIMENTAL — untested on live TESTAPP hardware).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VENDOR_SO="${REPO_ROOT}/vendor/libfprint-tod-goodix-53xc-0.0.6.so"
VENDOR_SO_SHA256="bfa30696fbed9b86cfb5339293d458b9175d05b8895a8644d6b72615ffc9756b"

DEFAULT_URL="http://dell.archive.canonical.com/updates/pool/public/libf/libfprint-2-tod1-goodix/libfprint-2-tod1-goodix_0.0.6-0ubuntu1~somerville1_amd64.deb"
DEFAULT_DEB_SHA256="b921e155fd35b06341a453b9c6f6c4c7101f199aee314403826c517156a4b038"
SO_REL_PATH="./usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/libfprint-tod-goodix-53xc-0.0.6.so"

DEB_URL=""
EXPECTED_DEB_SHA256="${DEFAULT_DEB_SHA256}"
EXTRACT_ONLY_DIR=""
YES_FLASH=false
BIN_PATH="goodix-533c-driver"

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Verify and use libfprint-tod-goodix-53xc-0.0.6.so (prefers local vendored copy
in vendor/, falling back to Dell's Canonical archive if missing) and pass it
to 'goodix-533c-driver provision --from-tod-so'.

Defaults to dry-run (no USB writes performed).

Options:
  --yes-flash            Pass --yes-flash to goodix-533c-driver (EXPERIMENTAL;
                         untested on live TESTAPP hardware, use at your own risk)
  --extract-only DIR     Copy/extract the verified .so into DIR and exit
  --bin PATH             Path to goodix-533c-driver binary (default: ${BIN_PATH})
  --url URL              Force downloading .deb from URL instead of using vendor/
  --sha256 HASH          Override expected .deb SHA-256 checksum (with --url)
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --yes-flash)
      YES_FLASH=true
      shift
      ;;
    --extract-only)
      [[ $# -ge 2 ]] || { echo "ERROR: --extract-only requires a directory" >&2; exit 2; }
      EXTRACT_ONLY_DIR="$2"
      shift 2
      ;;
    --bin)
      [[ $# -ge 2 ]] || { echo "ERROR: --bin requires a path" >&2; exit 2; }
      BIN_PATH="$2"
      shift 2
      ;;
    --url)
      [[ $# -ge 2 ]] || { echo "ERROR: --url requires a URL" >&2; exit 2; }
      DEB_URL="$2"
      shift 2
      ;;
    --sha256)
      [[ $# -ge 2 ]] || { echo "ERROR: --sha256 requires a SHA-256 hash" >&2; exit 2; }
      EXPECTED_DEB_SHA256="$2"
      shift 2
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

SO_PATH=""
if [[ -z "${DEB_URL}" && -f "${VENDOR_SO}" ]]; then
  ACTUAL_SO_SHA256="$(sha256sum "${VENDOR_SO}" | awk '{print $1}')"
  if [[ "${ACTUAL_SO_SHA256}" != "${VENDOR_SO_SHA256}" ]]; then
    echo "ERROR: Vendored .so SHA-256 mismatch!" >&2
    echo "  expected: ${VENDOR_SO_SHA256}" >&2
    echo "  actual:   ${ACTUAL_SO_SHA256}" >&2
    exit 1
  fi
  echo "OK: Using vendored ${VENDOR_SO} (SHA-256 verified)"
  SO_PATH="${VENDOR_SO}"
else
  DEB_URL="${DEB_URL:-${DEFAULT_URL}}"
  for cmd in curl sha256sum tar; do
    command -v "${cmd}" >/dev/null 2>&1 || { echo "ERROR: Required command not found: ${cmd}" >&2; exit 1; }
  done
  if ! command -v dpkg-deb >/dev/null 2>&1 && ! command -v ar >/dev/null 2>&1; then
    echo "ERROR: Either 'dpkg-deb' or 'ar' (binutils) is required to extract the .deb." >&2
    exit 1
  fi
  DEB_FILE="${TMP_DIR}/libfprint-2-tod1-goodix.deb"
  EXTRACT_DIR="${TMP_DIR}/extracted"
  mkdir -p "${EXTRACT_DIR}"

  echo "Downloading: ${DEB_URL}"
  curl -fsSL --connect-timeout 10 --max-time 60 "${DEB_URL}" -o "${DEB_FILE}"

  ACTUAL_DEB_SHA256="$(sha256sum "${DEB_FILE}" | awk '{print $1}')"
  if [[ "${ACTUAL_DEB_SHA256}" != "${EXPECTED_DEB_SHA256}" ]]; then
    echo "ERROR: .deb SHA-256 mismatch!" >&2
    echo "  expected: ${EXPECTED_DEB_SHA256}" >&2
    echo "  actual:   ${ACTUAL_DEB_SHA256}" >&2
    exit 1
  fi
  echo "OK: .deb SHA-256 verified (${ACTUAL_DEB_SHA256})"

  if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -x "${DEB_FILE}" "${EXTRACT_DIR}"
  else
    (
      cd "${TMP_DIR}"
      ar x "${DEB_FILE}"
      tar -xf data.tar.* -C "${EXTRACT_DIR}"
    )
  fi

  SO_PATH="${EXTRACT_DIR}/${SO_REL_PATH#./}"
  if [[ ! -f "${SO_PATH}" ]]; then
    echo "ERROR: Expected shared library not found inside .deb: ${SO_REL_PATH}" >&2
    exit 1
  fi
fi

if [[ -n "${EXTRACT_ONLY_DIR}" ]]; then
  mkdir -p "${EXTRACT_ONLY_DIR}"
  DEST_SO="${EXTRACT_ONLY_DIR}/$(basename "${SO_PATH}")"
  cp -f "${SO_PATH}" "${DEST_SO}"
  chmod 0644 "${DEST_SO}"
  echo "Ready: ${DEST_SO}"
  exit 0
fi

if ! command -v "${BIN_PATH}" >/dev/null 2>&1; then
  echo "ERROR: '${BIN_PATH}' not found. Install the package or pass --bin /path/to/goodix-533c-driver." >&2
  exit 1
fi

ARGS=(provision --from-tod-so "${SO_PATH}")
if [[ "${YES_FLASH}" == "true" ]]; then
  echo "WARNING: --yes-flash is EXPERIMENTAL and untested on live TESTAPP hardware." >&2
  ARGS+=(--yes-flash)
fi

exec "${BIN_PATH}" "${ARGS[@]}"
