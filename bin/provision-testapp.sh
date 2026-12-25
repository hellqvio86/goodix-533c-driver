#!/usr/bin/env bash
# Download the official Dell/Canonical libfprint-2-tod1-goodix 0.0.6 .deb,
# verify its SHA-256 checksum, extract libfprint-tod-goodix-53xc-0.0.6.so,
# and run `goodix-533c-driver provision --from-tod-so <path>`.
#
# Runs in dry-run mode by default (no USB writes).
# Pass --yes-flash to attempt flashing (EXPERIMENTAL — untested on live TESTAPP hardware).
set -euo pipefail

DEFAULT_URL="http://dell.archive.canonical.com/updates/pool/public/libf/libfprint-2-tod1-goodix/libfprint-2-tod1-goodix_0.0.6-0ubuntu1~somerville1_amd64.deb"
DEFAULT_SHA256="b921e155fd35b06341a453b9c6f6c4c7101f199aee314403826c517156a4b038"
SO_REL_PATH="./usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/libfprint-tod-goodix-53xc-0.0.6.so"

DEB_URL="${DEFAULT_URL}"
EXPECTED_SHA256="${DEFAULT_SHA256}"
EXTRACT_ONLY_DIR=""
YES_FLASH=false
BIN_PATH="goodix-533c-driver"

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Download and SHA-256-verify libfprint-2-tod1-goodix 0.0.6 from Dell's Canonical
archive, extract libfprint-tod-goodix-53xc-0.0.6.so into a temporary directory,
and pass it to 'goodix-533c-driver provision --from-tod-so'.

Defaults to dry-run (no USB writes performed).

Options:
  --yes-flash            Pass --yes-flash to goodix-533c-driver (EXPERIMENTAL;
                         untested on live TESTAPP hardware, use at your own risk)
  --extract-only DIR     Extract the .so into DIR and exit (do not run provision)
  --bin PATH             Path to goodix-533c-driver binary (default: ${BIN_PATH})
  --url URL              Override .deb download URL
  --sha256 HASH          Override expected SHA-256 checksum
  -h, --help             Show this help message

Examples:
  # Safe dry-run check (extracts & verifies firmware image, zero USB writes)
  ./bin/provision-testapp.sh

  # Extract the .so to use with temporary libfprint-tod-goodix
  ./bin/provision-testapp.sh --extract-only /tmp/goodix-tod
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
      EXPECTED_SHA256="$2"
      shift 2
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

for cmd in curl sha256sum tar; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "ERROR: Required command not found: ${cmd}" >&2
    exit 1
  fi
done

if ! command -v dpkg-deb >/dev/null 2>&1 && ! command -v ar >/dev/null 2>&1; then
  echo "ERROR: Either 'dpkg-deb' or 'ar' (binutils) is required to extract the .deb." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

DEB_FILE="${TMP_DIR}/libfprint-2-tod1-goodix.deb"
EXTRACT_DIR="${TMP_DIR}/extracted"
mkdir -p "${EXTRACT_DIR}"

echo "Downloading: ${DEB_URL}"
curl -fsSL --connect-timeout 10 --max-time 60 "${DEB_URL}" -o "${DEB_FILE}"

echo "Verifying SHA-256 checksum..."
ACTUAL_SHA256="$(sha256sum "${DEB_FILE}" | awk '{print $1}')"
if [[ "${ACTUAL_SHA256}" != "${EXPECTED_SHA256}" ]]; then
  echo "ERROR: SHA-256 mismatch!" >&2
  echo "  expected: ${EXPECTED_SHA256}" >&2
  echo "  actual:   ${ACTUAL_SHA256}" >&2
  exit 1
fi
echo "OK: SHA-256 verified (${ACTUAL_SHA256})"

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

if [[ -n "${EXTRACT_ONLY_DIR}" ]]; then
  mkdir -p "${EXTRACT_ONLY_DIR}"
  DEST_SO="${EXTRACT_ONLY_DIR}/$(basename "${SO_PATH}")"
  cp -f "${SO_PATH}" "${DEST_SO}"
  chmod 0644 "${DEST_SO}"
  echo "Extracted: ${DEST_SO}"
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
