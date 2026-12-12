#!/usr/bin/env bash
set -euo pipefail

# Build a GPG-signed DNF (Fedora) and APT (Debian) package repository tree
# from release assets (RPM + DEB) into OUTPUT_DIR.
#
# Required environment variables:
#   GPG_PRIVATE_KEY  - ASCII-armored GPG private key for signing packages & metadata
# Optional:
#   GPG_PASSPHRASE   - Passphrase for GPG_PRIVATE_KEY (default: empty)
#   FEDORA_VERSION   - Fedora version subdirectory (default: 45)
#   RPM_ARCH         - Expected RPM architecture (default: x86_64)
#   DEBIAN_CODENAME  - Debian suite/codename (default: bookworm)
#   DEB_ARCH         - Expected DEB architecture (default: amd64)
#   SITE_BASE_URL    - Public base URL for the generated .repo file

ASSETS_DIR="${1:-release-assets}"
OUTPUT_DIR="${2:-mirror-site}"
FEDORA_VERSION="${FEDORA_VERSION:-45}"
RPM_ARCH="${RPM_ARCH:-x86_64}"
DEBIAN_CODENAME="${DEBIAN_CODENAME:-bookworm}"
DEB_ARCH="${DEB_ARCH:-amd64}"
SITE_BASE_URL="${SITE_BASE_URL:-https://hellqvio86.github.io/goodix-533c-driver}"

if [ -z "${GPG_PRIVATE_KEY:-}" ]; then
    echo "Error: GPG_PRIVATE_KEY is not set." >&2
    exit 1
fi

if [ -z "${OUTPUT_DIR}" ]; then
    echo "Error: OUTPUT_DIR must not be empty." >&2
    exit 1
fi

ASSETS_REAL="$(realpath -m -- "${ASSETS_DIR}")"
OUTPUT_REAL="$(realpath -m -- "${OUTPUT_DIR}")"
PWD_REAL="$(realpath -m -- "${PWD}")"
SCRIPT_REPO_ROOT="$(realpath -m -- "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)")"

for forbidden in "/" "${PWD_REAL}" "${SCRIPT_REPO_ROOT}" "${ASSETS_REAL}" "${HOME:-/}"; do
    if [ "${OUTPUT_REAL}" = "${forbidden}" ]; then
        echo "Error: refusing unsafe OUTPUT_DIR '${OUTPUT_DIR}' (resolved to '${OUTPUT_REAL}')." >&2
        exit 1
    fi
done

if [ ! -d "${ASSETS_REAL}" ]; then
    echo "Error: ASSETS_DIR '${ASSETS_DIR}' does not exist." >&2
    exit 1
fi

shopt -s nullglob
rpms=("${ASSETS_REAL}"/*.rpm)
debs=("${ASSETS_REAL}"/*.deb)
shopt -u nullglob

if [ "${#rpms[@]}" -eq 0 ]; then
    echo "Error: no .rpm files found in ${ASSETS_REAL}" >&2
    exit 1
fi
if [ "${#debs[@]}" -eq 0 ]; then
    echo "Error: no .deb files found in ${ASSETS_REAL}" >&2
    exit 1
fi

for rpm_file in "${rpms[@]}"; do
    case "$(basename "${rpm_file}")" in
        *".${RPM_ARCH}.rpm") ;;
        *)
            echo "Error: unexpected RPM architecture in '${rpm_file}' (expected *.${RPM_ARCH}.rpm)." >&2
            exit 1
            ;;
    esac
done

for deb_file in "${debs[@]}"; do
    case "$(basename "${deb_file}")" in
        *"_${DEB_ARCH}.deb") ;;
        *)
            echo "Error: unexpected DEB architecture in '${deb_file}' (expected *_${DEB_ARCH}.deb)." >&2
            exit 1
            ;;
    esac
done

GNUPGHOME="$(mktemp -d)"
OUTPUT_PARENT="$(dirname "${OUTPUT_REAL}")"
mkdir -p "${OUTPUT_PARENT}"
STAGING_DIR="$(mktemp -d "${OUTPUT_PARENT}/.mirror-staging.XXXXXX")"
chmod 700 "${GNUPGHOME}"
chmod 755 "${STAGING_DIR}"
trap 'rm -rf "${GNUPGHOME}" "${STAGING_DIR}"' EXIT

PASSPHRASE_FILE="${GNUPGHOME}/passphrase"
printf '%s' "${GPG_PASSPHRASE:-}" > "${PASSPHRASE_FILE}"
chmod 600 "${PASSPHRASE_FILE}"

printf '%s\n' "${GPG_PRIVATE_KEY}" | gpg --batch --import
KEY_FPR="$(gpg --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')"
if [ -z "${KEY_FPR}" ]; then
    echo "Error: failed to determine GPG key fingerprint after import." >&2
    exit 1
fi

# Export public keys in both ASCII-armored (DNF) and binary (APT) formats.
gpg --batch --yes --armor --export "${KEY_FPR}" > "${STAGING_DIR}/RPM-GPG-KEY-goodix-533c"
gpg --batch --yes --export "${KEY_FPR}" > "${STAGING_DIR}/goodix-533c-archive-keyring.gpg"

# --- DNF / RPM repository ---
RPM_REPO_DIR="${STAGING_DIR}/rpm/fc${FEDORA_VERSION}/${RPM_ARCH}"
mkdir -p "${RPM_REPO_DIR}/Packages"
cp -a "${rpms[@]}" "${RPM_REPO_DIR}/Packages/"

# Configure rpmsign to use our temporary GNUPGHOME and loopback pinentry.
cat > "${GNUPGHOME}/gpg-sign-wrapper.sh" <<EOF
#!/usr/bin/env bash
exec gpg --batch --pinentry-mode loopback --passphrase-file "${PASSPHRASE_FILE}" "\$@"
EOF
chmod 700 "${GNUPGHOME}/gpg-sign-wrapper.sh"

for rpm_file in "${RPM_REPO_DIR}/Packages/"*.rpm; do
    rpmsign \
        --define "_signature gpg" \
        --define "_gpg_name ${KEY_FPR}" \
        --define "__gpg ${GNUPGHOME}/gpg-sign-wrapper.sh" \
        --addsign "${rpm_file}"
done

createrepo_c --update "${RPM_REPO_DIR}"
gpg --batch --yes --pinentry-mode loopback --passphrase-file "${PASSPHRASE_FILE}" \
    --detach-sign --armor -u "${KEY_FPR}" \
    -o "${RPM_REPO_DIR}/repodata/repomd.xml.asc" \
    "${RPM_REPO_DIR}/repodata/repomd.xml"

cat > "${STAGING_DIR}/goodix-533c.repo" <<EOF
[goodix-533c]
name=Goodix 533c Driver (Fedora ${FEDORA_VERSION})
baseurl=${SITE_BASE_URL}/rpm/fc${FEDORA_VERSION}/\$basearch/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${SITE_BASE_URL}/RPM-GPG-KEY-goodix-533c
EOF

# --- APT / DEB repository ---
APT_ROOT="${STAGING_DIR}/deb"
APT_POOL="${APT_ROOT}/pool/main"
APT_BIN="${APT_ROOT}/dists/${DEBIAN_CODENAME}/main/binary-${DEB_ARCH}"
mkdir -p "${APT_POOL}" "${APT_BIN}"
cp -a "${debs[@]}" "${APT_POOL}/"

(
    cd "${APT_ROOT}"
    dpkg-scanpackages --multiversion "pool/main" > "dists/${DEBIAN_CODENAME}/main/binary-${DEB_ARCH}/Packages"
    gzip -9c "dists/${DEBIAN_CODENAME}/main/binary-${DEB_ARCH}/Packages" > "dists/${DEBIAN_CODENAME}/main/binary-${DEB_ARCH}/Packages.gz"
)

APT_CONF="${GNUPGHOME}/apt-release.conf"
cat > "${APT_CONF}" <<EOF
APT::FTPArchive::Release {
    Origin "goodix-533c-driver";
    Label "goodix-533c-driver";
    Suite "${DEBIAN_CODENAME}";
    Codename "${DEBIAN_CODENAME}";
    Architectures "${DEB_ARCH}";
    Components "main";
    Description "Open-source Rust driver for Goodix 27c6:533c fingerprint sensors";
};
EOF

apt-ftparchive -c "${APT_CONF}" release "${APT_ROOT}/dists/${DEBIAN_CODENAME}" \
    > "${APT_ROOT}/dists/${DEBIAN_CODENAME}/Release"

gpg --batch --yes --pinentry-mode loopback --passphrase-file "${PASSPHRASE_FILE}" \
    --detach-sign --armor -u "${KEY_FPR}" \
    -o "${APT_ROOT}/dists/${DEBIAN_CODENAME}/Release.gpg" \
    "${APT_ROOT}/dists/${DEBIAN_CODENAME}/Release"

gpg --batch --yes --pinentry-mode loopback --passphrase-file "${PASSPHRASE_FILE}" \
    --clearsign -u "${KEY_FPR}" \
    -o "${APT_ROOT}/dists/${DEBIAN_CODENAME}/InRelease" \
    "${APT_ROOT}/dists/${DEBIAN_CODENAME}/Release"

cat > "${STAGING_DIR}/index.html" <<EOF
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>goodix-533c-driver Package Mirror</title></head>
<body>
  <h1>goodix-533c-driver Package Mirror</h1>
  <ul>
    <li><a href="goodix-533c.repo">goodix-533c.repo</a> (Fedora ${FEDORA_VERSION} ${RPM_ARCH} DNF repo file)</li>
    <li><a href="RPM-GPG-KEY-goodix-533c">RPM-GPG-KEY-goodix-533c</a> (Fedora GPG key)</li>
    <li><a href="goodix-533c-archive-keyring.gpg">goodix-533c-archive-keyring.gpg</a> (Debian ${DEBIAN_CODENAME} ${DEB_ARCH} APT keyring)</li>
    <li><a href="rpm/fc${FEDORA_VERSION}/${RPM_ARCH}/">rpm/fc${FEDORA_VERSION}/${RPM_ARCH}/</a></li>
    <li><a href="deb/">deb/</a></li>
  </ul>
</body>
</html>
EOF

# Swap staging directory into place only after all signing & metadata steps succeeded.
BACKUP_DIR=""
if [ -e "${OUTPUT_REAL}" ]; then
    BACKUP_DIR="$(mktemp -d "${OUTPUT_PARENT}/.mirror-old.XXXXXX")"
    rmdir "${BACKUP_DIR}"
    mv "${OUTPUT_REAL}" "${BACKUP_DIR}"
fi
mv "${STAGING_DIR}" "${OUTPUT_REAL}"
if [ -n "${BACKUP_DIR}" ] && [ -e "${BACKUP_DIR}" ]; then
    rm -rf "${BACKUP_DIR}"
fi

echo "Mirror built and signed successfully in ${OUTPUT_REAL} (key ${KEY_FPR})."
