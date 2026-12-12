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
#   DEBIAN_CODENAME  - Debian suite/codename (default: bookworm)
#   SITE_BASE_URL    - Public base URL for the generated .repo file

ASSETS_DIR="${1:-release-assets}"
OUTPUT_DIR="${2:-mirror-site}"
FEDORA_VERSION="${FEDORA_VERSION:-45}"
DEBIAN_CODENAME="${DEBIAN_CODENAME:-bookworm}"
SITE_BASE_URL="${SITE_BASE_URL:-https://hellqvio86.github.io/goodix-533c-driver}"

if [ -z "${GPG_PRIVATE_KEY:-}" ]; then
    echo "Error: GPG_PRIVATE_KEY is not set." >&2
    exit 1
fi

shopt -s nullglob
rpms=("${ASSETS_DIR}"/*.rpm)
debs=("${ASSETS_DIR}"/*.deb)
shopt -u nullglob

if [ "${#rpms[@]}" -eq 0 ]; then
    echo "Error: no .rpm files found in ${ASSETS_DIR}" >&2
    exit 1
fi
if [ "${#debs[@]}" -eq 0 ]; then
    echo "Error: no .deb files found in ${ASSETS_DIR}" >&2
    exit 1
fi

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
chmod 700 "${GNUPGHOME}"
trap 'rm -rf "${GNUPGHOME}"' EXIT

PASSPHRASE_FILE="${GNUPGHOME}/passphrase"
printf '%s' "${GPG_PASSPHRASE:-}" > "${PASSPHRASE_FILE}"
chmod 600 "${PASSPHRASE_FILE}"

printf '%s\n' "${GPG_PRIVATE_KEY}" | gpg --batch --import
KEY_FPR="$(gpg --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')"
if [ -z "${KEY_FPR}" ]; then
    echo "Error: failed to determine GPG key fingerprint after import." >&2
    exit 1
fi

rm -rf "${OUTPUT_DIR}"
mkdir -p "${OUTPUT_DIR}"

# Export public keys in both ASCII-armored (DNF) and binary (APT) formats.
gpg --batch --yes --armor --export "${KEY_FPR}" > "${OUTPUT_DIR}/RPM-GPG-KEY-goodix-533c"
gpg --batch --yes --export "${KEY_FPR}" > "${OUTPUT_DIR}/goodix-533c-archive-keyring.gpg"

# --- DNF / RPM repository ---
RPM_REPO_DIR="${OUTPUT_DIR}/rpm/fc${FEDORA_VERSION}/x86_64"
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

cat > "${OUTPUT_DIR}/goodix-533c.repo" <<EOF
[goodix-533c]
name=Goodix 533c Driver (Fedora \$releasever)
baseurl=${SITE_BASE_URL}/rpm/fc\$releasever/\$basearch/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${SITE_BASE_URL}/RPM-GPG-KEY-goodix-533c
EOF

# --- APT / DEB repository ---
APT_ROOT="${OUTPUT_DIR}/deb"
APT_POOL="${APT_ROOT}/pool/main"
APT_BIN="${APT_ROOT}/dists/${DEBIAN_CODENAME}/main/binary-amd64"
mkdir -p "${APT_POOL}" "${APT_BIN}"
cp -a "${debs[@]}" "${APT_POOL}/"

(
    cd "${APT_ROOT}"
    dpkg-scanpackages --multiversion "pool/main" > "dists/${DEBIAN_CODENAME}/main/binary-amd64/Packages"
    gzip -9c "dists/${DEBIAN_CODENAME}/main/binary-amd64/Packages" > "dists/${DEBIAN_CODENAME}/main/binary-amd64/Packages.gz"
)

APT_CONF="${GNUPGHOME}/apt-release.conf"
cat > "${APT_CONF}" <<EOF
APT::FTPArchive::Release {
    Origin "goodix-533c-driver";
    Label "goodix-533c-driver";
    Suite "${DEBIAN_CODENAME}";
    Codename "${DEBIAN_CODENAME}";
    Architectures "amd64";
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

cat > "${OUTPUT_DIR}/index.html" <<EOF
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>goodix-533c-driver Package Mirror</title></head>
<body>
  <h1>goodix-533c-driver Package Mirror</h1>
  <ul>
    <li><a href="goodix-533c.repo">goodix-533c.repo</a> (Fedora DNF repo file)</li>
    <li><a href="RPM-GPG-KEY-goodix-533c">RPM-GPG-KEY-goodix-533c</a> (Fedora GPG key)</li>
    <li><a href="goodix-533c-archive-keyring.gpg">goodix-533c-archive-keyring.gpg</a> (Debian/Ubuntu APT keyring)</li>
    <li><a href="rpm/fc${FEDORA_VERSION}/x86_64/">rpm/fc${FEDORA_VERSION}/x86_64/</a></li>
    <li><a href="deb/">deb/</a></li>
  </ul>
</body>
</html>
EOF

echo "Mirror built and signed successfully in ${OUTPUT_DIR} (key ${KEY_FPR})."
