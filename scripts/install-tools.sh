#!/usr/bin/env bash
# Install the scanners the gate drives, pinned and checksum-verified (Linux x86_64,
# including WSL). Usage: scripts/install-tools.sh [BIN_DIR]   (default: ~/.local/bin)
# Versions are the ones the bundled rules and parsers were tested with.
set -euo pipefail

BIN_DIR="${1:-$HOME/.local/bin}"
mkdir -p "$BIN_DIR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

OPENGREP_VERSION=1.12.1
NOIR_VERSION=1.6.0
GITLEAKS_VERSION=8.28.0
OSV_VERSION=2.2.4

fetch() {  # url dest sha256
  curl -fsSL "$1" -o "$2"
  echo "$3  $2" | sha256sum -c --quiet -
}

fetch "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_manylinux_x86" \
  "$TMP/opengrep" f18f3c7012070dec9ac612e1d6715a3d9d34e966e8c5f67c190c5f6ac8d63963
fetch "https://github.com/owasp-noir/noir/releases/download/v${NOIR_VERSION}/noir-v${NOIR_VERSION}-linux-x86_64" \
  "$TMP/noir" 1552dff41a1d5f2e9d51c412e49d466371b6e8d1f25bfe0591530443f40af2df
fetch "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
  "$TMP/gitleaks.tgz" a65b5253807a68ac0cafa4414031fd740aeb55f54fb7e55f386acb52e6a840eb
fetch "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_amd64" \
  "$TMP/osv-scanner" 7702cd1e5d9f5059dd9570f4ad967f27d3c5f5391b371ec937b384c238177f55

tar -xzf "$TMP/gitleaks.tgz" -C "$TMP" gitleaks
for t in opengrep noir gitleaks osv-scanner; do
  install -m 0755 "$TMP/$t" "$BIN_DIR/$t"
done
echo "Installed opengrep ${OPENGREP_VERSION}, noir ${NOIR_VERSION}, gitleaks ${GITLEAKS_VERSION}, osv-scanner ${OSV_VERSION} to $BIN_DIR"
