#!/bin/sh
set -eu

version=${1:?package version is required}
architecture=${2:-amd64}
output=${3:-dist}
command -v dpkg-deb >/dev/null 2>&1 || { echo "dpkg-deb is required" >&2; exit 2; }
command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is required" >&2; exit 2; }
command -v cosign >/dev/null 2>&1 || { echo "cosign is required" >&2; exit 2; }
test -n "${SIGNING_KEY:-}" || { echo "SIGNING_KEY is required" >&2; exit 2; }

stage=$(mktemp -d)
cleanup() {
    status=$?
    chmod -R u+w "$stage" 2>/dev/null || true
    rm -rf "$stage"
    exit "$status"
}
trap cleanup EXIT HUP INT TERM
packaging/scripts/install.sh "$stage"
install -d -m 0755 "$stage/DEBIAN"
sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$architecture/" packaging/deb/control.in > "$stage/DEBIAN/control"
chmod 0644 "$stage/DEBIAN/control"
mkdir -p "$output"
package="$output/faultkeep_${version}_${architecture}.deb"
dpkg-deb --root-owner-group --build "$stage" "$package"
sha256sum "$package" > "$package.sha256"
test -f "$output/sbom.cdx.json" || { echo "release SBOM must be generated first" >&2; exit 2; }
test -f "$output/provenance.json" || { echo "release provenance must be generated first" >&2; exit 2; }
cosign sign-blob --yes --key "$SIGNING_KEY" --bundle "$package.sig" "$package"
