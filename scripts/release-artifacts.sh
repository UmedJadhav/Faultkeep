#!/bin/sh
set -eu

output=${1:-dist}
target=${CARGO_TARGET_DIR:-target}
build_target=${FAULTKEEP_BUILD_TARGET:-}
build_driver=${FAULTKEEP_CARGO_BUILD:-build}
prebuilt_dir=${FAULTKEEP_PREBUILT_DIR:-}
mkdir -p "$output"
output=$(cd "$output" && pwd)
repo_root=$(cd "$(dirname "$0")/.." && pwd)
test -z "$(find "$output" -mindepth 1 -maxdepth 1 -print -quit)" || {
    echo "release output directory must be empty" >&2
    exit 2
}
cd "$repo_root"
inventory="$repo_root/packaging/binaries.list"
lab_inventory="$repo_root/lab/binaries.list"

command -v cargo >/dev/null 2>&1 || { echo "cargo is required" >&2; exit 2; }
command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is required" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 2; }
command -v syft >/dev/null 2>&1 || { echo "syft is required for SBOM generation" >&2; exit 2; }
command -v cosign >/dev/null 2>&1 || { echo "cosign is required for artifact signing" >&2; exit 2; }
command -v file >/dev/null 2>&1 || { echo "file is required for binary architecture validation" >&2; exit 2; }
test -n "${SIGNING_KEY:-}" || { echo "SIGNING_KEY must identify a cosign key" >&2; exit 2; }
test -n "${BUNDLE_SIGNING_KEY:-}" || { echo "BUNDLE_SIGNING_KEY must identify an OpenSSL private key" >&2; exit 2; }
test -r "$BUNDLE_SIGNING_KEY" || { echo "BUNDLE_SIGNING_KEY is unreadable" >&2; exit 2; }
test -s "$inventory" || { echo "release binary inventory is absent" >&2; exit 2; }
test -s "$lab_inventory" || { echo "lab binary inventory is absent" >&2; exit 2; }

ruby "$repo_root/lab/scripts/validate_inventory.rb"

if test -n "$prebuilt_dir"; then
    test -n "$build_target" || { echo "FAULTKEEP_BUILD_TARGET is required when FAULTKEEP_PREBUILT_DIR is set" >&2; exit 2; }
    test -d "$prebuilt_dir" || { echo "FAULTKEEP_PREBUILT_DIR does not exist: $prebuilt_dir" >&2; exit 2; }
    binary_root="$prebuilt_dir"
else
    case "$build_driver" in
        build|zigbuild) ;;
        *) echo "FAULTKEEP_CARGO_BUILD must be build or zigbuild" >&2; exit 2 ;;
    esac
    if test "$build_driver" = zigbuild; then
        command -v cargo-zigbuild >/dev/null 2>&1 || { echo "cargo-zigbuild is required for cross-platform release builds" >&2; exit 2; }
    fi

    if test -n "$build_target"; then
        cargo "$build_driver" --locked --release --workspace --bins --target "$build_target"
        binary_root="$target/$build_target/release"
    else
        cargo "$build_driver" --locked --release --workspace --bins
        binary_root="$target/release"
        build_target=$(rustc -vV | sed -n 's/^host: //p')
    fi
fi
test -n "$build_target" || { echo "release build target could not be determined" >&2; exit 2; }

release_root=$(mktemp -d)
bundle_root=$(mktemp -d)
trap 'rm -rf "$release_root" "$bundle_root"' EXIT HUP INT TERM
install -d -m 0755 "$release_root/bin"
install -d -m 0755 "$bundle_root/bin"
while IFS= read -r binary; do
    source="$binary_root/$binary"
    test -x "$source" || { echo "required release binary is missing: $binary" >&2; exit 1; }
    description=$(file -b "$source")
    case "$build_target" in
        x86_64-unknown-linux-*)
            case "$description" in
                *"ELF 64-bit LSB"*"x86-64"*) ;;
                *) echo "release binary is not x86_64 Linux ELF: $binary ($description)" >&2; exit 1 ;;
            esac
            ;;
        aarch64-unknown-linux-*)
            case "$description" in
                *"ELF 64-bit LSB"*"ARM aarch64"*) ;;
                *) echo "release binary is not aarch64 Linux ELF: $binary ($description)" >&2; exit 1 ;;
            esac
            ;;
        *-unknown-linux-*)
            echo "release target has no architecture verifier: $build_target" >&2
            exit 2
            ;;
    esac
    install -m 0755 "$source" "$output/$binary"
    install -m 0755 "$source" "$release_root/bin/$binary"
done < "$inventory"

while IFS= read -r binary; do
    install -m 0755 "$output/$binary" "$bundle_root/bin/$binary"
done < "$lab_inventory"
COPYFILE_DISABLE=1 tar --format=ustar -C "$bundle_root" -cf "$output/faultkeep-bundle.tar" bin
openssl dgst -sha256 -sign "$BUNDLE_SIGNING_KEY" \
    -out "$output/faultkeep-bundle.sig" "$output/faultkeep-bundle.tar"
openssl pkey -in "$BUNDLE_SIGNING_KEY" -pubout -out "$output/faultkeep-bundle.pub"

syft "dir:$release_root" -o cyclonedx-json="$output/sbom.cdx.json"

revision=$(git rev-parse HEAD)
rustc_version=$(rustc --version)
printf '%s\n' \
    "{\"builder\":\"faultkeep-release-artifacts-v1\",\"revision\":\"$revision\",\"rustc\":\"$rustc_version\",\"target\":\"$build_target\",\"locked\":true}" \
    > "$output/provenance.json"

(
    cd "$output"
    set -- $(sed -n '/^[a-z0-9][a-z0-9-]*$/p' "$inventory")
    set -- "$@" faultkeep-bundle.tar faultkeep-bundle.sig faultkeep-bundle.pub sbom.cdx.json provenance.json
    sha256sum "$@" > SHA256SUMS
)

while IFS= read -r binary; do
    cosign sign-blob --yes --key "$SIGNING_KEY" --bundle "$output/$binary.sig" "$output/$binary"
done < "$inventory"
for artifact in faultkeep-bundle.tar faultkeep-bundle.sig faultkeep-bundle.pub SHA256SUMS sbom.cdx.json provenance.json; do
    artifact="$output/$artifact"
    cosign sign-blob --yes --key "$SIGNING_KEY" --bundle "$artifact.sig" "$artifact"
done

echo "signed release artifacts written to $output"
