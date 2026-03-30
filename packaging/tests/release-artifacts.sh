#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
real_cargo=$(command -v cargo)
fixture=$(mktemp -d "${TMPDIR:-/tmp}/faultkeep-artifacts-test.XXXXXX")
cleanup() {
    status=$?
    chmod -R u+w "$fixture" 2>/dev/null || true
    rm -rf "$fixture"
    exit "$status"
}
trap cleanup EXIT HUP INT TERM
mkdir -p "$fixture/bin" "$fixture/target"
printf '%s\n' private-key > "$fixture/bundle.key"

cat > "$fixture/bin/cargo" <<'SCRIPT'
#!/bin/sh
set -eu
if test "$1" = metadata; then
    exec "$FAULTKEEP_TEST_REAL_CARGO" "$@"
fi
test "$1" = zigbuild
shift
target=
while test "$#" -gt 0; do
    case "$1" in
        --target) target=$2; shift 2 ;;
        *) shift ;;
    esac
done
test -n "$target"
destination="$CARGO_TARGET_DIR/$target/release"
mkdir -p "$destination"
while IFS= read -r binary; do
    printf '#!/bin/sh\nexit 0\n' > "$destination/$binary"
    chmod 0755 "$destination/$binary"
done < "$FAULTKEEP_TEST_INVENTORY"
SCRIPT

cat > "$fixture/bin/cargo-zigbuild" <<'SCRIPT'
#!/bin/sh
exit 0
SCRIPT

cat > "$fixture/bin/file" <<'SCRIPT'
#!/bin/sh
set -eu
test "$1" = -b
printf '%s\n' "${FAULTKEEP_TEST_FILE_DESCRIPTION:?}"
SCRIPT

cat > "$fixture/bin/syft" <<'SCRIPT'
#!/bin/sh
set -eu
for argument in "$@"; do
    case "$argument" in
        cyclonedx-json=*) output=${argument#cyclonedx-json=} ;;
    esac
done
printf '{"bomFormat":"CycloneDX","version":1}\n' > "${output:?}"
SCRIPT

cat > "$fixture/bin/cosign" <<'SCRIPT'
#!/bin/sh
set -eu
while test "$#" -gt 0; do
    case "$1" in
        --bundle) bundle=$2; shift 2 ;;
        *) shift ;;
    esac
done
printf '{"verified":true}\n' > "${bundle:?}"
SCRIPT

cat > "$fixture/bin/openssl" <<'SCRIPT'
#!/bin/sh
set -eu
case "$1" in
    dgst)
        while test "$#" -gt 0; do
            case "$1" in
                -out) output=$2; shift 2 ;;
                *) shift ;;
            esac
        done
        printf '%s\n' signature > "${output:?}"
        ;;
    pkey)
        while test "$#" -gt 0; do
            case "$1" in
                -out) output=$2; shift 2 ;;
                *) shift ;;
            esac
        done
        printf '%s\n' public-key > "${output:?}"
        ;;
    *) exit 2 ;;
esac
SCRIPT
chmod 0700 "$fixture/bin/"*

run_artifacts() {
    output=$1
    description=$2
    mkdir "$output"
    env \
        PATH="$fixture/bin:$PATH" \
        CARGO_TARGET_DIR="$fixture/target" \
        FAULTKEEP_TEST_REAL_CARGO="$real_cargo" \
        FAULTKEEP_TEST_INVENTORY="$root/packaging/binaries.list" \
        FAULTKEEP_TEST_FILE_DESCRIPTION="$description" \
        FAULTKEEP_CARGO_BUILD=zigbuild \
        FAULTKEEP_BUILD_TARGET=x86_64-unknown-linux-gnu \
        SIGNING_KEY=test-cosign-key \
        BUNDLE_SIGNING_KEY="$fixture/bundle.key" \
        "$root/scripts/release-artifacts.sh" "$output"
}

valid="$fixture/valid"
run_artifacts "$valid" "ELF 64-bit LSB pie executable, x86-64" >/dev/null
grep -F '"target":"x86_64-unknown-linux-gnu"' "$valid/provenance.json" >/dev/null
test -s "$valid/faultkeep-bundle.tar"
test -s "$valid/SHA256SUMS"

if run_artifacts "$fixture/invalid" "Mach-O 64-bit executable arm64" >/dev/null 2>&1; then
    echo "release artifact generation accepted the wrong binary architecture" >&2
    exit 1
fi
