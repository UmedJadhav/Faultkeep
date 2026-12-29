#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
fixture=$(mktemp -d "${TMPDIR:-/tmp}/faultkeep-release-test.XXXXXX")
cleanup() {
    cleanup_status=$?
    test -z "${upgrade_pid:-}" || kill "$upgrade_pid" 2>/dev/null || true
    if test "${FAULTKEEP_KEEP_TEST_FIXTURE:-0}" = 1; then
        echo "release test fixture retained at $fixture" >&2
    else
        chmod -R u+w "$fixture" 2>/dev/null || true
        rm -rf "$fixture"
    fi
    exit "$cleanup_status"
}
trap cleanup EXIT HUP INT TERM
mkdir -p "$fixture/bin" "$fixture/releases/releases" "$fixture/journals" "$fixture/logs"
cp "$root/packaging/runtime-binaries.list" "$fixture/inventory"
printf '%s\n' trusted-release-key > "$fixture/verify-key"

cat > "$fixture/bin/cosign" <<'SCRIPT'
#!/bin/sh
set -eu
cmd=$1
shift
key=
bundle=
input=
while test "$#" -gt 0; do
    case "$1" in
        --yes) shift ;;
        --key) key=$2; shift 2 ;;
        --bundle) bundle=$2; shift 2 ;;
        *) input=$1; shift ;;
    esac
done
key_value=$(sed -n '1p' "$key")
digest_output=$(sha256sum "$input")
digest=${digest_output%% *}
case "$cmd" in
    verify-blob)
        grep -Fqx "$key_value:$digest" "$bundle"
        ;;
    sign-blob)
        printf '%s:%s\n' "$key_value" "$digest" > "$bundle"
        ;;
    *)
        echo "unexpected cosign subcommand: $cmd" >&2
        exit 2
        ;;
esac
SCRIPT

cat > "$fixture/bin/dpkg-deb" <<'SCRIPT'
#!/bin/sh
set -eu
test "$#" -eq 4
test "$1" = --root-owner-group
test "$2" = --build
stage=$3
package=$4
test -f "$stage/DEBIAN/control"
test -L "$stage/usr/lib/faultkeep/current"
cat "$stage/DEBIAN/control" > "$package"
SCRIPT

cat > "$fixture/bin/fsync" <<'SCRIPT'
#!/bin/sh
set -eu
test "$1" = -f
test -e "$2" || test -L "$2"
SCRIPT

cat > "$fixture/bin/preflight" <<'SCRIPT'
#!/bin/sh
set -eu
test "$#" -eq 4
test "${FAIL_COMPATIBILITY:-0}" = 0 || exit 31
printf '%s\n' compatible:rollback-safe
SCRIPT

cat > "$fixture/bin/migrate" <<'SCRIPT'
#!/bin/sh
set -eu
test "$#" -eq 2
test "${FAIL_MIGRATION:-0}" = 0 || exit 32
printf '%s:%s\n' "$1" "$2" >> "$FAKE_MIGRATION_LOG"
printf '%s\n' migrated
SCRIPT

cat > "$fixture/bin/service" <<'SCRIPT'
#!/bin/sh
set -eu
test "$#" -eq 4
action=$1
service=$2
executable=$3
expected=$4
if test "${INTERRUPT_SERVICE:-}" = "$service" && test ! -e "$INTERRUPT_ONCE"; then
    : > "$INTERRUPT_ONCE"
    : > "$INTERRUPT_READY"
    while test -e "$INTERRUPT_BLOCK"; do sleep 0.05; done
fi
test "${FAIL_SERVICE:-}" != "$service" || exit 33
digest_output=$(sha256sum "$executable")
actual=${digest_output%% *}
test "$actual" = "$expected"
printf '%s:%s:%s\n' "$action" "$service" "$executable" >> "$FAKE_SERVICE_LOG"
printf 'running_sha256=%s\n' "$actual"
SCRIPT

cat > "$fixture/bin/health" <<'SCRIPT'
#!/bin/sh
set -eu
test "$#" -eq 1
test "${FAIL_HEALTH_RELEASE:-}" != "$1" || exit 34
printf '%s\n' healthy
SCRIPT
cat > "$fixture/bin/faultkeepctl" <<'SCRIPT'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$FAKE_CONTROL_LOG"
SCRIPT
chmod 0700 "$fixture/bin/cosign" "$fixture/bin/dpkg-deb" "$fixture/bin/fsync" "$fixture/bin/preflight" \
    "$fixture/bin/migrate" "$fixture/bin/service" "$fixture/bin/health" "$fixture/bin/faultkeepctl"

build_bundle() {
    version=$1
    bundle=$2
    mkdir "$bundle"
    while IFS= read -r binary; do
        {
            printf '#!/bin/sh\n'
            printf 'printf %s\\n %s\n' "$version" "$binary"
        } > "$bundle/$binary"
        chmod 0555 "$bundle/$binary"
    done < "$fixture/inventory"
    printf '{"builder":"test","version":"%s"}\n' "$version" > "$bundle/provenance.json"
    printf '{"bomFormat":"CycloneDX","version":1}\n' > "$bundle/sbom.cdx.json"
    (
        cd "$bundle"
        sha256sum $(sed -n '/^[a-z0-9][a-z0-9-]*$/p' "$fixture/inventory") provenance.json sbom.cdx.json > SHA256SUMS
    )
    digest_output=$(sha256sum "$bundle/SHA256SUMS")
    digest=${digest_output%% *}
    printf 'trusted-release-key:%s\n' "$digest" > "$bundle/SHA256SUMS.sig"
    printf '%s\n' "$digest"
}

common_env() {
    env \
        PATH="$fixture/bin:$PATH" \
        TMPDIR="$fixture" \
        FAULTKEEP_RELEASE_ROOT="$fixture/releases" \
        FAULTKEEP_UPGRADE_JOURNAL_ROOT="$fixture/journals" \
        FAULTKEEP_RELEASE_INVENTORY="$fixture/inventory" \
        FAULTKEEP_RELEASE_VERIFY_KEY="$fixture/verify-key" \
        FAULTKEEP_VERIFY_RELEASE_PROGRAM="$root/packaging/scripts/faultkeep-verify-release" \
        FAULTKEEP_RELEASE_PREFLIGHT_PROGRAM="$fixture/bin/preflight" \
        FAULTKEEP_RELEASE_MIGRATE_PROGRAM="$fixture/bin/migrate" \
        FAULTKEEP_RELEASE_SERVICE_PROGRAM="$fixture/bin/service" \
        FAULTKEEP_RELEASE_HEALTH_PROGRAM="$fixture/bin/health" \
        FAULTKEEP_ROLLBACK_PROGRAM="$root/packaging/scripts/rollback.sh" \
        FAULTKEEP_FSYNC_PROGRAM="$fixture/bin/fsync" \
        FAKE_MIGRATION_LOG="$fixture/logs/migrations" \
        FAKE_SERVICE_LOG="$fixture/logs/services" \
        INTERRUPT_ONCE="$fixture/interrupt.once" \
        INTERRUPT_READY="$fixture/interrupt.ready" \
        INTERRUPT_BLOCK="$fixture/interrupt.block" \
        "$@"
}

run_upgrade() {
    bundle=$1
    shift
    common_env "$@" "$root/packaging/scripts/upgrade.sh" "$bundle"
}

run_rollback() {
    release_id=$1
    shift
    common_env "$@" "$root/packaging/scripts/rollback.sh" "$release_id"
}

bundle_a="$fixture/bundle-a"
bundle_b="$fixture/bundle-b"
bundle_c="$fixture/bundle-c"
release_a=$(build_bundle release-a "$bundle_a")
release_b=$(build_bundle release-b "$bundle_b")
release_c=$(build_bundle release-c "$bundle_c")

run_upgrade "$bundle_a" FAULTKEEP_ALLOW_INITIAL_INSTALL=1 >/dev/null
test "$(readlink "$fixture/releases/current")" = "releases/$release_a"
test -f "$fixture/releases/releases/$release_a/release.receipt"
common_env "$root/packaging/scripts/faultkeep-verify-release" --installed \
    "$fixture/releases/releases/$release_a" >/dev/null

tampered="$fixture/bundle-tampered"
cp -R "$bundle_b" "$tampered"
chmod 0755 "$tampered/faultkeep-agent"
printf '%s\n' tampered >> "$tampered/faultkeep-agent"
if run_upgrade "$tampered" >/dev/null 2>&1; then
    echo "upgrade unexpectedly accepted a tampered release" >&2
    exit 1
fi
test "$(readlink "$fixture/releases/current")" = "releases/$release_a"

: > "$fixture/interrupt.block"
run_upgrade "$bundle_b" INTERRUPT_SERVICE=router > "$fixture/logs/interrupted.out" 2>&1 &
upgrade_pid=$!
attempts=0
while test ! -e "$fixture/interrupt.ready"; do
    attempts=$((attempts + 1))
    test "$attempts" -lt 200 || { echo "upgrade did not reach interruption point" >&2; exit 1; }
    sleep 0.05
done
kill -TERM "$upgrade_pid"
rm -f "$fixture/interrupt.block"
set +e
wait "$upgrade_pid"
interrupted_status=$?
set -e
upgrade_pid=
test "$interrupted_status" -ne 0
test "$(readlink "$fixture/releases/current")" = "releases/$release_b"
test -f "$fixture/journals/upgrade-$release_b/50-agent.receipt"
test ! -e "$fixture/journals/upgrade-$release_b/50-router.receipt"
run_upgrade "$bundle_b" >/dev/null
test "$(readlink "$fixture/releases/current")" = "releases/$release_b"
test "$(grep -c ":controller:$fixture/releases/releases/$release_b/" "$fixture/logs/services")" -eq 1

chmod 0755 "$fixture/releases/releases/$release_a/bin/faultkeep-agent"
printf '%s\n' tampered >> "$fixture/releases/releases/$release_a/bin/faultkeep-agent"
if run_rollback "$release_a" >/dev/null 2>&1; then
    echo "rollback unexpectedly accepted a tampered retained release" >&2
    exit 1
fi
test "$(readlink "$fixture/releases/current")" = "releases/$release_b"
chmod 0755 "$fixture/releases/releases/$release_a" "$fixture/releases/releases/$release_a/bin"
install -m 0555 "$bundle_a/faultkeep-agent" "$fixture/releases/releases/$release_a/bin/faultkeep-agent"
chmod 0555 "$fixture/releases/releases/$release_a/bin" "$fixture/releases/releases/$release_a"
run_rollback "$release_a" >/dev/null
test "$(readlink "$fixture/releases/current")" = "releases/$release_a"
grep -F ":gateway:$fixture/releases/releases/$release_a/bin/faultkeep-gateway" "$fixture/logs/services" >/dev/null

set +e
run_upgrade "$bundle_c" FAIL_HEALTH_RELEASE="$release_c" >/dev/null 2>&1
failed_status=$?
set -e
test "$failed_status" -eq 34
test "$(readlink "$fixture/releases/current")" = "releases/$release_a"
test -f "$fixture/journals/upgrade-$release_c/99-rolled-back.receipt"

printf '%s\n' tampered=true >> "$fixture/journals/upgrade-$release_b/20-staged.receipt"
if run_upgrade "$bundle_b" >/dev/null 2>&1; then
    echo "upgrade unexpectedly accepted a modified journal receipt" >&2
    exit 1
fi

install_fixture="$fixture/install-fixture"
mkdir -p "$install_fixture/dist"
ln -s "$root/packaging" "$install_fixture/packaging"
while IFS= read -r binary; do
    printf '#!/bin/sh\nexit 0\n' > "$install_fixture/dist/$binary"
    chmod 0755 "$install_fixture/dist/$binary"
done < "$fixture/inventory"
printf '#!/bin/sh\nexit 0\n' > "$install_fixture/dist/faultkeep-launcher"
chmod 0755 "$install_fixture/dist/faultkeep-launcher"
(
    cd "$install_fixture"
    "$root/packaging/scripts/install.sh" "$install_fixture/stage"
)
test -L "$install_fixture/stage/usr/lib/faultkeep/current"
test -L "$install_fixture/stage/usr/bin/faultkeep-controller"
package_release=$(basename "$(readlink "$install_fixture/stage/usr/lib/faultkeep/current")")
common_env "$root/packaging/scripts/faultkeep-verify-release" --installed \
    "$install_fixture/stage/usr/lib/faultkeep/releases/$package_release" >/dev/null
printf '{"bomFormat":"CycloneDX","version":1}\n' > "$install_fixture/dist/sbom.cdx.json"
printf '{"builder":"test","version":"0.1.0"}\n' > "$install_fixture/dist/provenance.json"
(
    cd "$install_fixture"
    env PATH="$fixture/bin:$PATH" \
        SIGNING_KEY="$fixture/verify-key" \
        "$root/packaging/scripts/build-deb.sh" 0.1.0 amd64 dist
    test -f dist/faultkeep_0.1.0_amd64.deb
    test -f dist/faultkeep_0.1.0_amd64.deb.sha256
    test -f dist/faultkeep_0.1.0_amd64.deb.sig
    "$fixture/bin/cosign" verify-blob \
        --key "$fixture/verify-key" \
        --bundle dist/faultkeep_0.1.0_amd64.deb.sig \
        dist/faultkeep_0.1.0_amd64.deb
)

printf '%s\n' schema_version=1 > "$fixture/operator-connection.toml"
env PATH="$fixture/bin:$PATH" \
    FAULTKEEP_CONNECTION_CONFIG="$fixture/operator-connection.toml" \
    FAKE_CONTROL_LOG="$fixture/logs/control" \
    "$root/packaging/scripts/rollback.sh" service-a revision-a
test "$(wc -l < "$fixture/logs/control" | tr -d ' ')" -eq 2
grep -F -- 'rollback --service service-a --revision revision-a' "$fixture/logs/control" >/dev/null
