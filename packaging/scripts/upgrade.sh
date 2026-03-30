#!/bin/sh
set -eu

umask 077

fail() {
    echo "$1" >&2
    exit "${2:-1}"
}

sha256_file() {
    if digest_output=$(sha256sum "$1"); then :; else return $?; fi
    digest=${digest_output%% *}
    case "$digest" in *[!0-9A-Fa-f]*|'') return 1 ;; esac
    test "${#digest}" -eq 64 || return 1
    printf '%s\n' "$digest"
}

require_helper() {
    case "$1" in /*) ;; *) fail "release helper programs must be absolute" 2 ;; esac
    test -x "$1" && test ! -L "$1" || fail "release helper program is unavailable or unsafe" 2
}

test "$#" -eq 1 || fail "usage: faultkeep-upgrade BUNDLE_DIRECTORY" 2
bundle=$1
case "$bundle" in /*) ;; *) fail "bundle directory must be absolute" 2 ;; esac
test -d "$bundle" && test ! -L "$bundle" || fail "bundle directory is unavailable or unsafe" 2

release_root=${FAULTKEEP_RELEASE_ROOT:-/usr/lib/faultkeep}
journal_root=${FAULTKEEP_UPGRADE_JOURNAL_ROOT:-/var/lib/faultkeep/upgrade-journal}
inventory=${FAULTKEEP_RELEASE_INVENTORY:-/usr/share/faultkeep/runtime-binaries.list}
verify_program=${FAULTKEEP_VERIFY_RELEASE_PROGRAM:-/usr/libexec/faultkeep-verify-release}
preflight_program=${FAULTKEEP_RELEASE_PREFLIGHT_PROGRAM:-}
migrate_program=${FAULTKEEP_RELEASE_MIGRATE_PROGRAM:-}
service_program=${FAULTKEEP_RELEASE_SERVICE_PROGRAM:-}
health_program=${FAULTKEEP_RELEASE_HEALTH_PROGRAM:-}
rollback_program=${FAULTKEEP_ROLLBACK_PROGRAM:-/usr/libexec/faultkeep-rollback}
fsync_program=${FAULTKEEP_FSYNC_PROGRAM:-$(command -v sync || true)}
for directory in "$release_root" "$journal_root"; do
    case "$directory" in /*) ;; *) fail "release state paths must be absolute" 2 ;; esac
    test -d "$directory" && test ! -L "$directory" || fail "release state directory is unavailable or unsafe" 2
done
test -d "$release_root/releases" && test ! -L "$release_root/releases" || fail "release directory is unavailable or unsafe" 2
for helper in "$verify_program" "$preflight_program" "$migrate_program" "$service_program" "$health_program" "$rollback_program" "$fsync_program"; do
    require_helper "$helper"
done
test -f "$inventory" && test ! -L "$inventory" || fail "release inventory is unavailable or unsafe" 2

if verified_output=$(FAULTKEEP_RELEASE_INVENTORY="$inventory" "$verify_program" --bundle "$bundle"); then :; else
    child_status=$?
    fail "release verification failed with status $child_status" "$child_status"
fi
case "$verified_output" in release_id=*) release_id=${verified_output#release_id=} ;; *) fail "release verifier returned an invalid identity" ;; esac
case "$release_id" in *[!0-9A-Fa-f]*|'') fail "release verifier returned an invalid identity" ;; esac
test "${#release_id}" -eq 64 || fail "release verifier returned an invalid identity"

workflow_id="upgrade-$release_id"
journal="$journal_root/$workflow_id"
if test ! -e "$journal"; then mkdir -m 0700 "$journal" || fail "upgrade journal creation failed"; fi
test -d "$journal" && test ! -L "$journal" || fail "upgrade journal is unavailable or unsafe"
test ! -e "$journal/99-rolled-back.receipt" || fail "this upgrade was rolled back and is terminal"

upgrade_steps='00-verified 10-preflight 20-staged 30-migrated 35-switch-planned 40-switched 50-controller 50-syncer 50-agent 50-router 50-gateway 90-healthy 95-complete'
gap_seen=0
for existing_step in $upgrade_steps; do
    existing_receipt="$journal/$existing_step.receipt"
    if test -e "$existing_receipt"; then
        test "$gap_seen" -eq 0 || fail "upgrade journal has an invalid step ordering"
        test -f "$existing_receipt" && test ! -L "$existing_receipt" || fail "upgrade journal contains an unsafe receipt"
        set -- $(wc -l < "$existing_receipt")
        test "$1" -eq 7 || fail "upgrade journal receipt field count is invalid"
        grep -Fqx 'format_version=1' "$existing_receipt" || fail "upgrade journal format is invalid"
        grep -Fqx "workflow_id=$workflow_id" "$existing_receipt" || fail "upgrade journal workflow binding is invalid"
        grep -Fqx "step=$existing_step" "$existing_receipt" || fail "upgrade journal step binding is invalid"
        grep -Fqx "release_id=$release_id" "$existing_receipt" || fail "upgrade journal release binding is invalid"
    else
        gap_seen=1
    fi
done

journal_pending=
staging=
pointer_pending=
cleanup() {
    test -z "$journal_pending" || rm -f "$journal_pending"
    test -z "$staging" || rm -rf "$staging"
    test -z "$pointer_pending" || rm -f "$pointer_pending"
}
trap cleanup EXIT HUP INT TERM

record_step() {
    step_name=$1
    detail_name=$2
    detail_value=$3
    receipt="$journal/$step_name.receipt"
    if test -e "$receipt"; then
        test -f "$receipt" && test ! -L "$receipt" || fail "upgrade journal contains an unsafe receipt"
        set -- $(wc -l < "$receipt")
        test "$1" -eq 7 || fail "upgrade journal receipt field count is invalid"
        grep -Fqx 'format_version=1' "$receipt" || fail "upgrade journal format is invalid"
        grep -Fqx "workflow_id=$workflow_id" "$receipt" || fail "upgrade journal workflow binding is invalid"
        grep -Fqx "step=$step_name" "$receipt" || fail "upgrade journal step binding is invalid"
        grep -Fqx "release_id=$release_id" "$receipt" || fail "upgrade journal release binding is invalid"
        grep -Fqx "$detail_name=$detail_value" "$receipt" || fail "upgrade journal evidence binding is invalid"
        return 0
    fi
    completed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    journal_pending=$(mktemp "$journal/.pending-$step_name.XXXXXX")
    {
        printf 'format_version=1\n'
        printf 'workflow_id=%s\n' "$workflow_id"
        printf 'step=%s\n' "$step_name"
        printf 'release_id=%s\n' "$release_id"
        printf '%s=%s\n' "$detail_name" "$detail_value"
        printf 'completed_at=%s\n' "$completed_at"
        printf 'journal_format=append-only-receipts\n'
    } > "$journal_pending"
    chmod 0600 "$journal_pending"
    if ln "$journal_pending" "$receipt"; then :; else
        child_status=$?
        fail "upgrade journal append failed with status $child_status" "$child_status"
    fi
    rm -f "$journal_pending"
    journal_pending=
}

read_current_release() {
    current_link="$release_root/current"
    if test ! -e "$current_link" && test ! -L "$current_link"; then
        printf 'none\n'
        return 0
    fi
    test -L "$current_link" || fail "current release pointer is not a symbolic link"
    current_target=$(readlink "$current_link")
    case "$current_target" in releases/*) current_id=${current_target#releases/} ;; *) fail "current release pointer target is invalid" ;; esac
    case "$current_id" in *[!0-9A-Fa-f]*|'') fail "current release identity is invalid" ;; esac
    test "${#current_id}" -eq 64 || fail "current release identity is invalid"
    printf '%s\n' "$current_id"
}

switch_current() {
    destination=$1
    pointer_pending="$release_root/.current.$release_id.$$"
    test ! -e "$pointer_pending" && test ! -L "$pointer_pending" || fail "temporary release pointer already exists"
    ln -s "releases/$destination" "$pointer_pending" || fail "temporary release pointer creation failed"
    "$fsync_program" -f "$release_root/releases/$destination" || fail "release directory fsync failed"
    if mv -fT "$pointer_pending" "$release_root/current" 2>/dev/null; then :
    elif mv -fh "$pointer_pending" "$release_root/current"; then :
    else fail "current release pointer switch failed"
    fi
    pointer_pending=
    "$fsync_program" -f "$release_root" || fail "release root fsync failed"
}

record_step 00-verified signed_manifest "$release_id"
current_release=$(read_current_release)
if test "$current_release" = none; then
    test "${FAULTKEEP_ALLOW_INITIAL_INSTALL:-0}" = 1 || fail "no authenticated current release exists; initial install was not authorized"
else
    if current_verified=$(FAULTKEEP_RELEASE_INVENTORY="$inventory" "$verify_program" --installed "$release_root/releases/$current_release"); then :; else
        child_status=$?
        fail "current release verification failed with status $child_status" "$child_status"
    fi
    test "$current_verified" = "release_id=$current_release" || fail "current release verifier returned an invalid identity"
fi

if preflight_result=$("$preflight_program" upgrade "$current_release" "$release_id" "$bundle"); then :; else
    child_status=$?
    fail "upgrade compatibility preflight failed with status $child_status" "$child_status"
fi
test "$preflight_result" = compatible:rollback-safe || fail "upgrade compatibility preflight did not authorize a rollback-safe transition"
record_step 10-preflight compatibility rollback-safe

release_directory="$release_root/releases/$release_id"
if test ! -e "$release_directory"; then
    staging=$(mktemp -d "$release_root/releases/.staging-$release_id.XXXXXX")
    mkdir -m 0755 "$staging/bin"
    while IFS= read -r binary; do
        install -m 0555 "$bundle/$binary" "$staging/bin/$binary"
        "$fsync_program" -f "$staging/bin/$binary" || fail "installed binary fsync failed"
    done < "$inventory"
    install -m 0444 "$bundle/SHA256SUMS" "$staging/SHA256SUMS"
    install -m 0444 "$bundle/SHA256SUMS.sig" "$staging/SHA256SUMS.sig"
    install -m 0444 "$bundle/provenance.json" "$staging/provenance.json"
    install -m 0444 "$bundle/sbom.cdx.json" "$staging/sbom.cdx.json"
    if provenance_sha256=$(sha256_file "$staging/provenance.json"); then :; else fail "installed provenance digest failed"; fi
    {
        printf 'format_version=1\n'
        printf 'release_id=%s\n' "$release_id"
        printf 'authentication=signed-manifest\n'
        printf 'manifest_sha256=%s\n' "$release_id"
        printf 'provenance_sha256=%s\n' "$provenance_sha256"
    } > "$staging/release.receipt"
    chmod 0444 "$staging/release.receipt"
    "$fsync_program" -f "$staging/SHA256SUMS" || fail "release metadata fsync failed"
    "$fsync_program" -f "$staging/SHA256SUMS.sig" || fail "release signature fsync failed"
    "$fsync_program" -f "$staging/provenance.json" || fail "release provenance fsync failed"
    "$fsync_program" -f "$staging/sbom.cdx.json" || fail "release SBOM fsync failed"
    "$fsync_program" -f "$staging/release.receipt" || fail "release receipt fsync failed"
    chmod 0555 "$staging/bin" "$staging"
    "$fsync_program" -f "$staging" || fail "staged release fsync failed"
    mv "$staging" "$release_directory" || fail "immutable release publication failed"
    staging=
    "$fsync_program" -f "$release_root/releases" || fail "release directory publication fsync failed"
fi
if installed_output=$(FAULTKEEP_RELEASE_INVENTORY="$inventory" "$verify_program" --installed "$release_directory"); then :; else
    child_status=$?
    fail "installed release verification failed with status $child_status" "$child_status"
fi
test "$installed_output" = "release_id=$release_id" || fail "installed release verifier returned an invalid identity"
if receipt_sha256=$(sha256_file "$release_directory/release.receipt"); then :; else fail "release receipt digest failed"; fi
record_step 20-staged release_receipt_sha256 "$receipt_sha256"

if test ! -e "$journal/30-migrated.receipt"; then
    if migrate_result=$("$migrate_program" "$current_release" "$release_id"); then :; else
        child_status=$?
        fail "release migration failed with status $child_status" "$child_status"
    fi
    test "$migrate_result" = migrated || fail "release migration helper did not report completion"
fi
record_step 30-migrated migration_state migrated

planned_receipt="$journal/35-switch-planned.receipt"
if test -e "$planned_receipt"; then
    previous_release=$(sed -n 's/^previous_release=//p' "$planned_receipt")
    test -n "$previous_release" || fail "upgrade switch plan is incomplete"
else
    previous_release=$(read_current_release)
    record_step 35-switch-planned previous_release "$previous_release"
fi
test "$previous_release" = none || test -d "$release_root/releases/$previous_release" || fail "previous release is unavailable"

active_release=$(read_current_release)
if test "$active_release" != "$release_id"; then
    test "$active_release" = "$previous_release" || fail "current release changed outside the upgrade journal"
    switch_current "$release_id"
fi
record_step 40-switched previous_release "$previous_release"

rollback_after_failure() {
    failure_status=$1
    failure_step=$2
    if test "$previous_release" = none; then
        fail "$failure_step failed and no prior release is available" "$failure_status"
    fi
    if "$rollback_program" "$previous_release"; then
        record_step 99-rolled-back failed_step "$failure_step"
        fail "$failure_step failed; the prior verified release was restored" "$failure_status"
    else
        rollback_status=$?
        fail "$failure_step failed and rollback failed with status $rollback_status" "$rollback_status"
    fi
}

for service in controller syncer agent router gateway; do
    step_name="50-$service"
    binary="faultkeep-$service"
    executable="$release_directory/bin/$binary"
    if executable_sha256=$(sha256_file "$executable"); then :; else fail "installed executable digest failed"; fi
    if test ! -e "$journal/$step_name.receipt"; then
        if service_result=$("$service_program" activate "$service" "$executable" "$executable_sha256"); then :; else
            child_status=$?
            rollback_after_failure "$child_status" "$step_name"
        fi
        test "$service_result" = "running_sha256=$executable_sha256" || rollback_after_failure 1 "$step_name"
    fi
    record_step "$step_name" running_sha256 "$executable_sha256"
done

if test ! -e "$journal/90-healthy.receipt"; then
    if health_result=$("$health_program" "$release_id"); then :; else
        child_status=$?
        rollback_after_failure "$child_status" 90-healthy
    fi
    test "$health_result" = healthy || rollback_after_failure 1 90-healthy
fi
record_step 90-healthy health healthy
record_step 95-complete active_release "$release_id"

trap - EXIT HUP INT TERM
printf 'active_release=%s journal=%s\n' "$release_id" "$journal"
