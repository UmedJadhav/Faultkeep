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

if test "$#" -eq 2; then
    service=$1
    revision=$2
    connection=${FAULTKEEP_CONNECTION_CONFIG:-/etc/faultkeep/operator-connection.toml}
    test -r "$connection" || fail "operator connection config is unreadable" 2
    if faultkeepctl --connection-config "$connection" rollback --service "$service" --revision "$revision"; then :; else
        child_status=$?
        fail "service revision rollback failed with status $child_status" "$child_status"
    fi
    if faultkeepctl --connection-config "$connection" status --wait-ready --timeout 300; then exit 0; else
        child_status=$?
        fail "service revision rollback readiness failed with status $child_status" "$child_status"
    fi
fi
test "$#" -eq 1 || fail "usage: faultkeep-rollback RELEASE_ID | faultkeep-rollback SERVICE REVISION" 2
target_release=$1
case "$target_release" in *[!0-9A-Fa-f]*|'') fail "rollback release identity is invalid" 2 ;; esac
test "${#target_release}" -eq 64 || fail "rollback release identity is invalid" 2

release_root=${FAULTKEEP_RELEASE_ROOT:-/usr/lib/faultkeep}
journal_root=${FAULTKEEP_UPGRADE_JOURNAL_ROOT:-/var/lib/faultkeep/upgrade-journal}
inventory=${FAULTKEEP_RELEASE_INVENTORY:-/usr/share/faultkeep/runtime-binaries.list}
verify_program=${FAULTKEEP_VERIFY_RELEASE_PROGRAM:-/usr/libexec/faultkeep-verify-release}
preflight_program=${FAULTKEEP_RELEASE_PREFLIGHT_PROGRAM:-}
service_program=${FAULTKEEP_RELEASE_SERVICE_PROGRAM:-}
health_program=${FAULTKEEP_RELEASE_HEALTH_PROGRAM:-}
fsync_program=${FAULTKEEP_FSYNC_PROGRAM:-$(command -v sync || true)}
for helper in "$verify_program" "$preflight_program" "$service_program" "$health_program" "$fsync_program"; do
    require_helper "$helper"
done
test -d "$release_root" && test ! -L "$release_root" || fail "release root is unavailable or unsafe" 2
test -d "$journal_root" && test ! -L "$journal_root" || fail "upgrade journal root is unavailable or unsafe" 2
test -f "$inventory" && test ! -L "$inventory" || fail "release inventory is unavailable or unsafe" 2

read_current_release() {
    test -L "$release_root/current" || fail "current release pointer is unavailable or unsafe"
    current_target=$(readlink "$release_root/current")
    case "$current_target" in releases/*) current_id=${current_target#releases/} ;; *) fail "current release pointer target is invalid" ;; esac
    case "$current_id" in *[!0-9A-Fa-f]*|'') fail "current release identity is invalid" ;; esac
    test "${#current_id}" -eq 64 || fail "current release identity is invalid"
    printf '%s\n' "$current_id"
}

verify_installed() {
    expected=$1
    if verify_output=$(FAULTKEEP_RELEASE_INVENTORY="$inventory" "$verify_program" --installed "$release_root/releases/$expected"); then :; else
        child_status=$?
        fail "installed release verification failed with status $child_status" "$child_status"
    fi
    test "$verify_output" = "release_id=$expected" || fail "installed release verifier returned an invalid identity"
}

active_release=$(read_current_release)
source_release=$active_release
journal=
if test "$active_release" = "$target_release"; then
    for candidate in "$journal_root"/rollback-*-$target_release; do
        test -d "$candidate" || continue
        test -f "$candidate/10-switch-planned.receipt" || continue
        test ! -f "$candidate/90-complete.receipt" || continue
        test -z "$journal" || fail "multiple resumable rollback journals match the active release"
        journal=$candidate
        source_release=$(sed -n 's/^source_release=//p' "$candidate/10-switch-planned.receipt")
    done
    test -n "$journal" || fail "requested rollback release is already active"
else
    journal="$journal_root/rollback-$active_release-$target_release"
fi
case "$source_release" in *[!0-9A-Fa-f]*|'') fail "rollback source release identity is invalid" ;; esac
test "${#source_release}" -eq 64 || fail "rollback source release identity is invalid"
workflow_id="rollback-$source_release-$target_release"
test "$journal" = "$journal_root/$workflow_id" || fail "resumable rollback journal identity is invalid"
if test ! -e "$journal"; then mkdir -m 0700 "$journal" || fail "rollback journal creation failed"; fi
test -d "$journal" && test ! -L "$journal" || fail "rollback journal is unavailable or unsafe"
verify_installed "$source_release"
verify_installed "$target_release"

rollback_steps='00-preflight 10-switch-planned 20-switched 30-gateway 30-router 30-agent 30-syncer 30-controller 80-healthy 90-complete'
gap_seen=0
for existing_step in $rollback_steps; do
    existing_receipt="$journal/$existing_step.receipt"
    if test -e "$existing_receipt"; then
        test "$gap_seen" -eq 0 || fail "rollback journal has an invalid step ordering"
        test -f "$existing_receipt" && test ! -L "$existing_receipt" || fail "rollback journal contains an unsafe receipt"
        set -- $(wc -l < "$existing_receipt")
        test "$1" -eq 8 || fail "rollback journal receipt field count is invalid"
        grep -Fqx 'format_version=1' "$existing_receipt" || fail "rollback journal format is invalid"
        grep -Fqx "workflow_id=$workflow_id" "$existing_receipt" || fail "rollback journal workflow binding is invalid"
        grep -Fqx "step=$existing_step" "$existing_receipt" || fail "rollback journal step binding is invalid"
        grep -Fqx "source_release=$source_release" "$existing_receipt" || fail "rollback journal source binding is invalid"
        grep -Fqx "target_release=$target_release" "$existing_receipt" || fail "rollback journal target binding is invalid"
    else
        gap_seen=1
    fi
done

journal_pending=
pointer_pending=
cleanup() {
    test -z "$journal_pending" || rm -f "$journal_pending"
    test -z "$pointer_pending" || rm -f "$pointer_pending"
}
trap cleanup EXIT HUP INT TERM

record_step() {
    step_name=$1
    detail_name=$2
    detail_value=$3
    receipt="$journal/$step_name.receipt"
    if test -e "$receipt"; then
        test -f "$receipt" && test ! -L "$receipt" || fail "rollback journal contains an unsafe receipt"
        set -- $(wc -l < "$receipt")
        test "$1" -eq 8 || fail "rollback journal receipt field count is invalid"
        grep -Fqx 'format_version=1' "$receipt" || fail "rollback journal format is invalid"
        grep -Fqx "workflow_id=$workflow_id" "$receipt" || fail "rollback journal workflow binding is invalid"
        grep -Fqx "step=$step_name" "$receipt" || fail "rollback journal step binding is invalid"
        grep -Fqx "source_release=$source_release" "$receipt" || fail "rollback journal source binding is invalid"
        grep -Fqx "target_release=$target_release" "$receipt" || fail "rollback journal target binding is invalid"
        grep -Fqx "$detail_name=$detail_value" "$receipt" || fail "rollback journal evidence binding is invalid"
        return 0
    fi
    completed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    journal_pending=$(mktemp "$journal/.pending-$step_name.XXXXXX")
    {
        printf 'format_version=1\n'
        printf 'workflow_id=%s\n' "$workflow_id"
        printf 'step=%s\n' "$step_name"
        printf 'source_release=%s\n' "$source_release"
        printf 'target_release=%s\n' "$target_release"
        printf '%s=%s\n' "$detail_name" "$detail_value"
        printf 'completed_at=%s\n' "$completed_at"
        printf 'journal_format=append-only-receipts\n'
    } > "$journal_pending"
    chmod 0600 "$journal_pending"
    if ln "$journal_pending" "$receipt"; then :; else
        child_status=$?
        fail "rollback journal append failed with status $child_status" "$child_status"
    fi
    rm -f "$journal_pending"
    journal_pending=
}

switch_current() {
    destination=$1
    pointer_pending="$release_root/.current.rollback.$$"
    test ! -e "$pointer_pending" && test ! -L "$pointer_pending" || fail "temporary release pointer already exists"
    ln -s "releases/$destination" "$pointer_pending" || fail "temporary release pointer creation failed"
    "$fsync_program" -f "$release_root/releases/$destination" || fail "rollback release directory fsync failed"
    if mv -fT "$pointer_pending" "$release_root/current" 2>/dev/null; then :
    elif mv -fh "$pointer_pending" "$release_root/current"; then :
    else fail "rollback release pointer switch failed"
    fi
    pointer_pending=
    "$fsync_program" -f "$release_root" || fail "release root fsync failed"
}

if preflight_result=$("$preflight_program" rollback "$source_release" "$target_release" "$release_root/releases/$target_release"); then :; else
    child_status=$?
    fail "rollback compatibility preflight failed with status $child_status" "$child_status"
fi
test "$preflight_result" = compatible:rollback-safe || fail "rollback compatibility preflight did not authorize the transition"
record_step 00-preflight compatibility rollback-safe
record_step 10-switch-planned source_release "$source_release"
if test "$(read_current_release)" != "$target_release"; then
    test "$(read_current_release)" = "$source_release" || fail "current release changed outside the rollback journal"
    switch_current "$target_release"
fi
record_step 20-switched active_release "$target_release"

restore_source_after_failure() {
    failure_status=$1
    failure_step=$2
    switch_current "$source_release"
    source_directory="$release_root/releases/$source_release"
    for recovery_service in gateway router agent syncer controller; do
        recovery_binary="faultkeep-$recovery_service"
        recovery_executable="$source_directory/bin/$recovery_binary"
        if recovery_sha256=$(sha256_file "$recovery_executable"); then :; else fail "source recovery digest failed"; fi
        "$service_program" recover "$recovery_service" "$recovery_executable" "$recovery_sha256" >/dev/null \
            || fail "$failure_step failed and source recovery failed"
    done
    fail "$failure_step failed; the source release was restored" "$failure_status"
}

target_directory="$release_root/releases/$target_release"
for service in gateway router agent syncer controller; do
    step_name="30-$service"
    binary="faultkeep-$service"
    executable="$target_directory/bin/$binary"
    if executable_sha256=$(sha256_file "$executable"); then :; else fail "rollback executable digest failed"; fi
    if test ! -e "$journal/$step_name.receipt"; then
        if service_result=$("$service_program" rollback "$service" "$executable" "$executable_sha256"); then :; else
            child_status=$?
            restore_source_after_failure "$child_status" "$step_name"
        fi
        test "$service_result" = "running_sha256=$executable_sha256" || restore_source_after_failure 1 "$step_name"
    fi
    record_step "$step_name" running_sha256 "$executable_sha256"
done

if test ! -e "$journal/80-healthy.receipt"; then
    if health_result=$("$health_program" "$target_release"); then :; else
        child_status=$?
        restore_source_after_failure "$child_status" 80-healthy
    fi
    test "$health_result" = healthy || restore_source_after_failure 1 80-healthy
fi
record_step 80-healthy health healthy
record_step 90-complete active_release "$target_release"

trap - EXIT HUP INT TERM
printf 'active_release=%s journal=%s\n' "$target_release" "$journal"
