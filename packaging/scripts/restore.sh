#!/bin/sh
set -eu

umask 077

fail() {
    echo "$1" >&2
    exit "${2:-1}"
}

run_child() {
    description=$1
    shift
    if "$@"; then
        return 0
    else
        child_status=$?
        echo "$description failed with status $child_status" >&2
        return "$child_status"
    fi
}

sha256_file() {
    if digest_output=$(openssl dgst -sha256 "$1"); then :; else
        child_status=$?
        echo "digest failed with status $child_status" >&2
        return "$child_status"
    fi
    digest=${digest_output##* }
    case "$digest" in *[!0-9A-Fa-f]*|'') return 1 ;; esac
    test "${#digest}" -eq 64 || return 1
    printf '%s\n' "$digest"
}

manifest_field() {
    manifest_line=$(sed -n "${2}p" "$1")
    case "$manifest_line" in
        "$3="*) printf '%s\n' "${manifest_line#*=}" ;;
        *) fail "verified manifest is malformed" ;;
    esac
}

receipt_field() {
    receipt_value=$(sed -n "s/^$2=//p" "$1")
    test -n "$receipt_value" || fail "restore journal receipt is incomplete"
    printf '%s\n' "$receipt_value"
}

backup=
target_database=
journal_root=
fencing_proof=
cutover_state=
expected_schema=
expected_release=
while test "$#" -gt 0; do
    option=$1
    shift
    test "$#" -gt 0 || fail "missing value for $option" 2
    value=$1
    shift
    case "$option" in
        --backup) backup=$value ;;
        --target-database) target_database=$value ;;
        --journal-root) journal_root=$value ;;
        --fencing-proof) fencing_proof=$value ;;
        --cutover-state) cutover_state=$value ;;
        --expected-schema) expected_schema=$value ;;
        --expected-release) expected_release=$value ;;
        *) fail "unknown restore option: $option" 2 ;;
    esac
done

usage='usage: faultkeep-restore --backup PATH --target-database NAME --journal-root DIRECTORY --fencing-proof PATH --cutover-state PATH --expected-schema VERSION --expected-release VERSION'
test -n "$backup" && test -n "$target_database" && test -n "$journal_root" \
    && test -n "$fencing_proof" && test -n "$cutover_state" \
    && test -n "$expected_schema" && test -n "$expected_release" || fail "$usage" 2
case "$target_database" in *[!A-Za-z0-9_-]*|'') fail "target database name is invalid" 2 ;; esac
case "$expected_schema" in *[!A-Za-z0-9._+-]*|'') fail "expected schema is invalid" 2 ;; esac
case "$expected_release" in *[!A-Za-z0-9._+-]*|'') fail "expected release is invalid" 2 ;; esac
for absolute_path in "$backup" "$journal_root" "$fencing_proof" "$cutover_state"; do
    case "$absolute_path" in /*) ;; *) fail "restore paths must be absolute" 2 ;; esac
done
test -f "$backup" && test ! -L "$backup" || fail "backup is not a safe regular file" 2
test -f "$fencing_proof" && test ! -L "$fencing_proof" || fail "fencing proof is not a safe regular file" 2
test -d "$journal_root" && test ! -L "$journal_root" || fail "journal root is unavailable or unsafe" 2
cutover_parent=$(dirname "$cutover_state")
test -d "$cutover_parent" && test ! -L "$cutover_parent" || fail "cutover state parent is unavailable or unsafe" 2

test -r "${PGPASSFILE:-}" || fail "direct restore PGPASSFILE credential is required" 2
test -n "${PGHOST:-}" || fail "PGHOST is required" 2
test -n "${PGPORT:-}" || fail "PGPORT is required" 2
test -n "${PGUSER:-}" || fail "PGUSER is required" 2
test "${PGSSLMODE:-}" = verify-full || fail "PGSSLMODE must be verify-full" 2
test -r "${PGSSLROOTCERT:-}" || fail "PGSSLROOTCERT is required" 2
test -z "${PGPASSWORD:-}" || fail "PGPASSWORD is forbidden; use PGPASSFILE" 2

verify_program=${FAULTKEEP_VERIFY_BACKUP_PROGRAM:-/usr/libexec/faultkeep-verify-backup}
isolation_program=${FAULTKEEP_ISOLATION_CHECK_PROGRAM:-}
fencing_program=${FAULTKEEP_FENCING_VERIFY_PROGRAM:-}
for program in "$verify_program" "$isolation_program" "$fencing_program"; do
    case "$program" in /*) ;; *) fail "restore helper programs must be absolute" 2 ;; esac
    test -x "$program" && test ! -L "$program" || fail "restore helper program is unavailable or unsafe" 2
done
for required_program in openssl pg_restore psql; do
    command -v "$required_program" >/dev/null 2>&1 || fail "$required_program is required" 2
done

work=$(mktemp -d "${TMPDIR:-/tmp}/faultkeep-restore.XXXXXX")
cutover_pending=
journal_pending=
counts_pending=
cleanup() {
    rm -rf "$work"
    test -z "$cutover_pending" || rm -f "$cutover_pending"
    test -z "$journal_pending" || rm -f "$journal_pending"
    test -z "$counts_pending" || rm -f "$counts_pending"
}
trap cleanup EXIT HUP INT TERM
extracted="$work/verified"
run_child "backup verification" "$verify_program" --extract-to "$extracted" "$backup" >/dev/null
grep -Fqx verified "$extracted/.complete" || fail "verified extraction is incomplete"
manifest="$extracted/manifest"
dump="$extracted/database.dump"

backup_id=$(manifest_field "$manifest" 2 backup_id)
source_incarnation=$(manifest_field "$manifest" 3 cluster_incarnation)
schema_version=$(manifest_field "$manifest" 4 schema_version)
release_version=$(manifest_field "$manifest" 5 release_version)
recovery_target=$(manifest_field "$manifest" 8 recovery_target)
test "$schema_version" = "$expected_schema" || fail "backup schema does not match the requested target schema"
test "$release_version" = "$expected_release" || fail "backup release does not match the requested target release"

if backup_sha256=$(sha256_file "$backup"); then :; else fail "backup digest failed"; fi
if manifest_sha256=$(sha256_file "$manifest"); then :; else fail "manifest digest failed"; fi
if proof_sha256=$(sha256_file "$fencing_proof"); then :; else fail "fencing proof digest failed"; fi
if ca_sha256=$(sha256_file "$PGSSLROOTCERT"); then :; else fail "database trust root digest failed"; fi
target_descriptor="$work/target"
{
    printf 'host=%s\n' "$PGHOST"
    printf 'port=%s\n' "$PGPORT"
    printf 'user=%s\n' "$PGUSER"
    printf 'database=%s\n' "$target_database"
    printf 'sslmode=%s\n' "$PGSSLMODE"
    printf 'sslrootcert_sha256=%s\n' "$ca_sha256"
} > "$target_descriptor"
if target_fingerprint=$(sha256_file "$target_descriptor"); then :; else fail "target fingerprint failed"; fi
workflow_id="$backup_id-$target_fingerprint"
journal="$journal_root/restore-$workflow_id"
if test ! -e "$journal"; then
    if mkdir -m 0700 "$journal"; then :; else
        child_status=$?
        fail "restore journal creation failed with status $child_status" "$child_status"
    fi
fi
test -d "$journal" && test ! -L "$journal" || fail "restore journal is unavailable or unsafe"

receipt_steps='00-preflight 10-verified 20-restored 30-validated 40-fenced 50-incarnation 60-reconciled 70-cutover-ready'
gap_seen=0
for step in $receipt_steps; do
    receipt="$journal/$step.receipt"
    if test -e "$receipt"; then
        test "$gap_seen" -eq 0 || fail "restore journal has an invalid step ordering"
        test -f "$receipt" && test ! -L "$receipt" || fail "restore journal contains an unsafe receipt"
        set -- $(wc -l < "$receipt")
        test "$1" -eq 7 || fail "restore journal receipt field count is invalid"
        grep -Fqx 'format_version=1' "$receipt" || fail "restore journal format is invalid"
        grep -Fqx "workflow_id=$workflow_id" "$receipt" || fail "restore journal workflow binding is invalid"
        grep -Fqx "step=$step" "$receipt" || fail "restore journal step binding is invalid"
        grep -Fqx "backup_sha256=$backup_sha256" "$receipt" || fail "restore journal backup binding is invalid"
        grep -Fqx "target_fingerprint=$target_fingerprint" "$receipt" || fail "restore journal target binding is invalid"
    else
        gap_seen=1
    fi
done

record_step() {
    step=$1
    detail_name=$2
    detail_value=$3
    receipt="$journal/$step.receipt"
    if test -e "$receipt"; then
        grep -Fqx "$detail_name=$detail_value" "$receipt" || fail "restore journal evidence binding is invalid"
        return 0
    fi
    completed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    journal_pending=$(mktemp "$journal/.pending-$step.XXXXXX")
    {
        printf 'format_version=1\n'
        printf 'workflow_id=%s\n' "$workflow_id"
        printf 'step=%s\n' "$step"
        printf 'backup_sha256=%s\n' "$backup_sha256"
        printf 'target_fingerprint=%s\n' "$target_fingerprint"
        printf '%s=%s\n' "$detail_name" "$detail_value"
        printf 'completed_at=%s\n' "$completed_at"
    } > "$journal_pending"
    chmod 0600 "$journal_pending"
    if ln "$journal_pending" "$receipt"; then :; else
        child_status=$?
        fail "restore journal append failed with status $child_status" "$child_status"
    fi
    rm -f "$journal_pending"
    journal_pending=
}

if isolation_result=$("$isolation_program" "$target_fingerprint"); then :; else
    child_status=$?
    fail "isolated target verification failed with status $child_status" "$child_status"
fi
test "$isolation_result" = isolated || fail "isolated target verification did not attest isolation"

preflight_receipt="$journal/00-preflight.receipt"
if test ! -e "$preflight_receipt"; then
    empty_sql="SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE relnamespace NOT IN ('pg_catalog','information_schema') AND relkind IN ('r','p','S','v','m','f')) THEN 1 ELSE 0 END /* faultkeep_empty_target */;"
    if empty_result=$(psql -X --set=ON_ERROR_STOP=1 --tuples-only --no-align --dbname "$target_database" --command "$empty_sql"); then :; else
        child_status=$?
        fail "isolated target preflight failed with status $child_status" "$child_status"
    fi
    test "$empty_result" = 1 || fail "restore target is not empty"
fi
record_step 00-preflight isolation_attestation isolated
record_step 10-verified manifest_sha256 "$manifest_sha256"

if test ! -e "$journal/20-restored.receipt"; then
    empty_sql="SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE relnamespace NOT IN ('pg_catalog','information_schema') AND relkind IN ('r','p','S','v','m','f')) THEN 1 ELSE 0 END /* faultkeep_empty_target */;"
    if empty_result=$(psql -X --set=ON_ERROR_STOP=1 --tuples-only --no-align --dbname "$target_database" --command "$empty_sql"); then :; else
        child_status=$?
        fail "isolated target recheck failed with status $child_status" "$child_status"
    fi
    test "$empty_result" = 1 || fail "uncheckpointed restore target is not empty; discard it and restart with a fresh isolated target"
    run_child "database restore" pg_restore --exit-on-error --no-owner --no-privileges --dbname "$target_database" "$dump"
fi
if dump_sha256=$(sha256_file "$dump"); then :; else fail "verified dump digest failed"; fi
record_step 20-restored dump_sha256 "$dump_sha256"

schema_sql='SELECT COALESCE(max(version), 0) FROM schema_migrations /* faultkeep_schema_version */;'
if restored_schema=$(psql -X --set=ON_ERROR_STOP=1 --tuples-only --no-align --dbname "$target_database" --command "$schema_sql"); then :; else
    child_status=$?
    fail "restored schema validation failed with status $child_status" "$child_status"
fi
test "$restored_schema" = "$expected_schema" || fail "restored schema version is incompatible"

invariant_sql="SELECT ((SELECT count(*) FROM control_resources r WHERE r.resource_kind <> 'project' AND NOT EXISTS (SELECT 1 FROM control_resources p WHERE p.resource_id=r.project_id AND p.resource_kind='project')) + (SELECT count(*) FROM placement_reports r LEFT JOIN placements p ON p.placement_id=r.placement_id WHERE p.placement_id IS NULL) + (SELECT count(*) FROM port_reservations r LEFT JOIN placements p ON p.placement_id=r.placement_id WHERE p.placement_id IS NULL) + (SELECT count(*) FROM (SELECT body FROM control_resources ORDER BY resource_id LIMIT 100) sample WHERE jsonb_typeof(body) <> 'object')) /* faultkeep_invariant_failures */;"
if invariant_failures=$(psql -X --set=ON_ERROR_STOP=1 --tuples-only --no-align --dbname "$target_database" --command "$invariant_sql"); then :; else
    child_status=$?
    fail "restored invariant validation failed with status $child_status" "$child_status"
fi
test "$invariant_failures" = 0 || fail "restored database violates logical invariants"

counts_sql="SELECT resource_kind || '=' || count(*) FROM control_resources GROUP BY resource_kind ORDER BY resource_kind /* faultkeep_resource_counts */;"
counts_pending=$(mktemp "$journal/.pending-resource-counts.XXXXXX")
if psql -X --set=ON_ERROR_STOP=1 --tuples-only --no-align --dbname "$target_database" --command "$counts_sql" > "$counts_pending"; then :; else
    child_status=$?
    fail "restored resource count validation failed with status $child_status" "$child_status"
fi
test -s "$counts_pending" || fail "restored resource count evidence is empty"
counts_evidence="$journal/30-resource-counts"
if test -e "$counts_evidence"; then
    cmp -s "$counts_pending" "$counts_evidence" || fail "restored resource counts changed during resume"
else
    if ln "$counts_pending" "$counts_evidence"; then :; else
        child_status=$?
        fail "resource count evidence append failed with status $child_status" "$child_status"
    fi
fi
rm -f "$counts_pending"
counts_pending=
if counts_sha256=$(sha256_file "$counts_evidence"); then :; else fail "resource count evidence digest failed"; fi
record_step 30-validated resource_counts_sha256 "$counts_sha256"

if fencing_result=$("$fencing_program" "$fencing_proof" "$target_fingerprint"); then :; else
    child_status=$?
    fail "old-environment fencing verification failed with status $child_status" "$child_status"
fi
test "$fencing_result" = fenced || fail "old-environment fencing proof was not accepted"
record_step 40-fenced fencing_proof_sha256 "$proof_sha256"

incarnation_receipt="$journal/50-incarnation.receipt"
if test -e "$incarnation_receipt"; then
    new_incarnation=$(receipt_field "$incarnation_receipt" new_incarnation)
else
    if new_incarnation=$(openssl rand -hex 32); then :; else
        child_status=$?
        fail "cluster incarnation generation failed with status $child_status" "$child_status"
    fi
    test "$new_incarnation" != "$source_incarnation" || fail "new cluster incarnation is not fresh"
    record_step 50-incarnation new_incarnation "$new_incarnation"
fi
test "${#new_incarnation}" -eq 64 || fail "journaled cluster incarnation is invalid"
case "$new_incarnation" in *[!0-9A-Fa-f]*) fail "journaled cluster incarnation is invalid" ;; esac

if test ! -e "$journal/60-reconciled.receipt"; then
    reconcile_sql="BEGIN; UPDATE cluster_state SET incarnation='$new_incarnation' WHERE singleton=true; DELETE FROM leader_lease; DELETE FROM controller_members; UPDATE node_sessions SET state='deleted', last_heartbeat_at=clock_timestamp(); UPDATE placement_reports SET state='stopped', detail_code='restore_reenrollment_required', ready_since_at=NULL; COMMIT; /* faultkeep_restore_reconcile */"
    run_child "restored authority reconciliation" psql -X --set=ON_ERROR_STOP=1 --dbname "$target_database" --command "$reconcile_sql" >/dev/null
fi
incarnation_sql="SELECT incarnation FROM cluster_state WHERE singleton=true /* faultkeep_cluster_incarnation */;"
if stored_incarnation=$(psql -X --set=ON_ERROR_STOP=1 --tuples-only --no-align --dbname "$target_database" --command "$incarnation_sql"); then :; else
    child_status=$?
    fail "restored cluster incarnation validation failed with status $child_status" "$child_status"
fi
test "$stored_incarnation" = "$new_incarnation" || fail "restored cluster incarnation does not match the restore journal"
record_step 60-reconciled reenrollment_required true

cutover_pending=$(mktemp "$cutover_parent/.faultkeep-cutover.XXXXXX")
completed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
{
    printf 'format_version=1\n'
    printf 'state=cutover-ready\n'
    printf 'workflow_id=%s\n' "$workflow_id"
    printf 'backup_id=%s\n' "$backup_id"
    printf 'source_cluster_incarnation=%s\n' "$source_incarnation"
    printf 'new_cluster_incarnation=%s\n' "$new_incarnation"
    printf 'target_fingerprint=%s\n' "$target_fingerprint"
    printf 'schema_version=%s\n' "$schema_version"
    printf 'release_version=%s\n' "$release_version"
    printf 'recovery_target=%s\n' "$recovery_target"
    printf 'fencing_proof_sha256=%s\n' "$proof_sha256"
    printf 'reenrollment_required=true\n'
    printf 'completed_at=%s\n' "$completed_at"
} > "$cutover_pending"

if test -e "$cutover_state"; then
    test -f "$cutover_state" && test ! -L "$cutover_state" || fail "existing cutover state is unsafe"
    set -- $(wc -l < "$cutover_state")
    test "$1" -eq 13 || fail "existing cutover state field count is invalid"
    grep -Fqx 'format_version=1' "$cutover_state" || fail "existing cutover state format is invalid"
    grep -Fqx 'state=cutover-ready' "$cutover_state" || fail "existing cutover state is not ready"
    grep -Fqx "workflow_id=$workflow_id" "$cutover_state" || fail "existing cutover state belongs to another restore"
    grep -Fqx "backup_id=$backup_id" "$cutover_state" || fail "existing cutover state backup binding is invalid"
    grep -Fqx "source_cluster_incarnation=$source_incarnation" "$cutover_state" || fail "existing cutover state source binding is invalid"
    grep -Fqx "new_cluster_incarnation=$new_incarnation" "$cutover_state" || fail "existing cutover state incarnation is invalid"
    grep -Fqx "target_fingerprint=$target_fingerprint" "$cutover_state" || fail "existing cutover state target binding is invalid"
    grep -Fqx "schema_version=$schema_version" "$cutover_state" || fail "existing cutover state schema binding is invalid"
    grep -Fqx "release_version=$release_version" "$cutover_state" || fail "existing cutover state release binding is invalid"
    grep -Fqx "recovery_target=$recovery_target" "$cutover_state" || fail "existing cutover state recovery target is invalid"
    grep -Fqx "fencing_proof_sha256=$proof_sha256" "$cutover_state" || fail "existing cutover state fencing binding is invalid"
    grep -Fqx 'reenrollment_required=true' "$cutover_state" || fail "existing cutover state re-enrollment binding is invalid"
else
    if ln "$cutover_pending" "$cutover_state"; then :; else
        child_status=$?
        fail "cutover state publication failed with status $child_status" "$child_status"
    fi
fi
rm -f "$cutover_pending"
cutover_pending=
if cutover_sha256=$(sha256_file "$cutover_state"); then :; else fail "cutover state digest failed"; fi
record_step 70-cutover-ready cutover_state_sha256 "$cutover_sha256"

trap - EXIT HUP INT TERM
rm -rf "$work"
printf 'cutover-ready state=%s journal=%s\n' "$cutover_state" "$journal"
