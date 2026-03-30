#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
fixture=$(mktemp -d "${TMPDIR:-/tmp}/faultkeep-backup-test.XXXXXX")
trap 'rm -rf "$fixture"' EXIT HUP INT TERM
mkdir -p "$fixture/bin" "$fixture/backups" "$fixture/tmp" "$fixture/journals" "$fixture/states"

printf '%s\n' 'schema_version = 1' > "$fixture/backup.toml"
printf '%s\n' placeholder > "$fixture/pgpass"
printf '%s\n' placeholder > "$fixture/ca.pem"
printf '%s\n' test-recipient > "$fixture/recipient"
printf '%s\n' test-recipient > "$fixture/identity"
printf '%s\n' wrong-recipient > "$fixture/wrong-identity"
printf '%s\n' cluster-source-1 > "$fixture/cluster-incarnation"
printf '%s\n' old-environment-fenced > "$fixture/fencing-proof"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$fixture/signing-key.pem" >/dev/null 2>&1
openssl pkey -in "$fixture/signing-key.pem" -pubout -out "$fixture/verify-key.pem" >/dev/null 2>&1
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$fixture/wrong-key.pem" >/dev/null 2>&1
openssl pkey -in "$fixture/wrong-key.pem" -pubout -out "$fixture/wrong-verify-key.pem" >/dev/null 2>&1

cat > "$fixture/bin/pg_dump" <<'SCRIPT'
#!/bin/sh
set -eu
test "${FAIL_PG_DUMP:-0}" = 0 || exit 17
output=
while test "$#" -gt 0; do
    case "$1" in
        --file) output=$2; shift 2 ;;
        *) shift ;;
    esac
done
test -n "$output"
printf '%s\n' valid-dump > "$output"
SCRIPT

cat > "$fixture/bin/age" <<'SCRIPT'
#!/bin/sh
set -eu
test "${FAIL_AGE:-0}" = 0 || exit 18
decrypt=0
recipient=
identity=
output=
input=
while test "$#" -gt 0; do
    case "$1" in
        -d) decrypt=1; shift ;;
        -r) recipient=$2; shift 2 ;;
        -i) identity=$2; shift 2 ;;
        -o) output=$2; shift 2 ;;
        *) input=$1; shift ;;
    esac
done
test -n "$output" && test -n "$input"
digest() {
    result=$(openssl dgst -sha256 "$1")
    printf '%s\n' "${result##* }"
}
if test "$decrypt" -eq 0; then
    payload_digest=$(digest "$input")
    printf 'AGE:%s:%s\n' "$recipient" "$payload_digest" > "$output"
    cat "$input" >> "$output"
else
    IFS=: read -r marker encrypted_recipient expected_digest < "$input"
    test "$marker" = AGE
    actual_identity=$(sed -n '1p' "$identity")
    test "$actual_identity" = "$encrypted_recipient" || exit 41
    temporary="$output.payload"
    tail -n +2 "$input" > "$temporary"
    actual_digest=$(digest "$temporary")
    test "$actual_digest" = "$expected_digest" || exit 42
    mv "$temporary" "$output"
fi
SCRIPT

cat > "$fixture/bin/pg_restore" <<'SCRIPT'
#!/bin/sh
set -eu
if test "${1:-}" = --list; then
    test "${FAIL_PG_RESTORE_LIST:-0}" = 0 || exit 19
    grep -Fqx valid-dump "$2"
    exit 0
fi
test -n "${FAKE_DB_STATE:-}"
test -n "${FAKE_RESTORE_COUNT:-}"
count=0
test ! -f "$FAKE_RESTORE_COUNT" || count=$(sed -n '1p' "$FAKE_RESTORE_COUNT")
count=$((count + 1))
printf '%s\n' "$count" > "$FAKE_RESTORE_COUNT"
printf '%s\n' partial > "$FAKE_DB_STATE"
test "${FAIL_DATABASE_RESTORE:-0}" = 0 || exit 27
printf '%s\n' restored > "$FAKE_DB_STATE"
SCRIPT

cat > "$fixture/bin/psql" <<'SCRIPT'
#!/bin/sh
set -eu
query=
while test "$#" -gt 0; do
    case "$1" in
        --command) query=$2; shift 2 ;;
        *) shift ;;
    esac
done
case "$query" in
    *faultkeep_empty_target*)
        if test -f "$FAKE_DB_STATE"; then printf '0\n'; else printf '1\n'; fi
        ;;
    *faultkeep_schema_version*)
        if test "${INTERRUPT_AT_SCHEMA:-0}" = 1; then
            kill -TERM "$PPID"
            exit 143
        fi
        printf '%s\n' "${FAKE_SCHEMA_VERSION:-13}"
        ;;
    *faultkeep_invariant_failures*) printf '%s\n' "${FAKE_INVARIANT_FAILURES:-0}" ;;
    *faultkeep_resource_counts*)
        printf 'function=2\nproject=1\nservice=3\n'
        ;;
    *faultkeep_restore_reconcile*)
        test "${FAIL_RECONCILE:-0}" = 0 || exit 28
        incarnation=$(printf '%s\n' "$query" | sed -n "s/.*incarnation='\([0-9A-Fa-f][0-9A-Fa-f]*\)'.*/\1/p")
        test "${#incarnation}" -eq 64
        printf '%s\n' "$incarnation" > "$FAKE_CLUSTER_INCARNATION_STATE"
        printf '%s\n' reconciled > "$FAKE_DB_STATE"
        ;;
    *faultkeep_cluster_incarnation*)
        test -s "$FAKE_CLUSTER_INCARNATION_STATE"
        sed -n '1p' "$FAKE_CLUSTER_INCARNATION_STATE"
        ;;
    *) exit 29 ;;
esac
SCRIPT

cat > "$fixture/bin/isolation-check" <<'SCRIPT'
#!/bin/sh
set -eu
test "$#" -eq 1
test "${FAIL_ISOLATION:-0}" = 0 || exit 31
printf '%s\n' isolated
SCRIPT

cat > "$fixture/bin/fencing-check" <<'SCRIPT'
#!/bin/sh
set -eu
test "$#" -eq 2
test "${FAIL_FENCING:-0}" = 0 || exit 32
grep -Fqx old-environment-fenced "$1"
printf '%s\n' fenced
SCRIPT

chmod 0700 "$fixture/bin/pg_dump" "$fixture/bin/age" "$fixture/bin/pg_restore" \
    "$fixture/bin/psql" "$fixture/bin/isolation-check" "$fixture/bin/fencing-check"

run_backup() {
    env \
        PATH="$fixture/bin:$PATH" \
        FAULTKEEP_DATABASE_NAME=faultkeep \
        PGPASSFILE="$fixture/pgpass" \
        FAULTKEEP_BACKUP_RECIPIENT_FILE="$fixture/recipient" \
        FAULTKEEP_BACKUP_SIGNING_KEY="$fixture/signing-key.pem" \
        FAULTKEEP_CLUSTER_INCARNATION_FILE="$fixture/cluster-incarnation" \
        FAULTKEEP_SCHEMA_VERSION=13 \
        FAULTKEEP_RELEASE_VERSION=1.2.3 \
        FAULTKEEP_BACKUP_DIRECTORY="$fixture/backups" \
        FAULTKEEP_BACKUP_SCRATCH_DIRECTORY="$fixture/tmp" \
        "$@" \
        "$root/packaging/scripts/faultkeep-backup" --config "$fixture/backup.toml"
}

run_verify() {
    identity=$1
    verify_key=$2
    shift 2
    env \
        PATH="$fixture/bin:$PATH" \
        TMPDIR="$fixture/tmp" \
        FAULTKEEP_BACKUP_IDENTITY="$identity" \
        FAULTKEEP_BACKUP_VERIFY_KEY="$verify_key" \
        "$@"
}

run_restore() {
    state=$1
    count=$2
    journal=$3
    cutover=$4
    target=$5
    shift 5
    env \
        PATH="$fixture/bin:$PATH" \
        TMPDIR="$fixture/tmp" \
        PGPASSFILE="$fixture/pgpass" \
        PGHOST=isolated.restore.test \
        PGPORT=5432 \
        PGUSER=faultkeep_restore \
        PGSSLMODE=verify-full \
        PGSSLROOTCERT="$fixture/ca.pem" \
        FAULTKEEP_BACKUP_IDENTITY="$fixture/identity" \
        FAULTKEEP_BACKUP_VERIFY_KEY="$fixture/verify-key.pem" \
        FAULTKEEP_VERIFY_BACKUP_PROGRAM="$root/packaging/scripts/faultkeep-verify-backup" \
        FAULTKEEP_ISOLATION_CHECK_PROGRAM="$fixture/bin/isolation-check" \
        FAULTKEEP_FENCING_VERIFY_PROGRAM="$fixture/bin/fencing-check" \
        FAKE_DB_STATE="$state" \
        FAKE_RESTORE_COUNT="$count" \
        FAKE_CLUSTER_INCARNATION_STATE="$state.cluster-incarnation" \
        "$@" \
        "$root/packaging/scripts/restore.sh" \
        --backup "$backup" \
        --target-database "$target" \
        --journal-root "$journal" \
        --fencing-proof "$fixture/fencing-proof" \
        --cutover-state "$cutover" \
        --expected-schema 13 \
        --expected-release 1.2.3
}

backup=$(run_backup)
test -s "$backup"
case "$backup" in "$fixture/backups"/database-*.tar.age) ;; *) exit 1 ;; esac
run_verify "$fixture/identity" "$fixture/verify-key.pem" \
    "$root/packaging/scripts/faultkeep-verify-backup" "$backup" >/dev/null
extract="$fixture/extracted"
run_verify "$fixture/identity" "$fixture/verify-key.pem" \
    "$root/packaging/scripts/faultkeep-verify-backup" --extract-to "$extract" "$backup" >/dev/null
test -s "$extract/database.dump" && test -s "$extract/manifest"
grep -Fqx 'cluster_incarnation=cluster-source-1' "$extract/manifest"
grep -Fqx 'schema_version=13' "$extract/manifest"
grep -Fqx 'release_version=1.2.3' "$extract/manifest"

before=$(find "$fixture/backups" -type f ! -name '.*' | wc -l | tr -d ' ')
set +e
run_backup FAIL_PG_DUMP=1 >/dev/null 2>&1
status=$?
set -e
test "$status" -eq 17
set +e
run_backup FAIL_AGE=1 >/dev/null 2>&1
status=$?
set -e
test "$status" -eq 18
after=$(find "$fixture/backups" -type f ! -name '.*' | wc -l | tr -d ' ')
test "$before" = "$after"
test -z "$(find "$fixture/backups" -type f -name '.*' -print -quit)"
test -z "$(find "$fixture/tmp" -mindepth 1 -print -quit)"

corrupt="$fixture/corrupt.tar.age"
cp "$backup" "$corrupt"
printf '%s\n' corrupt >> "$corrupt"
if run_verify "$fixture/identity" "$fixture/verify-key.pem" \
    "$root/packaging/scripts/faultkeep-verify-backup" "$corrupt" >/dev/null 2>&1; then
    echo "corrupt backup unexpectedly verified" >&2
    exit 1
fi
if run_verify "$fixture/wrong-identity" "$fixture/verify-key.pem" \
    "$root/packaging/scripts/faultkeep-verify-backup" "$backup" >/dev/null 2>&1; then
    echo "backup unexpectedly decrypted with the wrong identity" >&2
    exit 1
fi
if run_verify "$fixture/identity" "$fixture/wrong-verify-key.pem" \
    "$root/packaging/scripts/faultkeep-verify-backup" "$backup" >/dev/null 2>&1; then
    echo "backup unexpectedly authenticated with the wrong verification key" >&2
    exit 1
fi

mkdir "$fixture/hostile"
ln -s /etc/passwd "$fixture/hostile/database.dump"
printf '%s\n' hostile > "$fixture/hostile/manifest"
printf '%s\n' hostile > "$fixture/hostile/manifest.sig"
tar -cf "$fixture/hostile.tar" -C "$fixture/hostile" database.dump manifest manifest.sig
env PATH="$fixture/bin:$PATH" "$fixture/bin/age" -r test-recipient \
    -o "$fixture/hostile.tar.age" "$fixture/hostile.tar"
if run_verify "$fixture/identity" "$fixture/verify-key.pem" \
    "$root/packaging/scripts/faultkeep-verify-backup" "$fixture/hostile.tar.age" >/dev/null 2>&1; then
    echo "backup verifier unexpectedly accepted a symbolic-link archive member" >&2
    exit 1
fi

set +e
run_verify "$fixture/identity" "$fixture/verify-key.pem" FAIL_PG_RESTORE_LIST=1 \
    "$root/packaging/scripts/faultkeep-verify-backup" "$backup" >/dev/null 2>&1
status=$?
set -e
test "$status" -eq 19

mkdir "$fixture/journals/success"
run_restore "$fixture/states/success-db" "$fixture/states/success-count" \
    "$fixture/journals/success" "$fixture/states/success-cutover" isolated_success >/dev/null
grep -Fqx 'state=cutover-ready' "$fixture/states/success-cutover"
grep -Fqx 'reenrollment_required=true' "$fixture/states/success-cutover"
success_incarnation=$(sed -n 's/^new_cluster_incarnation=//p' "$fixture/states/success-cutover")
test "$success_incarnation" = "$(sed -n '1p' "$fixture/states/success-db.cluster-incarnation")"
test "$(sed -n '1p' "$fixture/states/success-count")" -eq 1
test "$(find "$fixture/journals/success" -name '*.receipt' | wc -l | tr -d ' ')" -eq 8
run_restore "$fixture/states/success-db" "$fixture/states/success-count" \
    "$fixture/journals/success" "$fixture/states/success-cutover" isolated_success >/dev/null
test "$(sed -n '1p' "$fixture/states/success-count")" -eq 1

mkdir "$fixture/journals/isolation"
if run_restore "$fixture/states/isolation-db" "$fixture/states/isolation-count" \
    "$fixture/journals/isolation" "$fixture/states/isolation-cutover" isolated_denied \
    FAIL_ISOLATION=1 >/dev/null 2>&1; then
    echo "restore unexpectedly used a target without isolation attestation" >&2
    exit 1
fi
test ! -e "$fixture/states/isolation-count"
test ! -e "$fixture/states/isolation-cutover"

mkdir "$fixture/journals/fencing"
if run_restore "$fixture/states/fencing-db" "$fixture/states/fencing-count" \
    "$fixture/journals/fencing" "$fixture/states/fencing-cutover" isolated_fencing \
    FAIL_FENCING=1 >/dev/null 2>&1; then
    echo "restore unexpectedly passed a rejected fencing proof" >&2
    exit 1
fi
test ! -e "$fixture/states/fencing-cutover"
test -z "$(find "$fixture/journals/fencing" -name '50-incarnation.receipt' -print -quit)"
run_restore "$fixture/states/fencing-db" "$fixture/states/fencing-count" \
    "$fixture/journals/fencing" "$fixture/states/fencing-cutover" isolated_fencing >/dev/null
test "$(sed -n '1p' "$fixture/states/fencing-count")" -eq 1

mkdir "$fixture/journals/resume"
set +e
run_restore "$fixture/states/resume-db" "$fixture/states/resume-count" \
    "$fixture/journals/resume" "$fixture/states/resume-cutover" isolated_resume \
    INTERRUPT_AT_SCHEMA=1 >/dev/null 2>&1
status=$?
set -e
test "$status" -ne 0
test -n "$(find "$fixture/journals/resume" -name '20-restored.receipt' -print -quit)"
test -z "$(find "$fixture/journals/resume" -name '30-validated.receipt' -print -quit)"
run_restore "$fixture/states/resume-db" "$fixture/states/resume-count" \
    "$fixture/journals/resume" "$fixture/states/resume-cutover" isolated_resume >/dev/null
test "$(sed -n '1p' "$fixture/states/resume-count")" -eq 1
test -s "$fixture/states/resume-cutover"

mkdir "$fixture/journals/partial"
set +e
run_restore "$fixture/states/partial-db" "$fixture/states/partial-count" \
    "$fixture/journals/partial" "$fixture/states/partial-cutover" isolated_partial \
    FAIL_DATABASE_RESTORE=1 >/dev/null 2>&1
status=$?
set -e
test "$status" -eq 27
test -z "$(find "$fixture/journals/partial" -name '20-restored.receipt' -print -quit)"
if run_restore "$fixture/states/partial-db" "$fixture/states/partial-count" \
    "$fixture/journals/partial" "$fixture/states/partial-cutover" isolated_partial >/dev/null 2>&1; then
    echo "restore unexpectedly resumed an uncheckpointed dirty target" >&2
    exit 1
fi
test "$(sed -n '1p' "$fixture/states/partial-count")" -eq 1

success_journal=$(find "$fixture/journals/success" -type d -name 'restore-*' -print -quit)
printf '%s\n' tampered=true >> "$success_journal/30-validated.receipt"
if run_restore "$fixture/states/success-db" "$fixture/states/success-count" \
    "$fixture/journals/success" "$fixture/states/success-cutover" isolated_success >/dev/null 2>&1; then
    echo "restore unexpectedly accepted a modified journal receipt" >&2
    exit 1
fi

if grep -Eq 'faultkeepctl|/v1/|https?://' "$root/packaging/scripts/restore.sh"; then
    echo "offline restore must not call a controller API" >&2
    exit 1
fi
test -z "$(find "$fixture/tmp" -mindepth 1 -print -quit)"
