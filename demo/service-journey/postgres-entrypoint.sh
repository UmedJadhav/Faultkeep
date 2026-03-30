#!/bin/sh
set -eu
: "${POSTGRES_PASSWORD:?ephemeral demo password required}"
bindir=/opt/postgresql/bin
if [ ! -f "$PGDATA/PG_VERSION" ]; then
    credential=$(mktemp)
    chmod 600 "$credential"
    printf '%s' "$POSTGRES_PASSWORD" > "$credential"
    "$bindir/initdb" -D "$PGDATA" --username=postgres --auth-host=scram-sha-256 --auth-local=trust --pwfile="$credential"
    rm -f "$credential"
fi
exec "$bindir/postgres" -D "$PGDATA" -c listen_addresses='*'
