#!/usr/bin/env bash
set -euo pipefail

role=${1:?role is required}
source_id=${2:?source identity is required}
node_ip=${3:?node address is required}
tls_args="--tls-ca /etc/faultkeep/ca.pem --tls-cert /etc/faultkeep/node.pem --tls-key /etc/faultkeep/node.key"

snapshot=20260801T000000Z
install_packages() {
  printf '%s\n' "deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/${snapshot}/ bookworm main" >/etc/apt/sources.list
  apt-get -o Acquire::Check-Valid-Until=false update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
}

write_unit() {
  local unit=$1
  local command=$2
  cat >"/etc/systemd/system/${unit}.service" <<UNIT
[Unit]
Description=Faultkeep lab ${unit}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=faultkeep
Group=faultkeep
ExecStart=${command}
Restart=on-failure
RestartSec=1
UMask=0027
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/faultkeep /var/log/faultkeep
TasksMax=256
MemoryMax=512M

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl reset-failed "${unit}.service" 2>/dev/null || true
  systemctl enable "${unit}.service"
  systemctl restart "${unit}.service"
}

write_agent_unit() {
  local command=$1
  cat >/etc/systemd/system/faultkeep-agent.service <<UNIT
[Unit]
Description=Faultkeep lab faultkeep-agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=faultkeep
ExecStart=${command}
Restart=on-failure
RestartSec=1
UMask=0027
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=false
ProtectSystem=strict
ProtectHome=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_SYS_RESOURCE CAP_KILL
AmbientCapabilities=
ReadWritePaths=/var/lib/faultkeep /var/log/faultkeep /run/faultkeep /sys/fs/cgroup
RuntimeDirectory=faultkeep
RuntimeDirectoryMode=0750
StateDirectory=faultkeep
StateDirectoryMode=0550
TasksMax=256
MemoryMax=512M

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl reset-failed faultkeep-agent.service 2>/dev/null || true
  systemctl enable faultkeep-agent.service
  systemctl restart faultkeep-agent.service
}

write_syncer_unit() {
  local command=$1
  cat >/etc/systemd/system/faultkeep-syncer.service <<UNIT
[Unit]
Description=Faultkeep lab faultkeep-syncer
After=network-online.target faultkeep-agent.service
Wants=network-online.target faultkeep-agent.service

[Service]
Type=simple
User=faultkeep-sync
Group=faultkeep
ExecStart=${command}
Restart=on-failure
RestartSec=1
UMask=0027
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=/var/lib/faultkeep/artifacts /var/lib/faultkeep/plugins
TasksMax=256
MemoryMax=512M

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl reset-failed faultkeep-syncer.service 2>/dev/null || true
  systemctl enable faultkeep-syncer.service
  systemctl restart faultkeep-syncer.service
}

configure_postgres_tls() {
  install -o postgres -g postgres -m 0644 /etc/faultkeep/node.pem /etc/postgresql/15/main/server.crt
  install -o postgres -g postgres -m 0600 /etc/faultkeep/node.key /etc/postgresql/15/main/server.key
  install -o postgres -g postgres -m 0644 /etc/faultkeep/ca.pem /etc/postgresql/15/main/ca.crt
  cat >>/etc/postgresql/15/main/postgresql.conf <<'POSTGRES_TLS'
ssl = on
ssl_cert_file = '/etc/postgresql/15/main/server.crt'
ssl_key_file = '/etc/postgresql/15/main/server.key'
ssl_ca_file = '/etc/postgresql/15/main/ca.crt'
ssl_min_protocol_version = 'TLSv1.2'
POSTGRES_TLS
}

configure_postgres_primary_health() {
  local database_password health_token
  database_password=$(tr -d '\n' </etc/faultkeep/database.password)
  [[ "${database_password}" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid generated database credential" >&2; exit 2; }
  health_token=$(printf 'faultkeep-database-primary-health:%s' "${database_password}" | sha256sum | awk '{print $1}')
  [[ "${health_token}" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid database health credential" >&2; exit 2; }

  id faultkeep-db-health >/dev/null 2>&1 || \
    useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin faultkeep-db-health
  usermod --append --groups faultkeep faultkeep-db-health
  install -d -o root -g root -m 0755 /usr/local/libexec
  printf '%s\n' "${health_token}" | \
    install -o faultkeep-db-health -g faultkeep-db-health -m 0400 /dev/stdin /etc/faultkeep/database-health.token
  runuser -u faultkeep-db-health -- test -r /etc/faultkeep/database-health.token || {
    echo "database health account cannot read its credential" >&2
    exit 1
  }
  cat >/usr/local/libexec/faultkeep-postgres-primary-health <<'HEALTH_CHECK'
#!/usr/bin/env bash
set -euo pipefail

respond() {
  local status=$1 body=$2
  printf 'HTTP/1.0 %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
    "${status}" "${#body}" "${body}"
}

request=
if ! IFS= read -r -t 1 request; then
  respond '400 Bad Request' 'bad request'
  exit 0
fi
request=${request%$'\r'}
authorization=
headers_complete=false
for _ in $(seq 1 32); do
  header=
  if ! IFS= read -r -t 1 header; then break; fi
  header=${header%$'\r'}
  test "${#header}" -le 1024 || break
  if test -z "${header}"; then
    headers_complete=true
    break
  fi
  case "${header}" in
    Authorization:\ Bearer\ *) authorization=${header#Authorization: Bearer } ;;
    authorization:\ Bearer\ *) authorization=${header#authorization: Bearer } ;;
  esac
done

expected=$(cat /etc/faultkeep/database-health.token)
if test "${request}" != 'GET /primary HTTP/1.0' || \
   test "${headers_complete}" != true || \
   test "${authorization}" != "${expected}"; then
  respond '403 Forbidden' 'forbidden'
  exit 0
fi

query="SELECT CASE WHEN NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off' THEN 1 ELSE 0 END"
result=$(timeout --signal=KILL 2s env \
  PGCONNECT_TIMEOUT=1 \
  PGOPTIONS='-c statement_timeout=1000' \
  psql -X -w -h /var/run/postgresql -d postgres -Atqc "${query}" 2>/dev/null || true)
if test "${result}" = 1; then
  respond '200 OK' 'primary'
else
  respond '503 Service Unavailable' 'not primary'
fi
HEALTH_CHECK
  chmod 0755 /usr/local/libexec/faultkeep-postgres-primary-health
  cat >/etc/systemd/system/faultkeep-database-health@.service <<'HEALTH_SERVICE'
[Unit]
Description=Faultkeep database primary health probe

[Service]
Type=oneshot
User=faultkeep-db-health
Group=faultkeep-db-health
SupplementaryGroups=faultkeep
ExecStart=/usr/local/libexec/faultkeep-postgres-primary-health
StandardInput=socket
StandardOutput=socket
StandardError=journal
TimeoutStartSec=3
NoNewPrivileges=true
PrivateDevices=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictAddressFamilies=AF_UNIX AF_INET

HEALTH_SERVICE
  cat >/etc/systemd/system/faultkeep-database-health.socket <<HEALTH_SOCKET
[Unit]
Description=Faultkeep database primary health socket
After=postgresql.service
Requires=postgresql.service

[Socket]
ListenStream=${node_ip}:8008
Accept=yes
MaxConnections=32

[Install]
WantedBy=sockets.target
HEALTH_SOCKET
  systemctl daemon-reload
  systemctl enable --now faultkeep-database-health.socket
}

case "${role}" in
  database-primary)
    install_packages jq postgresql-15
    configure_postgres_tls
    sed -ri "s/^#?listen_addresses\s*=.*/listen_addresses = '*'/" /etc/postgresql/15/main/postgresql.conf
    printf '%s\n' "hostssl replication replicator 192.168.56.0/24 scram-sha-256" >>/etc/postgresql/15/main/pg_hba.conf
    printf '%s\n' "hostssl faultkeep faultkeep 192.168.56.0/24 scram-sha-256" >>/etc/postgresql/15/main/pg_hba.conf
    systemctl restart postgresql
    database_password=$(cat /etc/faultkeep/database.password)
    replication_password=$(cat /etc/faultkeep/replication.password)
    [[ "${database_password}" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid generated database credential" >&2; exit 2; }
    [[ "${replication_password}" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid generated replication credential" >&2; exit 2; }
    sudo -u postgres psql -v ON_ERROR_STOP=1 -c "DO \$\$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='replicator') THEN CREATE ROLE replicator WITH REPLICATION LOGIN; END IF; END \$\$;"
    printf "ALTER ROLE replicator PASSWORD '%s';\n" "${replication_password}" | sudo -u postgres psql -v ON_ERROR_STOP=1
    sudo -u postgres psql -v ON_ERROR_STOP=1 -c "DO \$\$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='faultkeep') THEN CREATE ROLE faultkeep WITH LOGIN; END IF; END \$\$;"
    printf "ALTER ROLE faultkeep PASSWORD '%s';\n" "${database_password}" | sudo -u postgres psql -v ON_ERROR_STOP=1
    sudo -u postgres psql -v ON_ERROR_STOP=1 -c "DO \$\$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='faultkeep-db-health') THEN CREATE ROLE \"faultkeep-db-health\" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT; END IF; END \$\$;"
    sudo -u postgres createdb --owner=faultkeep faultkeep 2>/dev/null || true
    configure_postgres_primary_health
    ;;
  database-standby)
    install_packages postgresql-15
    systemctl stop postgresql
    replication_password=$(cat /etc/faultkeep/replication.password)
    [[ "${replication_password}" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid generated replication credential" >&2; exit 2; }
    replica_ready=false
    for _ in $(seq 1 20); do
      rm -rf /var/lib/postgresql/15/main
      install -d -o postgres -g postgres -m 0700 /var/lib/postgresql/15/main
      if timeout --signal=KILL 30s sudo -u postgres env \
        PGCONNECT_TIMEOUT=5 PGPASSWORD="${replication_password}" pg_basebackup \
        -h 192.168.56.11 -U replicator -D /var/lib/postgresql/15/main -R -X stream; then
        replica_ready=true
        break
      fi
      sleep 2
    done
    test "${replica_ready}" = true || { echo "primary database did not become replication-ready" >&2; exit 1; }
    configure_postgres_tls
    sed -ri "s/^#?listen_addresses\s*=.*/listen_addresses = '${node_ip}'/" /etc/postgresql/15/main/postgresql.conf
    grep -Fxq "listen_addresses = '${node_ip}'" /etc/postgresql/15/main/postgresql.conf || {
      echo "standby database private listener is absent" >&2
      exit 1
    }
    printf '%s\n' "hostssl replication replicator 192.168.56.0/24 scram-sha-256" >>/etc/postgresql/15/main/pg_hba.conf
    printf '%s\n' "hostssl faultkeep faultkeep 192.168.56.0/24 scram-sha-256" >>/etc/postgresql/15/main/pg_hba.conf
    systemctl start postgresql
    configure_postgres_primary_health
    ;;
  load-balancer)
    install_packages haproxy postgresql-client-15
    database_password=$(tr -d '\n' </etc/faultkeep/database.password)
    [[ "${database_password}" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid generated database credential" >&2; exit 2; }
    database_health_token=$(printf 'faultkeep-database-primary-health:%s' "${database_password}" | sha256sum | awk '{print $1}')
    [[ "${database_health_token}" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid database health credential" >&2; exit 2; }
    cat >/etc/haproxy/haproxy.cfg <<HAPROXY
global
  daemon
  maxconn 1024
defaults
  mode tcp
  timeout connect 2s
  timeout client 30s
  timeout server 30s
frontend controllers
  bind *:7443
  default_backend controller_nodes
backend controller_nodes
  balance roundrobin
  option httpchk
  http-check send meth GET uri /ready ver HTTP/1.1 hdr Host faultkeep-controller
  http-check expect status 200
  server controller1 192.168.56.21:7443 check check-ssl verify required ca-file /etc/faultkeep/ca.pem crt /etc/haproxy/controller-health.pem sni str(controller-1)
  server controller2 192.168.56.22:7443 check check-ssl verify required ca-file /etc/faultkeep/ca.pem crt /etc/haproxy/controller-health.pem sni str(controller-2)
  server controller3 192.168.56.23:7443 check check-ssl verify required ca-file /etc/faultkeep/ca.pem crt /etc/haproxy/controller-health.pem sni str(controller-3)
frontend database
  bind *:5432
  timeout client 5m
  default_backend database_nodes
backend database_nodes
  timeout server 5m
  option httpchk
  http-check send meth GET uri /primary ver HTTP/1.0 hdr Authorization "Bearer ${database_health_token}"
  http-check expect status 200
  default-server inter 1s fastinter 500ms downinter 1s fall 2 rise 2
  server database1 192.168.56.11:5432 check port 8008
  server database2 192.168.56.12:5432 check port 8008 backup
frontend service_router
  bind *:80
  default_backend router_node
backend router_node
  option tcp-check
  server router 192.168.56.43:8080 check
frontend invocation_gateway
  bind *:8443
  default_backend gateway_node
backend gateway_node
  option tcp-check
  server gateway 192.168.56.43:8443 check
HAPROXY
    chown root:root /etc/haproxy/haproxy.cfg
    chmod 0600 /etc/haproxy/haproxy.cfg
    cat /etc/faultkeep/node.pem /etc/faultkeep/node.key >/etc/haproxy/controller-health.pem
    chmod 0400 /etc/haproxy/controller-health.pem
    haproxy -c -f /etc/haproxy/haproxy.cfg
    systemctl restart haproxy
    ;;
  controller)
    database_password=$(tr -d '\n' </etc/faultkeep/database.password)
    printf 'postgres://faultkeep:%s@192.168.56.10/faultkeep\n' "${database_password}" >/etc/faultkeep/database.url
    chown faultkeep:faultkeep /etc/faultkeep/database.url
    chmod 0400 /etc/faultkeep/database.url
    cat >/etc/faultkeep/controller.toml <<CONTROLLER
schema_version = 1
listen = "${node_ip}:7443"
database_url_file = "/etc/faultkeep/database.url"
database_ca_file = "/etc/faultkeep/ca.pem"
database_reconnect_attempts = 5
database_reconnect_backoff_ms = 250
tls_certificate = "/etc/faultkeep/node.pem"
tls_private_key = "/etc/faultkeep/node.key"
tls_client_ca = "/etc/faultkeep/ca.pem"
operator_authorization_file = "/etc/faultkeep/operator-authorizations.json"
control_authorization_file = "/etc/faultkeep/control-authorizations.json"
edge_authorization_file = "/etc/faultkeep/edge-authorizations.json"
audit_sink = "journal"
object_provider = "https://192.168.56.41:7500"
secret_provider = "https://192.168.56.42:7600"
artifact_signing_key_id = "platform-artifacts-v1"
controller_id_file = "/etc/faultkeep/source-id"
CONTROLLER
    chown root:faultkeep /etc/faultkeep/controller.toml
    chmod 0440 /etc/faultkeep/controller.toml
    write_unit faultkeep-controller "/opt/faultkeep/bin/faultkeep-controller --config /etc/faultkeep/controller.toml"
    ;;
  worker)
    gateway_spki=$(tr -d '\n' </etc/faultkeep/gateway-spki.sha256)
    [[ "${gateway_spki}" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid gateway SPKI trust" >&2; exit 2; }
    cat >/etc/faultkeep/syncer.toml <<'SYNCER'
schema_version = 1
artifact_root = "/var/lib/faultkeep/artifacts"
plugin_root = "/var/lib/faultkeep/plugins"
handoff_root = "/var/lib/faultkeep/handoff"
agent_progress_root = "/var/lib/faultkeep/agent-progress"
maximum_cache_bytes = 10737418240
maximum_concurrency = 4
connect_timeout_seconds = 5
overall_timeout_seconds = 300
SYNCER
    chown root:faultkeep /etc/faultkeep/syncer.toml
    chmod 0440 /etc/faultkeep/syncer.toml
    write_agent_unit "/opt/faultkeep/bin/faultkeep-agent --controller https://192.168.56.10:7443 --node-id ${source_id} --advertise-address ${node_ip} ${tls_args} --worker-listen ${node_ip}:7444 --gateway-spki-sha256 ${gateway_spki}"
    write_syncer_unit "/opt/faultkeep/bin/faultkeep-syncer --config /etc/faultkeep/syncer.toml"
    case "${source_id}" in
      worker-1) write_unit sample-http "/opt/faultkeep/bin/sample-http --listen ${node_ip}:8080 ${tls_args}" ;;
      worker-2) write_unit sample-background "/opt/faultkeep/bin/sample-background ${tls_args}" ;;
      worker-3) write_unit sample-plugin "/opt/faultkeep/bin/sample-plugin ${tls_args}" ;;
      *) echo "unexpected worker identity" >&2; exit 2 ;;
    esac
    ;;
  object-provider)
    write_unit faultkeep-object-provider "/opt/faultkeep/bin/faultkeep-object-provider --listen ${node_ip}:7500 --root /var/lib/faultkeep/objects ${tls_args}"
    ;;
  secret-provider)
    install_packages openssl
    install -d -o faultkeep -g faultkeep -m 0700 /var/lib/faultkeep/secrets
    authorization_file=/var/lib/faultkeep/secrets/authorizations.json
    install -o faultkeep -g faultkeep -m 0400 /etc/faultkeep/secret-authorizations.json "${authorization_file}"
    for identity in worker-1 worker-2 worker-3 controller-1 controller-2 controller-3; do
      install -d -o faultkeep -g faultkeep -m 0700 "/var/lib/faultkeep/secrets/${identity}/sample"
      openssl rand -hex 32 >"/var/lib/faultkeep/secrets/${identity}/sample/v1"
      chown faultkeep:faultkeep "/var/lib/faultkeep/secrets/${identity}/sample/v1"
      chmod 0400 "/var/lib/faultkeep/secrets/${identity}/sample/v1"
    done
    write_unit faultkeep-secret-provider "/opt/faultkeep/bin/faultkeep-secret-provider --listen ${node_ip}:7600 --root /var/lib/faultkeep/secrets ${tls_args}"
    ;;
  router)
    install_packages openssl
    install -d -o root -g root -m 0755 /usr/local/libexec
    install -o root -g root -m 0755 \
      /tmp/faultkeep-function-acceptance-probe \
      /usr/local/libexec/faultkeep-function-acceptance-probe
    write_unit faultkeep-router "/opt/faultkeep/bin/faultkeep-router --listen ${node_ip}:8080 --controller https://192.168.56.10:7443 ${tls_args}"
    database_password=$(tr -d '\n' </etc/faultkeep/database.password)
    printf 'postgres://faultkeep:%s@192.168.56.10/faultkeep\n' "${database_password}" >/etc/faultkeep/database.url
    chown faultkeep:faultkeep /etc/faultkeep/database.url /etc/faultkeep/gateway-callers.json
    chmod 0400 /etc/faultkeep/database.url /etc/faultkeep/gateway-callers.json
    cat >/etc/faultkeep/gateway.toml <<GATEWAY
schema_version = 1
controller = "https://192.168.56.10:7443"
router = "https://${node_ip}:8080"
listen = "${node_ip}:8443"
health_listen = "127.0.0.1:7083"
maximum_body_bytes = 1048576
maximum_concurrency = 4096
request_timeout_ms = 30000
dead_letter_retention_seconds = 604800
database_url_file = "/etc/faultkeep/database.url"
database_ca_file = "/etc/faultkeep/ca.pem"
caller_authorization_file = "/etc/faultkeep/gateway-callers.json"
database_max_connections = 8
database_timeout_ms = 5000
database_reconnect_attempts = 5
database_reconnect_backoff_ms = 250
async_dispatch_enabled = true
async_dispatch_max_batch = 32
tls_client_ca = "/etc/faultkeep/ca.pem"
tls_certificate = "/etc/faultkeep/node.pem"
tls_private_key = "/etc/faultkeep/node.key"
GATEWAY
    chown root:faultkeep /etc/faultkeep/gateway.toml
    chmod 0440 /etc/faultkeep/gateway.toml
    write_unit faultkeep-gateway "/opt/faultkeep/bin/faultkeep-gateway --config /etc/faultkeep/gateway.toml"
    ;;
  observability)
    write_unit faultkeep-observability-sink "/opt/faultkeep/bin/faultkeep-observability-sink --listen ${node_ip}:7700 --root /var/lib/faultkeep/observations ${tls_args}"
    ;;
  *) echo "unsupported lab role: ${role}" >&2; exit 2 ;;
esac
