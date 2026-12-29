#!/usr/bin/env ruby
# frozen_string_literal: true

require "json"
require "open3"

lab_root = File.expand_path("..", __dir__)
repo_root = File.expand_path("..", lab_root)

def read_inventory(path)
  abort "binary inventory is absent: #{path}" unless File.file?(path) && File.size(path) <= 16_384
  names = File.readlines(path, chomp: true)
  abort "binary inventory is empty: #{path}" if names.empty?
  abort "binary inventory contains duplicates: #{path}" unless names.uniq.length == names.length
  abort "binary inventory contains an invalid name: #{path}" unless names.all? do |name|
    name.match?(/\A[a-z0-9][a-z0-9-]{0,127}\z/)
  end
  names
end

release = read_inventory(File.join(repo_root, "packaging", "binaries.list"))
lab = read_inventory(File.join(lab_root, "binaries.list"))
required_release = %w[
  faultkeep-controller faultkeep-agent faultkeep-launcher faultkeep-syncer faultkeep-router faultkeep-gateway
  faultkeepctl faultkeep-acceptance faultkeep-lab-evidence faultkeep-kernel-conformance faultkeep-object-provider
  faultkeep-secret-provider faultkeep-observability-sink faultkeep-workload faultkeep-qualify
  sample-http sample-background sample-plugin
]
required_lab = %w[
  faultkeep-controller faultkeep-agent faultkeep-launcher faultkeep-syncer faultkeep-router faultkeep-gateway
  faultkeepctl faultkeep-lab-evidence faultkeep-kernel-conformance faultkeep-object-provider faultkeep-secret-provider
  faultkeep-observability-sink sample-http sample-background sample-plugin
]
abort "release binary inventory does not match the required set" unless release.sort == required_release.sort
abort "lab binary inventory does not match the required set" unless lab.sort == required_lab.sort
abort "lab binary inventory is not a release subset" unless (lab - release).empty?

stdout, stderr, status = Open3.capture3("cargo", "metadata", "--no-deps", "--format-version", "1", chdir: repo_root)
abort "cargo metadata failed: #{stderr.empty? ? stdout : stderr}" unless status.success?
metadata = JSON.parse(stdout)
available = metadata.fetch("packages").flat_map do |package|
  package.fetch("targets").each_with_object([]) do |target, binaries|
    binaries << target.fetch("name") if target.fetch("kind").include?("bin")
  end
end
missing = release - available
abort "binary inventory references missing Cargo targets: #{missing.join(', ')}" unless missing.empty?

release_script = File.read(File.join(repo_root, "scripts", "release-artifacts.sh"))
abort "release script does not consume the release inventory" unless release_script.include?("packaging/binaries.list")
install_script = File.read(File.join(repo_root, "packaging", "scripts", "install.sh"))
launcher_install = 'install -m 0755 dist/faultkeep-launcher "$staging/usr/libexec/faultkeep-launcher"'
abort "package does not install the trusted launcher at its fixed path" unless install_script.include?(launcher_install)
lab_install = File.read(File.join(lab_root, "provision", "common.sh"))
binary_install = File.read(File.join(lab_root, "provision", "binaries.sh"))
lab_launcher_install = '"${staging}/bin/faultkeep-launcher" /usr/libexec/faultkeep-launcher'
abort "lab does not install the trusted launcher at its fixed path" unless lab_install.include?(lab_launcher_install)

prepare_inputs = File.read(File.join(lab_root, "scripts", "prepare_inputs.rb"))
vagrantfile = File.read(File.join(lab_root, "Vagrantfile"))
database_failover_probe = File.read(File.join(lab_root, "scripts", "database_failover_probe.sh"))
artifact_trust_requirements = [
  'artifact-signing.key',
  'artifact-signing.pub',
  'artifact_openssl, "genpkey", "-algorithm", "ED25519"',
  'artifact_openssl, "pkey", "-in", artifact_signing_key, "-pubout"'
]
missing_artifact_trust = artifact_trust_requirements.reject { |fragment| prepare_inputs.include?(fragment) }
abort "lab artifact signing key generation is incomplete: #{missing_artifact_trust.join(', ')}" unless
  missing_artifact_trust.empty?
abort "lab does not provision artifact signing trust" unless
  vagrantfile.include?('artifact-signing.pub') &&
  vagrantfile.include?('/tmp/faultkeep-artifact-signing.pub')
%w[common.sh binaries.sh].zip([lab_install, binary_install]).each do |name, script|
  abort "#{name} does not validate artifact signing trust" unless
    script.include?('openssl pkey -pubin -in')
  abort "#{name} does not install artifact signing trust" unless
    script.include?('/etc/faultkeep/artifact-trust/platform-artifacts-v1.pub')
end
%w[operator-authorizations.json control-authorizations.json].each do |authorization|
  abort "lab does not generate #{authorization}" unless prepare_inputs.include?(authorization)
  abort "lab does not provision #{authorization}" unless vagrantfile.include?(authorization)
  abort "lab does not install #{authorization}" unless lab_install.include?(authorization)
end
abort "lab capacity identity is not narrowly scoped" unless
  prepare_inputs.include?('role: "capacity_reporter"')
operator_authorizations = prepare_inputs[/File\.join\(state, "operator-authorizations\.json"\).*?(?=File\.write\()/m]
control_authorizations = prepare_inputs[/File\.join\(state, "control-authorizations\.json"\).*?(?=gateway_certificate)/m]
abort "operator authorization generator is absent" unless operator_authorizations
abort "control authorization generator is absent" unless control_authorizations
abort "database failover identity must not have operator administration" if
  operator_authorizations.include?("database-1")
abort "database failover probe lacks its narrow acceptance role" unless
  control_authorizations.include?('%w[controller-1 controller-2 controller-3 database-1]') &&
  control_authorizations.include?('role: "acceptance_runner"')
abort "database failover probe is not provisioned" unless
  vagrantfile.include?('database_failover_probe.sh') &&
  lab_install.include?('faultkeep-database-failover-probe')

role_script = File.read(File.join(lab_root, "provision", "role.sh"))
abort "lab controller omits operator authorization" unless
  role_script.include?('operator_authorization_file = "/etc/faultkeep/operator-authorizations.json"')
abort "lab controller omits control authorization" unless
  role_script.include?('control_authorization_file = "/etc/faultkeep/control-authorizations.json"')
abort "lab controller health check is not HTTP/1.1" unless
  role_script.include?("http-check send meth GET uri /ready ver HTTP/1.1 hdr Host faultkeep-controller")
abort "lab workers do not advertise their routable private addresses" unless
  role_script.include?('--advertise-address ${node_ip}')
agent_unit = role_script[/write_agent_unit\(\).*?cat >\/etc\/systemd\/system\/faultkeep-agent\.service <<UNIT\n(.*?)\nUNIT/m, 1]
syncer_unit = role_script[/write_syncer_unit\(\).*?cat >\/etc\/systemd\/system\/faultkeep-syncer\.service <<UNIT\n(.*?)\nUNIT/m, 1]
abort "lab worker agent/syncer unit templates are absent" unless agent_unit && syncer_unit
abort "lab agent has a hard dependency on its desired-state consumer" if
  agent_unit.include?("Requires=faultkeep-syncer.service") ||
  agent_unit.include?("After=network-online.target faultkeep-syncer.service")
abort "lab syncer does not follow and weakly depend on the agent" unless
  syncer_unit.include?("After=network-online.target faultkeep-agent.service") &&
  syncer_unit.include?("Wants=network-online.target faultkeep-agent.service")
abort "lab worker provisioning does not replace the agent unit before the syncer unit" unless
  role_script.index('write_agent_unit "/opt/faultkeep/bin/faultkeep-agent') <
  role_script.index('write_syncer_unit "/opt/faultkeep/bin/faultkeep-syncer')
database_health_requirements = [
  'CREATE ROLE \"faultkeep-db-health\" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT',
  "User=faultkeep-db-health",
  "SupplementaryGroups=faultkeep",
  "runuser -u faultkeep-db-health -- test -r /etc/faultkeep/database-health.token",
  "ListenStream=${node_ip}:8008",
  "PGCONNECT_TIMEOUT=1",
  "statement_timeout=1000",
  "NOT pg_is_in_recovery()",
  "current_setting('transaction_read_only') = 'off'",
  'http-check send meth GET uri /primary ver HTTP/1.0 hdr Authorization "Bearer ${database_health_token}"',
  "frontend database\n  bind *:5432\n  timeout client 5m",
  "backend database_nodes\n  timeout server 5m",
  "server database1 192.168.56.11:5432 check port 8008",
  "server database2 192.168.56.12:5432 check port 8008 backup"
]
missing_database_health = database_health_requirements.reject { |fragment| role_script.include?(fragment) }
abort "lab database primary health is incomplete: #{missing_database_health.join(', ')}" unless missing_database_health.empty?
database_backend = role_script[/backend database_nodes\n(.*?)(?=frontend )/m, 1]
abort "lab database backend is absent" unless database_backend
abort "lab database backend still accepts TCP-only health" if database_backend.include?("option tcp-check")

standby_provisioning = role_script[/database-standby\)(.*?)(?=\n  [a-z-]+\))/m, 1]
abort "standby database provisioning is absent" unless standby_provisioning
standby_listen = %q[listen_addresses = '${node_ip}']
abort "standby database does not bind its private interface" unless
  standby_provisioning.include?(standby_listen) &&
  standby_provisioning.index(standby_listen) < standby_provisioning.index("systemctl start postgresql")

acceptance_script = File.read(File.join(lab_root, "scripts", "collect_acceptance.sh"))
database_failover_requirements = [
  'host=${endpoint} port=5432',
  "sslmode=verify-full",
  "host(inet_server_addr())",
  "NOT pg_is_in_recovery()",
  "192.168.56.12|true|true",
  '"${ctl[@]}" ready',
  "--name bootstrap",
  "FROM control_commands",
  "command->>'operation'='acceptance'",
  "state IN ('accepted','reconciling','succeeded')",
  "resource_version > 0"
]
missing_database_failover = database_failover_requirements.reject { |fragment| database_failover_probe.include?(fragment) }
abort "lab database failover probe is incomplete: #{missing_database_failover.join(', ')}" unless missing_database_failover.empty?
abort "database failover evidence must be signed by the failed primary" unless
  acceptance_script.include?('observe database-1 failure-db-primary')
abort "database backup evidence must include the standby signing identity" unless
  acceptance_script.include?('observe database-1 criterion-11 "sudo -u postgres test -s /var/lib/postgresql/control.backup" database-2')
abort "database failover probe is not time bounded" unless
  acceptance_script.include?('timeout --signal=KILL 180s') &&
  database_failover_probe.include?('for _ in $(seq 1 60)')
role_binaries = role_script.scan(%r{/opt/faultkeep/bin/([a-z0-9-]+)}).flatten.uniq
missing_from_lab = role_binaries - lab
abort "lab services reference unpackaged binaries: #{missing_from_lab.join(', ')}" unless missing_from_lab.empty?

units = Dir.glob(File.join(repo_root, "packaging", "systemd", "*.service"))
unit_binaries = units.flat_map do |unit|
  File.read(unit).scan(%r{ExecStart=/usr/bin/(faultkeep[a-z0-9-]*)}).flatten
end.uniq
missing_from_release = unit_binaries - release
abort "service units reference unreleased binaries: #{missing_from_release.join(', ')}" unless missing_from_release.empty?

puts "binary inventories valid: #{release.length} release, #{lab.length} lab"
