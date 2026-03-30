#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"
require "rubygems/package"
require "json"
require "digest"
require "open3"
require "securerandom"

root = File.expand_path("..", __dir__)
topology = JSON.parse(File.read(File.join(root, "topology.json")))
bundle = ENV.fetch("FAULTKEEP_BUNDLE", "")
signature = ENV.fetch("FAULTKEEP_BUNDLE_SIGNATURE", "")
public_key = ENV.fetch("FAULTKEEP_BUNDLE_PUBLIC_KEY", "")
inputs = [bundle, signature, public_key]
abort "signed bundle inputs are required" unless inputs.all? { |path| File.file?(path) }
abort "signed bundle exceeds size limit" if File.size(bundle) > 2 * 1024 * 1024 * 1024

output, verified = Open3.capture2e(
  "openssl", "dgst", "-sha256", "-verify", public_key,
  "-signature", signature, bundle
)
abort "bundle signature verification failed: #{output}" unless verified.success?

inventory = File.join(root, "binaries.list")
abort "lab binary inventory is absent" unless File.file?(inventory) && File.size(inventory) <= 16_384
binary_names = File.readlines(inventory, chomp: true)
abort "lab binary inventory is invalid" unless binary_names.length.between?(1, 64) &&
  binary_names.uniq.length == binary_names.length &&
  binary_names.all? { |name| name.match?(/\A[a-z0-9][a-z0-9-]{0,127}\z/) }
required = binary_names.map { |name| "bin/#{name}" }
entries = []
total_size = 0
begin
  File.open(bundle, "rb") do |file|
    Gem::Package::TarReader.new(file) do |archive|
      archive.each do |entry|
        raw_name = entry.full_name
        name = raw_name.end_with?("/") ? raw_name[0...-1] : raw_name
        abort "bundle archive contains an unsafe path" if name.start_with?("/") || name.split("/").include?("..")
        abort "bundle archive contains duplicate entries" if entries.include?(name)
        abort "bundle archive contains an unexpected entry" unless name == "bin" || required.include?(name)
        abort "bundle archive contains an unsupported entry type" unless entry.directory? || entry.file?
        abort "bundle binary is not a regular file" if name != "bin" && !entry.file?
        total_size += entry.header.size
        abort "bundle archive expands beyond size limit" if total_size > 2 * 1024 * 1024 * 1024
        entries << name
      end
    end
  end
rescue Gem::Package::TarInvalidError, EOFError => error
  abort "bundle archive is invalid: #{error.class}"
end
missing = required.reject { |entry| entries.include?(entry) }
abort "signed bundle is missing: #{missing.join(', ')}" unless missing.empty?

state = File.join(root, ".state")
keys = File.join(state, "keys")
FileUtils.mkdir_p(keys, mode: 0o700)
tls = File.join(state, "tls")
FileUtils.mkdir_p(tls, mode: 0o700)
{
  "database.password" => SecureRandom.hex(32),
  "replication.password" => SecureRandom.hex(32)
}.each do |name, value|
  File.write(File.join(state, name), "#{value}\n", mode: "w", perm: 0o600)
end

def run!(*command)
  output, status = Open3.capture2e(*command)
  abort "command failed: #{command.first}: #{output}" unless status.success?
end

artifact_openssl = [
  ENV["FAULTKEEP_OPENSSL"],
  "/opt/homebrew/opt/openssl@3/bin/openssl",
  "/usr/local/opt/openssl@3/bin/openssl",
  "openssl"
].compact.find { |candidate| candidate == "openssl" || File.executable?(candidate) }
artifact_signing_key = File.join(state, "artifact-signing.key")
artifact_signing_public_key = File.join(state, "artifact-signing.pub")
run!(artifact_openssl, "genpkey", "-algorithm", "ED25519", "-out", artifact_signing_key)
run!(artifact_openssl, "pkey", "-in", artifact_signing_key, "-pubout", "-out", artifact_signing_public_key)
File.chmod(0o600, artifact_signing_key)
File.chmod(0o644, artifact_signing_public_key)

ca_key = File.join(tls, "ca.key")
ca_certificate = File.join(tls, "ca.pem")
load_balancer_ip = topology.fetch("nodes").find { |node| node.fetch("role") == "load-balancer" }.fetch("ip")
run!("openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
     "-days", "2", "-subj", "/CN=Faultkeep Lab CA", "-keyout", ca_key,
     "-out", ca_certificate)
File.chmod(0o600, ca_key)
topology.fetch("nodes").each_with_index do |node, index|
  name = node.fetch("name")
  key = File.join(tls, "#{name}.key")
  request = File.join(tls, "#{name}.csr")
  certificate = File.join(tls, "#{name}.pem")
  extensions = File.join(tls, "#{name}.ext")
  subject_alt_names = ["DNS:#{name}", "IP:#{node.fetch('ip')}"]
  subject_alt_names << "IP:#{load_balancer_ip}" if %w[controller router database-primary database-standby].include?(node.fetch("role"))
  File.write(extensions, "subjectAltName=#{subject_alt_names.join(',')}\nextendedKeyUsage=serverAuth,clientAuth\n")
  run!("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
       "-subj", "/CN=#{name}", "-keyout", key, "-out", request)
  run!("openssl", "x509", "-req", "-sha256", "-days", "2", "-in", request,
       "-CA", ca_certificate, "-CAkey", ca_key, "-set_serial", (index + 1).to_s,
       "-extfile", extensions, "-out", certificate)
  File.chmod(0o600, key)
  FileUtils.rm_f([request, extensions])
end

certificate_digest = lambda do |identity|
  der, status = Open3.capture2(
    "openssl", "x509", "-in", File.join(tls, "#{identity}.pem"), "-outform", "DER"
  )
  abort "certificate digest extraction failed for #{identity}" unless status.success?
  Digest::SHA256.hexdigest(der)
end

secret_identities = %w[worker-1 worker-2 worker-3 controller-1 controller-2 controller-3]
beta_project_id = ENV.fetch("FAULTKEEP_LAB_PROJECT_ID", "project-0000000000000001")
project_id_pattern = /\A[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?\z/
abort "invalid lab project identifier" unless beta_project_id.match?(project_id_pattern)
File.write(
  File.join(state, "secret-authorizations.json"),
  JSON.generate(
    schema_version: 1,
    identities: secret_identities.to_h do |identity|
      [certificate_digest.call(identity), [identity]]
    end
  ),
  mode: "w",
  perm: 0o600
)
File.write(
  File.join(state, "gateway-callers.json"),
  JSON.generate(
    schema_version: 1,
    callers: [{
      certificate_sha256: certificate_digest.call("router"),
      project_id: beta_project_id,
      actor: "lab-router",
      dead_letter_permissions: %w[inspect replay purge]
    }]
  ),
  mode: "w",
  perm: 0o600
)
File.write(
  File.join(state, "operator-authorizations.json"),
  JSON.generate(
    schema_version: 1,
    principals: %w[controller-1 controller-2 controller-3].map do |identity|
      {
        certificate_sha256: certificate_digest.call(identity),
        actor: "lab-#{identity}",
        role: "platform_admin",
        projects: []
      }
    end
  ),
  mode: "w",
  perm: 0o600
)
File.write(
  File.join(state, "control-authorizations.json"),
  JSON.generate(
    schema_version: 1,
    principals: %w[controller-1 controller-2 controller-3 database-1].map do |identity|
      {
        certificate_sha256: certificate_digest.call(identity),
        actor: "lab-#{identity}",
        role: "acceptance_runner"
      }
    end + [{
      certificate_sha256: certificate_digest.call("router"),
      actor: "lab-capacity-reporter",
      role: "capacity_reporter"
    }]
  ),
  mode: "w",
  perm: 0o600
)
File.write(
  File.join(state, "edge-authorizations.json"),
  JSON.generate(
    schema_version: 1,
    principals: [{
      certificate_sha256: certificate_digest.call("router"),
      actor: "lab-router",
      role: "endpoint_reader",
      projects: [beta_project_id]
    }]
  ),
  mode: "w",
  perm: 0o600
)
gateway_certificate = File.join(tls, "router.pem")
public_key, status = Open3.capture2e(
  "openssl", "x509", "-in", gateway_certificate, "-pubkey", "-noout"
)
abort "gateway public key extraction failed: #{public_key}" unless status.success?
spki_der, error, status = Open3.capture3(
  "openssl", "pkey", "-pubin", "-outform", "DER", stdin_data: public_key
)
abort "gateway SPKI encoding failed: #{error}" unless status.success?
File.write(
  File.join(state, "gateway-spki.sha256"),
  "#{Digest::SHA256.hexdigest(spki_der)}\n",
  mode: "w",
  perm: 0o600
)
trust = topology.fetch("nodes").map do |node|
  source = node.fetch("name")
  key_hex = SecureRandom.hex(32)
  path = File.join(keys, "#{source}.key")
  File.write(path, "#{key_hex}\n", mode: "w", perm: 0o600)
  { "key_id" => "#{source}-key", "source_id" => source, "key_hex" => key_hex }
end
File.write(
  File.join(state, "trust.json"),
  JSON.pretty_generate({ "keys" => trust }) + "\n",
  mode: "w",
  perm: 0o600
)
puts File.join(state, "trust.json")
