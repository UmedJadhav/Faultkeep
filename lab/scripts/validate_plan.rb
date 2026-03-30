#!/usr/bin/env ruby
# frozen_string_literal: true

require "json"
require "ipaddr"

root = File.expand_path("..", __dir__)
topology = JSON.parse(File.read(File.join(root, "topology.json")))
expected_topology_keys = %w[box box_version network nodes schema workloads]
abort "topology contains missing or unknown fields" unless topology.keys.sort == expected_topology_keys
abort "unsupported topology schema" unless topology.fetch("schema") == 1
abort "base image name is invalid" unless topology.fetch("box").match?(%r{\A[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._-]{0,63}\z})
abort "base image version must be pinned" unless topology.fetch("box_version").match?(/\A[0-9]+\.[0-9]+\.[0-9]+\z/)
network = topology.fetch("network")
abort "private network prefix is invalid" unless network.match?(/\A(?:[0-9]{1,3}\.){2}[0-9]{1,3}\z/) &&
  network.split(".").all? { |part| part.to_i.between?(0, 255) }
nodes = topology.fetch("nodes")
abort "topology node count is invalid" unless nodes.is_a?(Array) && nodes.length.between?(1, 64)
expected_node_keys = %w[cpus ip memory name role]
abort "node contains missing or unknown fields" unless nodes.all? do |node|
  node.is_a?(Hash) && node.keys.sort == expected_node_keys &&
    node.fetch("name").match?(/\A[a-z0-9][a-z0-9-]{0,127}\z/) &&
    node.fetch("role").match?(/\A[a-z0-9][a-z0-9-]{0,63}\z/) &&
    node.fetch("memory").is_a?(Integer) && node.fetch("cpus").is_a?(Integer)
end
names = nodes.map { |node| node.fetch("name") }
ips = nodes.map { |node| node.fetch("ip") }
abort "node names must be unique" unless names.uniq.length == names.length
abort "node addresses must be unique" unless ips.uniq.length == ips.length
abort "node address is invalid" unless ips.all? do |ip|
  begin
    parsed = IPAddr.new(ip)
    parsed.ipv4? && ip == parsed.to_s
  rescue IPAddr::InvalidAddressError
    false
  end
end
abort "all addresses must use the declared private network" unless ips.all? do |ip|
  ip.start_with?(network + ".") && ip.split(".").last.to_i.between?(1, 254)
end
counts = nodes.group_by { |node| node.fetch("role") }.transform_values(&:length)
required = {
  "load-balancer" => 1,
  "database-primary" => 1,
  "database-standby" => 1,
  "controller" => 3,
  "worker" => 3,
  "object-provider" => 1,
  "secret-provider" => 1,
  "router" => 1,
  "observability" => 1
}
abort "topology roles do not match the required lab" unless counts == required
workloads = topology.fetch("workloads").sort
expected = %w[actor-plugin background-worker http-service]
abort "required sample workloads are absent" unless workloads == expected
abort "VM resources must be positive" unless nodes.all? do |node|
  node.fetch("memory").between?(256, 65_536) && node.fetch("cpus").between?(1, 64)
end
puts "lab topology valid: #{nodes.length} VMs"
