# Sensitive ports exposed to the whole internet, across AWS, GCP and Azure.
#
# TPG006  ingress from 0.0.0.0/0 or ::/0 to a sensitive port          CRITICAL
#
# Checkov already covers SSH/RDP; this rule extends the same check to the
# database and cache ports in data.policy_gate.sensitive_ports and applies it
# uniformly to all three clouds.
package tpg.network

import data.tpg.lib
import rego.v1

default_sensitive_ports := [22, 3389, 1433, 3306, 5432, 6379, 9200, 27017]

sensitive_ports := data.policy_gate.sensitive_ports if {
	data.policy_gate.sensitive_ports
} else := default_sensitive_ports

all_protocols := {"-1", "all", -1}

deny contains lib.finding("TPG006", "CRITICAL", file, resource, msg) if {
	some [file, resource, port] in exposures
	msg := sprintf("%s allows ingress from the internet to sensitive port %d", [resource, port])
}

# AWS: inline ingress blocks on aws_security_group.
exposures contains [file, sprintf("aws_security_group.%s", [name]), port] if {
	some [file, "aws_security_group", name, body] in lib.resources
	some rule in body.ingress
	aws_rule_open(object.get(rule, "cidr_blocks", []), object.get(rule, "ipv6_cidr_blocks", []))
	some port in sensitive_ports
	aws_rule_covers(rule, port)
}

# AWS: standalone aws_security_group_rule.
exposures contains [file, sprintf("aws_security_group_rule.%s", [name]), port] if {
	some [file, "aws_security_group_rule", name, body] in lib.resources
	body.type == "ingress"
	aws_rule_open(object.get(body, "cidr_blocks", []), object.get(body, "ipv6_cidr_blocks", []))
	some port in sensitive_ports
	aws_rule_covers(body, port)
}

# AWS: aws_vpc_security_group_ingress_rule (provider v5+ style).
exposures contains [file, sprintf("aws_vpc_security_group_ingress_rule.%s", [name]), port] if {
	some [file, "aws_vpc_security_group_ingress_rule", name, body] in lib.resources
	open_v4_or_v6(body)
	some port in sensitive_ports
	vpc_rule_covers(body, port)
}

# GCP: google_compute_firewall (direction defaults to INGRESS).
exposures contains [file, sprintf("google_compute_firewall.%s", [name]), port] if {
	some [file, "google_compute_firewall", name, body] in lib.resources
	object.get(body, "direction", "INGRESS") == "INGRESS"
	some cidr in body.source_ranges
	cidr in lib.open_cidrs
	some allow in body.allow
	some port in sensitive_ports
	gcp_allow_covers(allow, port)
}

# Azure: standalone azurerm_network_security_rule.
exposures contains [file, sprintf("azurerm_network_security_rule.%s", [name]), port] if {
	some [file, "azurerm_network_security_rule", name, body] in lib.resources
	some port in sensitive_ports
	azure_rule_exposes(body, port)
}

# Azure: inline security_rule blocks on azurerm_network_security_group.
exposures contains [file, sprintf("azurerm_network_security_group.%s", [name]), port] if {
	some [file, "azurerm_network_security_group", name, body] in lib.resources
	some rule in body.security_rule
	some port in sensitive_ports
	azure_rule_exposes(rule, port)
}

aws_rule_open(v4, _) if {
	some cidr in v4
	cidr in lib.open_cidrs
}

aws_rule_open(_, v6) if {
	some cidr in v6
	cidr in lib.open_cidrs
}

aws_rule_covers(rule, _) if rule.protocol in all_protocols

aws_rule_covers(rule, port) if lib.port_in_range(port, rule.from_port, rule.to_port)

open_v4_or_v6(body) if body.cidr_ipv4 in lib.open_cidrs

open_v4_or_v6(body) if body.cidr_ipv6 in lib.open_cidrs

vpc_rule_covers(body, _) if body.ip_protocol in all_protocols

vpc_rule_covers(body, port) if lib.port_in_range(port, body.from_port, body.to_port)

gcp_allow_covers(allow, _) if allow.protocol == "all"

# A tcp/udp allow block with no ports list opens every port.
gcp_allow_covers(allow, _) if {
	allow.protocol in {"tcp", "udp"}
	not allow.ports
}

gcp_allow_covers(allow, port) if {
	some spec in allow.ports
	lib.port_in_spec(port, spec)
}

azure_rule_exposes(rule, port) if {
	lower(rule.direction) == "inbound"
	lower(rule.access) == "allow"
	azure_source_open(rule)
	azure_port_covered(rule, port)
}

azure_source_open(rule) if rule.source_address_prefix in lib.azure_open_sources

azure_source_open(rule) if {
	some prefix in rule.source_address_prefixes
	prefix in lib.azure_open_sources
}

azure_port_covered(rule, port) if lib.port_in_spec(port, rule.destination_port_range)

azure_port_covered(rule, port) if {
	some spec in rule.destination_port_ranges
	lib.port_in_spec(port, spec)
}
