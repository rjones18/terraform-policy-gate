package tpg.network_test

import data.tpg.network
import rego.v1

res(type, body) := [{"path": "main.tf", "contents": {"resource": {type: {"r": [body]}}}}]

ports(results) := {to_number(regex.find_n(`\d+$`, r.msg, 1)[0]) | some r in results}

test_aws_sg_ssh_open_denied if {
	inp := res("aws_security_group", {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]})
	ports(network.deny) == {22} with input as inp
}

test_aws_sg_range_covers_postgres if {
	inp := res("aws_security_group", {"ingress": [{"from_port": 5000, "to_port": 6000, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]})
	ports(network.deny) == {5432} with input as inp
}

test_aws_sg_all_protocols_denied if {
	inp := res("aws_security_group", {"ingress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "ipv6_cidr_blocks": ["::/0"]}]})
	count(network.deny) == count(network.default_sensitive_ports) with input as inp
}

test_aws_sg_https_open_allowed if {
	inp := res("aws_security_group", {"ingress": [{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]})
	count(network.deny) == 0 with input as inp
}

test_aws_sg_ssh_from_vpn_allowed if {
	inp := res("aws_security_group", {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"]}]})
	count(network.deny) == 0 with input as inp
}

test_aws_sg_rule_egress_ignored if {
	inp := res("aws_security_group_rule", {"type": "egress", "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]})
	count(network.deny) == 0 with input as inp
}

test_aws_vpc_ingress_rule_denied if {
	inp := res("aws_vpc_security_group_ingress_rule", {"cidr_ipv4": "0.0.0.0/0", "from_port": 3306, "to_port": 3306, "ip_protocol": "tcp"})
	ports(network.deny) == {3306} with input as inp
}

test_variable_ports_skipped if {
	inp := res("aws_security_group", {"ingress": [{"from_port": "${var.port}", "to_port": "${var.port}", "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]})
	count(network.deny) == 0 with input as inp
}

test_gcp_firewall_rdp_denied if {
	inp := res("google_compute_firewall", {"source_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp", "ports": ["3389"]}]})
	ports(network.deny) == {3389} with input as inp
}

test_gcp_firewall_tcp_without_ports_denied if {
	inp := res("google_compute_firewall", {"source_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp"}]})
	count(network.deny) == count(network.default_sensitive_ports) with input as inp
}

test_gcp_firewall_egress_ignored if {
	inp := res("google_compute_firewall", {"direction": "EGRESS", "source_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp", "ports": ["22"]}]})
	count(network.deny) == 0 with input as inp
}

test_gcp_firewall_iap_range_allowed if {
	inp := res("google_compute_firewall", {"source_ranges": ["35.235.240.0/20"], "allow": [{"protocol": "tcp", "ports": ["22"]}]})
	count(network.deny) == 0 with input as inp
}

test_azure_rule_internet_ssh_denied if {
	inp := res("azurerm_network_security_rule", {"direction": "Inbound", "access": "Allow", "source_address_prefix": "Internet", "destination_port_range": "22"})
	ports(network.deny) == {22} with input as inp
}

test_azure_inline_rule_port_list_denied if {
	inp := res("azurerm_network_security_group", {"security_rule": [{"direction": "Inbound", "access": "Allow", "source_address_prefix": "*", "destination_port_ranges": ["443", "1433"]}]})
	ports(network.deny) == {1433} with input as inp
}

test_azure_deny_rule_ignored if {
	inp := res("azurerm_network_security_rule", {"direction": "Inbound", "access": "Deny", "source_address_prefix": "*", "destination_port_range": "*"})
	count(network.deny) == 0 with input as inp
}

test_custom_sensitive_ports if {
	inp := res("aws_security_group", {"ingress": [{"from_port": 8080, "to_port": 8080, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]})
	ports(network.deny) == {8080} with input as inp with data.policy_gate.sensitive_ports as [8080]
}
