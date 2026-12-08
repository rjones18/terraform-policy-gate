# Shared helpers for terraform-policy-gate policies.
#
# Policies run under `conftest --parser hcl2 --combine`, so `input` is a list of
# {"path": <file>, "contents": <parsed HCL>} objects covering every .tf file in
# the scanned directory. That lets rules look across files (e.g. provider
# default_tags declared in providers.tf, resources declared in main.tf).
package tpg.lib

import rego.v1

severities := {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

# finding builds the structured result the gate script consumes. Conftest puts
# every key except "msg" into the result metadata.
finding(id, severity, file, resource, msg) := {
	"msg": msg,
	"id": id,
	"severity": severity,
	"file": file,
	"resource": resource,
}

# resources yields [file, type, name, body] for every resource block.
resources contains [f.path, type, name, body] if {
	some f in input
	some type, named in f.contents.resource
	some name, bodies in named
	some body in bodies
}

# providers yields [file, name, body] for every provider block.
providers contains [f.path, name, body] if {
	some f in input
	some name, bodies in f.contents.provider
	some body in bodies
}

# modules yields [file, name, body] for every module block.
modules contains [f.path, name, body] if {
	some f in input
	some name, bodies in f.contents.module
	some body in bodies
}

# variables yields [file, name, body] for every variable block.
variables contains [f.path, name, body] if {
	some f in input
	some name, bodies in f.contents.variable
	some body in bodies
}

# required_providers yields [file, name, spec] for every required_providers entry.
required_providers contains [f.path, name, spec] if {
	some f in input
	some tf in f.contents.terraform
	some rp in tf.required_providers
	some name, spec in rp
}

# An HCL value the parser could not resolve (var.x, local.y, function calls)
# comes through as a "${...}" string. Policies treat these as unknown and skip
# them rather than guessing.
is_expression(v) if {
	is_string(v)
	contains(v, "${")
}

is_literal_string(v) if {
	is_string(v)
	v != ""
	not is_expression(v)
}

open_cidrs := {"0.0.0.0/0", "::/0"}

# Azure NSG source prefixes that mean "anywhere on the internet".
azure_open_sources := {"*", "0.0.0.0/0", "::/0", "Internet", "Any"}

# port_in_range is true when port p falls inside [from, to]. Non-numeric
# bounds (expressions) are treated as unknown and never match.
port_in_range(p, from, to) if {
	is_number(from)
	is_number(to)
	from <= p
	p <= to
}

# port_in_spec matches a port against a string spec such as "22", "20-30" or
# "*", as used by GCP firewalls and Azure NSG rules.
port_in_spec(_, "*")

port_in_spec(p, spec) if {
	is_string(spec)
	regex.match(`^\d+$`, spec)
	to_number(spec) == p
}

port_in_spec(p, spec) if {
	is_string(spec)
	regex.match(`^\d+-\d+$`, spec)
	parts := split(spec, "-")
	to_number(parts[0]) <= p
	p <= to_number(parts[1])
}

port_in_spec(p, spec) if {
	is_number(spec)
	spec == p
}
