package tpg.pinning_test

import data.tpg.pinning
import rego.v1

mod(source) := [{"path": "main.tf", "contents": {"module": {"m": [{"source": source}]}}}]

ids(results) := {r.id | some r in results}

test_git_branch_ref_denied if {
	"TPG001" in ids(pinning.deny) with input as mod("github.com/rjones18/AWS-VPC-TERRAFORM-MODULE?ref=main")
}

test_git_no_ref_denied if {
	"TPG001" in ids(pinning.deny) with input as mod("git::https://github.com/rjones18/x.git")
}

test_git_semver_tag_allowed if {
	count(pinning.deny) == 0 with input as mod("github.com/rjones18/AWS-VPC-TERRAFORM-MODULE?ref=v1.2.0")
}

test_git_sha_allowed if {
	count(pinning.deny) == 0 with input as mod("git::https://github.com/rjones18/x.git?ref=3d3c42e5aac5ba805825da76410c181273ba90b1")
}

test_git_subdir_with_tag_allowed if {
	count(pinning.deny) == 0 with input as mod("git::https://github.com/org/mods.git//vpc?ref=1.0.0")
}

test_local_module_allowed if {
	count(pinning.deny) == 0 with input as mod("../modules/vpc")
}

test_registry_without_version_denied if {
	"TPG002" in ids(pinning.deny) with input as mod("terraform-aws-modules/vpc/aws")
}

test_registry_with_version_allowed if {
	inp := [{"path": "main.tf", "contents": {"module": {"m": [{"source": "terraform-aws-modules/vpc/aws", "version": "5.8.1"}]}}}]
	count(pinning.deny) == 0 with input as inp
}

test_github_shorthand_is_git_not_registry if {
	results := pinning.deny with input as mod("github.com/org/repo")
	ids(results) == {"TPG001"}
}

test_provider_without_version_denied if {
	inp := [{"path": "versions.tf", "contents": {"terraform": [{"required_providers": [{"aws": {"source": "hashicorp/aws"}}]}]}}]
	"TPG003" in ids(pinning.deny) with input as inp
}

test_provider_with_version_allowed if {
	inp := [{"path": "versions.tf", "contents": {"terraform": [{"required_providers": [{"aws": {"source": "hashicorp/aws", "version": "~> 5.0"}}]}]}}]
	count(pinning.deny) == 0 with input as inp
}
