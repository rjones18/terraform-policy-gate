package tpg.tagging_test

import data.tpg.tagging
import rego.v1

bucket(tags) := {"path": "main.tf", "contents": {"resource": {"aws_s3_bucket": {"b": [{"tags": tags}]}}}}

test_missing_tags_denied if {
	results := tagging.deny with input as [bucket({"Name": "b"})]
	some r in results
	r.id == "TPG007"
	contains(r.msg, "Owner, Environment")
}

test_no_tags_attribute_denied if {
	inp := [{"path": "main.tf", "contents": {"resource": {"aws_vpc": {"v": [{"cidr_block": "10.0.0.0/16"}]}}}}]
	count(tagging.deny) == 1 with input as inp
}

test_all_tags_present_allowed if {
	count(tagging.deny) == 0 with input as [bucket({"Owner": "platform", "Environment": "prod"})]
}

test_case_insensitive_keys if {
	count(tagging.deny) == 0 with input as [bucket({"owner": "platform", "environment": "prod"})]
}

test_provider_default_tags_count if {
	provider := {"path": "providers.tf", "contents": {"provider": {"aws": [{"default_tags": [{"tags": {"Owner": "platform"}}]}]}}}
	count(tagging.deny) == 0 with input as [provider, bucket({"Environment": "prod"})]
}

test_dynamic_resource_tags_skipped if {
	count(tagging.deny) == 0 with input as [bucket("${var.tags}")]
}

test_dynamic_provider_default_tags_skipped if {
	provider := {"path": "providers.tf", "contents": {"provider": {"aws": [{"default_tags": [{"tags": "${local.tags}"}]}]}}}
	count(tagging.deny) == 0 with input as [provider, bucket({})]
}

test_gke_resource_labels_checked if {
	inp := [{"path": "gke.tf", "contents": {"resource": {"google_container_cluster": {"c": [{"resource_labels": {"owner": "platform"}}]}}}}]
	results := tagging.deny with input as inp
	some r in results
	contains(r.msg, "resource_labels: Environment")
}

test_google_default_labels_count if {
	provider := {"path": "providers.tf", "contents": {"provider": {"google": [{"default_labels": {"owner": "a", "environment": "b"}}]}}}
	bucket_gcs := {"path": "main.tf", "contents": {"resource": {"google_storage_bucket": {"b": [{"name": "x"}]}}}}
	count(tagging.deny) == 0 with input as [provider, bucket_gcs]
}

test_untaggable_resource_ignored if {
	inp := [{"path": "main.tf", "contents": {"resource": {"aws_route": {"r": [{"route_table_id": "x"}]}}}}]
	count(tagging.deny) == 0 with input as inp
}

test_custom_required_tags if {
	results := tagging.deny with input as [bucket({"Owner": "a", "Environment": "b"})]
		with data.policy_gate.required_tags as ["CostCenter"]
	some r in results
	contains(r.msg, "CostCenter")
}
