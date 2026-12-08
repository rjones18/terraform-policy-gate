# Required ownership tags / labels on taggable resources.
#
# TPG007  taggable resource missing a required tag or label           MEDIUM
#
# Required keys come from data.policy_gate.required_tags (default Owner,
# Environment) and are compared case-insensitively so the same config works for
# GCP's lowercase label keys. Provider-level aws default_tags and google
# default_labels count toward the requirement. Tags set from an expression
# (var.tags, merge(...)) can't be evaluated statically and are skipped.
package tpg.tagging

import data.tpg.lib
import rego.v1

default_required_tags := ["Owner", "Environment"]

required_tags := data.policy_gate.required_tags if {
	data.policy_gate.required_tags
} else := default_required_tags

# Resource type -> attribute that holds its tags/labels.
tag_field := {
	"aws_apprunner_service": "tags",
	"aws_db_instance": "tags",
	"aws_dms_replication_instance": "tags",
	"aws_dynamodb_table": "tags",
	"aws_ecr_repository": "tags",
	"aws_ecs_cluster": "tags",
	"aws_ecs_service": "tags",
	"aws_eks_cluster": "tags",
	"aws_iam_role": "tags",
	"aws_instance": "tags",
	"aws_kms_key": "tags",
	"aws_lambda_function": "tags",
	"aws_lb": "tags",
	"aws_rds_cluster": "tags",
	"aws_s3_bucket": "tags",
	"aws_security_group": "tags",
	"aws_subnet": "tags",
	"aws_vpc": "tags",
	"azurerm_container_app": "tags",
	"azurerm_container_app_environment": "tags",
	"azurerm_key_vault": "tags",
	"azurerm_kubernetes_cluster": "tags",
	"azurerm_linux_virtual_machine": "tags",
	"azurerm_linux_web_app": "tags",
	"azurerm_network_security_group": "tags",
	"azurerm_resource_group": "tags",
	"azurerm_storage_account": "tags",
	"azurerm_virtual_network": "tags",
	"google_cloud_run_v2_service": "labels",
	"google_compute_instance": "labels",
	"google_container_cluster": "resource_labels",
	"google_storage_bucket": "labels",
}

deny contains lib.finding("TPG007", "MEDIUM", file, sprintf("%s.%s", [type, name]), msg) if {
	some [file, type, name, body] in lib.resources
	field := tag_field[type]
	cloud := split(type, "_")[0]
	not cloud in dynamic_defaults
	not lib.is_expression(object.get(body, field, {}))
	present := tag_keys(object.get(body, field, {})) | provider_default_keys(cloud)
	missing := [t | some t in required_tags; not lower(t) in present]
	count(missing) > 0
	msg := sprintf("%s.%s is missing required %s: %s", [type, name, field, concat(", ", missing)])
}

tag_keys(tags) := {lower(k) | some k, _ in tags} if is_object(tags)

tag_keys(tags) := set() if not is_object(tags)

provider_default_keys("aws") := {lower(k) |
	some [_, "aws", body] in lib.providers
	some dt in body.default_tags
	is_object(dt.tags)
	some k, _ in dt.tags
}

provider_default_keys("google") := {lower(k) |
	some [_, "google", body] in lib.providers
	is_object(body.default_labels)
	some k, _ in body.default_labels
}

provider_default_keys("azurerm") := set()

# Clouds whose provider-level defaults are set from an expression; we can't
# know which keys they supply, so the tagging check stands down for them.
dynamic_defaults contains "aws" if {
	some [_, "aws", body] in lib.providers
	some dt in body.default_tags
	lib.is_expression(dt.tags)
}

dynamic_defaults contains "google" if {
	some [_, "google", body] in lib.providers
	lib.is_expression(body.default_labels)
}
