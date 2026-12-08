package tpg.credentials_test

import data.tpg.credentials
import rego.v1

ids(results) := {r.id | some r in results}

test_aws_literal_keys_denied if {
	inp := [{"path": "provider.tf", "contents": {"provider": {"aws": [{"access_key": "AKIAEXAMPLE", "secret_key": "abc"}]}}}]
	results := credentials.deny with input as inp
	count(results) == 2
	ids(results) == {"TPG004"}
}

test_aws_keys_from_variables_allowed if {
	inp := [{"path": "provider.tf", "contents": {"provider": {"aws": [{"access_key": "${var.key}"}]}}}]
	count(credentials.deny) == 0 with input as inp
}

test_google_credentials_file_denied if {
	inp := [{"path": "provider.tf", "contents": {"provider": {"google": [{"credentials": "key.json"}]}}}]
	"TPG004" in ids(credentials.deny) with input as inp
}

test_azure_client_secret_denied if {
	inp := [{"path": "provider.tf", "contents": {"provider": {"azurerm": [{"client_secret": "s3cr3t", "features": [{}]}]}}}]
	"TPG004" in ids(credentials.deny) with input as inp
}

test_secret_variable_default_denied if {
	inp := [{"path": "variables.tf", "contents": {"variable": {"db_password": [{"default": "hunter2"}]}}}]
	"TPG005" in ids(credentials.deny) with input as inp
}

test_secret_variable_without_default_allowed if {
	inp := [{"path": "variables.tf", "contents": {"variable": {"db_password": [{"sensitive": true}]}}}]
	count(credentials.deny) == 0 with input as inp
}

test_secret_variable_empty_default_allowed if {
	inp := [{"path": "variables.tf", "contents": {"variable": {"api_key": [{"default": ""}]}}}]
	count(credentials.deny) == 0 with input as inp
}

test_non_secret_variable_default_allowed if {
	inp := [{"path": "variables.tf", "contents": {"variable": {"region": [{"default": "us-east-1"}]}}}]
	count(credentials.deny) == 0 with input as inp
}
