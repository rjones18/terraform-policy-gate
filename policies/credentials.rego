# Static credentials committed to Terraform code.
#
# TPG004  literal credential in a provider block                     CRITICAL
# TPG005  secret-looking variable with a hardcoded default            CRITICAL
package tpg.credentials

import data.tpg.lib
import rego.v1

provider_secret_args := {
	"aws": {"access_key", "secret_key", "token"},
	"google": {"credentials", "access_token"},
	"azurerm": {"client_secret", "client_certificate_password"},
}

deny contains lib.finding("TPG004", "CRITICAL", file, sprintf("provider.%s", [name]), msg) if {
	some [file, name, body] in lib.providers
	some arg in provider_secret_args[name]
	lib.is_literal_string(body[arg])
	msg := sprintf("Provider %q sets %q to a literal value. Use OIDC / workload identity or environment credentials instead", [name, arg])
}

secret_name_pattern := `(?i)(password|passwd|secret|token|api_?key|access_?key|private_?key|client_?secret)`

deny contains lib.finding("TPG005", "CRITICAL", file, sprintf("var.%s", [name]), msg) if {
	some [file, name, body] in lib.variables
	regex.match(secret_name_pattern, name)
	lib.is_literal_string(body.default)
	msg := sprintf("Variable %q looks like a secret but has a hardcoded default. Remove the default and source it from a secret manager", [name])
}
