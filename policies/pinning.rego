# Supply-chain pinning for modules and providers.
#
# TPG001  git-sourced module without a pinned tag or commit          HIGH
# TPG002  registry module without a version constraint                HIGH
# TPG003  required_providers entry without a version constraint       MEDIUM
package tpg.pinning

import data.tpg.lib
import rego.v1

deny contains lib.finding("TPG001", "HIGH", file, sprintf("module.%s", [name]), msg) if {
	some [file, name, mod] in lib.modules
	is_git_source(mod.source)
	not pinned_git_ref(mod.source)
	msg := sprintf("Module %q pulls from git without pinning ?ref= to a semver tag or full commit SHA: %s", [name, mod.source])
}

deny contains lib.finding("TPG002", "HIGH", file, sprintf("module.%s", [name]), msg) if {
	some [file, name, mod] in lib.modules
	is_registry_source(mod.source)
	not mod.version
	msg := sprintf("Registry module %q has no version constraint, so every init can pull a new release: %s", [name, mod.source])
}

deny contains lib.finding("TPG003", "MEDIUM", file, sprintf("terraform.required_providers.%s", [name]), msg) if {
	some [file, name, spec] in lib.required_providers
	is_object(spec)
	not spec.version
	msg := sprintf("Provider %q is declared without a version constraint", [name])
}

is_git_source(src) if startswith(src, "git::")

is_git_source(src) if startswith(src, "git@")

is_git_source(src) if regex.match(`^(https://)?(github\.com|bitbucket\.org)/`, src)

is_git_source(src) if regex.match(`\.git(//|\?|$)`, src)

# Accept a semver tag (v1.2.3, 1.2.3-rc1) or a full 40-char commit SHA. Branch
# names like ?ref=main are deliberately rejected: they move.
pinned_git_ref(src) if regex.match(`[?&]ref=(v?\d+\.\d+\.\d+[0-9A-Za-z.+-]*|[0-9a-f]{40})(&|$)`, src)

# Registry sources look like NAMESPACE/NAME/PROVIDER, optionally prefixed with
# a private registry hostname.
is_registry_source(src) if {
	not is_git_source(src)
	not startswith(src, "./")
	not startswith(src, "../")
	not contains(src, "::")
	regex.match(`^([a-z0-9.-]+\.[a-z]+/)?[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$`, src)
}
