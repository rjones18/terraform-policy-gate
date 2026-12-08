# Terraform Policy Gate

[![CI](https://github.com/rjones18/terraform-policy-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/rjones18/terraform-policy-gate/actions/workflows/ci.yml)
![OPA](https://img.shields.io/badge/policy-OPA%2FRego-7d9199)
![License](https://img.shields.io/badge/license-MIT-blue)

A reusable GitHub Action that **blocks insecure Terraform before it merges**. It combines [Checkov](https://www.checkov.io/)'s 1,000+ built-in checks with custom **OPA/Rego** policies for org standards Checkov doesn't cover, then:

- 🚦 **Blocks the PR** on findings at or above a severity threshold (default `HIGH`)
- 💬 **Posts one PR comment** per directory and updates it on every push, instead of adding a new one each time
- 📍 **Annotates the diff** inline at the offending line
- ⏳ **Supports risk exceptions that expire.** Every accepted risk needs a reason and an expiry date, and when it lapses the finding blocks again
- 🧹 **Flags stale exceptions** and inline `checkov:skip` comments that never expire

Every Terraform module repo calls the same action, so the security baseline is defined once and enforced everywhere.

## Why

Scanners like Checkov already exist. Rolling them out across many repos is the hard part:

| Problem | How the gate handles it |
|---|---|
| Open-source Checkov reports **no severities**, so you either block on everything or nothing | A curated [severity map](config/checkov-severity.yaml) plus per-repo overrides |
| Teams silence findings with `#checkov:skip`, which **never expires** | Exceptions live in `.policy-gate.yaml` with a mandatory reason, ticket and expiry (max 180 days by default) |
| Org standards (pinning, tagging, approved ports) aren't in any off-the-shelf scanner | Custom Rego policies with their own unit tests |
| PR bots spam a new comment on every push | One comment per directory, updated in place |

## Quick start

Add `.github/workflows/policy-gate.yml` to any Terraform repo:

```yaml
name: Policy Gate
on: pull_request

permissions:
  contents: read
  pull-requests: write   # to post the findings comment

jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: rjones18/terraform-policy-gate@v1
        with:
          working-directory: .
```

Then make the `gate` job a **required status check** in branch protection so a blocked PR can't be merged.

### Inputs

| Input | Default | Description |
|---|---|---|
| `working-directory` | `.` | Terraform directory to scan |
| `config` | `<dir>/.policy-gate.yaml` | Path to the gate config |
| `fail-on` | from config (`HIGH`) | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `NONE` (report only) |
| `comment-on-pr` | `true` | Post/update the PR comment |
| `checkov-version` / `conftest-version` | pinned | Scanner versions |

Outputs: `result` (`pass`/`fail`), `blocking-findings`, `total-findings`, `report-path`.

## Configuration

Everything is optional. Drop a `.policy-gate.yaml` next to your Terraform:

```yaml
fail_on: HIGH                        # CRITICAL | HIGH | MEDIUM | LOW | NONE
required_tags: [Owner, Environment]  # for TPG007, case-insensitive
sensitive_ports: [22, 3389, 5432]    # for TPG006
max_exception_days: 180              # longest allowed exception window

severity_overrides:
  CKV_AWS_144: LOW                   # cross-region replication isn't required here

skip_checks: [CKV2_AWS_62]           # turn a check off entirely

exceptions:
  - id: CKV2_AWS_6
    resource: aws_s3_bucket.logs     # optional; glob patterns allowed, omit for all resources
    reason: Public access is blocked account-wide by an SCP
    ticket: SEC-142
    expires: 2027-03-31
```

Exceptions are validated: a missing `reason` or `expires`, or an expiry beyond `max_exception_days`, fails the run. After the expiry date passes, the finding blocks again and the report flags it.

## Custom policies

| ID | Severity | Rule | Clouds |
|---|---|---|---|
| `TPG001` | HIGH | Git module source not pinned to a semver tag or commit SHA (`?ref=main` is rejected) | all |
| `TPG002` | HIGH | Registry module without a `version` constraint | all |
| `TPG003` | MEDIUM | `required_providers` entry without a version constraint | all |
| `TPG004` | CRITICAL | Literal credentials in a provider block | AWS, GCP, Azure |
| `TPG005` | CRITICAL | Secret-looking variable (`*password*`, `*token*`, …) with a hardcoded default | all |
| `TPG006` | CRITICAL | Ingress from `0.0.0.0/0` / `::/0` to SSH, RDP, or database/cache ports | AWS SG + rules, GCP firewall, Azure NSG |
| `TPG007` | MEDIUM | Taggable resource missing required tags/labels (honors `default_tags` / `default_labels`) | AWS, GCP, Azure |

Each policy has positive and negative tests under [`tests/policies`](tests/policies) (`opa test`, 46 cases). Values set from expressions (`var.x`, `merge(...)`) can't be resolved statically, so they're skipped rather than guessed. That avoids false positives at the cost of a known blind spot (see the roadmap).

> **Custom rules catch things Checkov misses:** in [`examples/insecure`](examples/insecure), hardcoded provider credentials go unflagged by Checkov's `CKV_AWS_41`, which only matches real-looking `AKIA…` keys. `TPG004` catches them, and `TPG006` extends the SSH/RDP checks to Postgres, MySQL, SQL Server, Redis, Elasticsearch, and MongoDB on all three clouds.

## How it works

```mermaid
flowchart LR
  PR[Pull request] --> A[action.yml]
  A --> C[Checkov<br/>built-in checks]
  A --> O[Conftest + Rego<br/>TPG001–TPG007]
  C --> G[policy_gate.py]
  O --> G
  Y[.policy-gate.yaml<br/>overrides + exceptions] --> G
  S[checkov-severity.yaml] --> G
  G --> R{Blocking<br/>findings?}
  R -- yes --> F[❌ Fail check + annotate diff]
  R -- no --> P[✅ Pass]
  G --> M[PR comment + job summary]
```

Conftest runs with `--combine`, so policies see every `.tf` file at once. For example, `default_tags` in `providers.tf` satisfies the tag requirement for resources in `main.tf`.

### Securing the action itself

A security gate is part of your supply chain, so the action is hardened:

- Third-party actions are **pinned to full commit SHAs**
- The Conftest binary is **verified against the release's SHA-256 checksums** before use
- Scanners install into an **isolated venv**, leaving the caller's Python environment untouched
- All inputs reach shell steps through `env:`, never `${{ }}` interpolation, which **prevents script injection**
- `persist-credentials: false` on checkout. The only write permission is `pull-requests: write`, used for the comment
- On fork PRs (read-only token) commenting degrades to a warning, and the job summary still carries the report

## Run it locally

```bash
pip install checkov pyyaml          # plus conftest: brew install conftest
python scripts/policy_gate.py --dir examples/insecure   # exit 1, 8 blocking findings
python scripts/policy_gate.py --dir examples/secure     # exit 0
```

Exit codes: `0` passed, `1` blocking findings, `2` config or tool error.

### Tests

```bash
opa test policies tests/policies -v          # 46 Rego tests
python -m unittest discover -s tests -v      # 25 Python tests
```

CI also **dogfoods the action** on every PR: it must pass `examples/secure` and must block `examples/insecure`.

## Rollout: my own module repos

The gate will be rolled out across my Terraform modules ([AWS-VPC](https://github.com/rjones18/AWS-VPC-TERRAFORM-MODULE), [AWS-EKS](https://github.com/rjones18/AWS-EKS-TERRAFORM-MODULE), [AWS-ECS](https://github.com/rjones18/AWS-ECS-TERRAFORM-MODULE), [GCP-GKE](https://github.com/rjones18/GCP-GKE-TERRAFORM-MODULE), and more), with before/after results recorded here.

| Module | Blocking before | Blocking after | Notes |
|---|---|---|---|
| _in progress_ | | | |

## Roadmap

- [ ] Roll out to all module repos and publish before/after results
- [ ] SARIF output for the GitHub **Security** tab
- [ ] Optional `terraform plan` JSON mode, so policies can evaluate resolved values instead of skipping expressions
- [ ] Policy bundles per cloud with opt-in/opt-out by ID

## License

[MIT](LICENSE)
