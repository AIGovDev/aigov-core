# Hosted validation for the synthetic Terraform storage module

## Evaluation gate

- Adds a path-filtered, non-deploying GitHub Actions workflow for the expansion Terraform examples. The runner has read-only repository access, does not persist checkout credentials, and cannot use an OIDC token.
- The workflow uses Terraform 1.13.5, checks formatting, initializes without a backend, loads the AWS provider schema and selects only `least-privilege.tftest.hcl`. That file uses a mock AWS provider and explicitly runs two plans: the separate evidence-writer/auditor permission case and rejection of the same IAM principal.
- Local formatting passed on the module. The local executor could not start the AWS provider's Unix socket, so provider schema validation and mock plan results must be confirmed by the hosted run. No claim is made here about AWS account behavior.

## Human approval gate

No real AWS resources, account changes, credentials, provider-backed plan, Terraform apply, or deployment is authorized by this example. The mock cases validate configuration expectations, not effective permissions on a deployed account. Existing branch protection and review apply.
