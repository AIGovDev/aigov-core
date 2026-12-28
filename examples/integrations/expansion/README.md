# AIGov integration starters

These synthetic examples test narrow integration points; they are not claims of
vendor support, customer adoption, or legal compliance. Run commands from this
directory with Python 3.11+. The local smoke suite also needs PyYAML.

| Action | Starter and expected behavior | Remaining platform check |
|---|---|---|
| 2 · Argo CD | `python observer.py argo argocd/application.json` reports a matching controller revision; a mismatched/incomplete view is unknown. | Run [PostSync](https://argo-cd.readthedocs.io/en/stable/user-guide/sync-waves/) in a disposable single-cluster setup with the named Application. |
| 3 · Flux | `python observer.py flux flux/event.json flux/release-map.json` maps a successful reconciliation of the registered source/revision to `sandbox-release-0042`; failed, unfinished, unrelated and conflicting events are unknown. `python flux/replay.py` replays synthetic cases through the local recorder. | Wire an authenticated internal consumer of [Flux events](https://fluxcd.io/flux/components/notification/events/) to this stdin mapper. It is not a webhook server. |
| 4 · Backstage | Register `backstage/template.yaml` in lab [Scaffolder](https://backstage.io/docs/features/software-templates/writing-templates/). The skeleton has ownership configuration and a smoke test. | A GitLab integration/action and platform owner group are needed. Run only against an approved, private disposable destination. |
| 5 · LiteLLM | Import `litellm/aigov_callback.py` from the fixture directory and append `aigov_metadata_callback` to Python `litellm.callbacks`. The output contains only a valid call ID, model identifier and UTC event time. | Run with your [LiteLLM callback](https://docs.litellm.ai/docs/observability/custom_callback) version and logging policy. It does not configure or silence other callbacks. |
| 6 · Conftest | `conftest test -p conftest conftest/allowed.yaml` should pass; substituting `denied.yaml` must fail. | Wire the [Conftest policy](https://github.com/open-policy-agent/conftest) into consumer CI. This starter is not a Core policy import. |
| 7 · Terraform | In `terraform/`, run `terraform init -backend=false`, `terraform fmt -check`, `terraform validate`, and `terraform test`. Tests use a mock AWS provider and plan steps only. | Review real IAM trust, region, account separation and retention before any real plan or apply. None is needed for these fixtures. |
| 8 · ServiceNow | `python observer.py servicenow servicenow/change.fixture.json CHG0000042` builds a bounded lookup and joins a unique matching change `sys_id` to a digest reference. | Replace the fixture with a permitted read of a test [Table API](https://developer.servicenow.com/print_page.do?category=null&identifier=c_TableAPI&module=api&release=zurich) record and a trusted evidence index. |
| 9 · Jira | `python observer.py jira jira/issue.fixture.json jira/evidence.fixture.json` plans an attachment to the designated release issue. Byte-identical evidence already present returns `ALREADY_PRESENT`. | Actual Jira [attachments are issue-scoped](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-attachments/); use an issue for the release, not a version attachment field. |
| 10 · Camunda | Inspect `camunda/approval-and-observation.bpmn`: a human decision and a later independent worker output. The fixture `camunda/worker_fixture.py` consumes JSON on stdin. | The [Camunda 8 task](https://docs.camunda.io/docs/components/modeler/bpmn/user-tasks/) and job worker require engine and worker configuration. BPMN is XML-only without a diagram. |

- **Argo CD:** Generate the source ConfigMap with
  `kubectl -n argocd create configmap aigov-revision-observer-code --from-file=observer.py --dry-run=client -o yaml`.
  Include the output and the hook declarations in the lab Application source.
  The Job has only `get` on the named Application. Its result is a controller
  report, not a Pod image observation or proof of deploy success. A PostSync
  hook can run while the overall sync operation is marked running.
- **Flux:** A release ID needs a registered source and revision and four event
  fields: `severity: info`, `reason: ReconciliationSucceeded`,
  `action: Reconcile` and `reportingController: kustomize-controller`. From
  `examples/integrations/expansion`, run `python flux/replay.py` to replay the
  synthetic cases without a cluster. A match is not proof of a deployment. It
  does not authenticate the sender or read the workload. A `Reconcile` event
  sent while a Kustomization is being deleted can still match.
- **Terraform:** The default S3 encryption is SSE-S3. This example does not
  implement Object Lock or retention enforcement. Readers require the object
  key; there is no listing, deletion or write permission in the reader policy.
- **Jira:** Read the test release issue's `attachment` field, then hash the
  downloaded bytes for the candidate filename. The fixture's `sha256` is
  computed by that consumer, not native Jira metadata. Route upload plans
  through one serialized writer per issue. A digest filename does not give
  atomic retry/locking on Jira. A duplicate or same-name content mismatch is a
  conflict, not a reason to upload again. This example makes no requests.
- **Camunda:** The human task starts with a blank local `approver_decision` and maps
  its completion output to `approval`. Only the exact value
  `approved` reaches the observation task, whose output is mapped to
  `verification_result`; otherwise there is no observation. The worker fixture
  only categorizes readback and never mutates a service.

Use `python test_expansion.py -v` for local checks.
