# Argo CD: record the revision a full sync reports

**Use this when:** a release team needs to connect a completed Argo CD sync to
its existing release record. The example is observation-only. It does not roll
back, promote, or modify an Application.

[Argo CD's sync phase guide](https://argo-cd.readthedocs.io/en/latest/user-guide/sync-waves/)
describes PostSync timing. Argo CD does not run hooks during selective sync;
absence of the observation on that path is expected, not evidence of failure.

## Inspect a synthetic Application

The relevant observation is the revision associated with the sync operation, not
the desired revision from the spec. Compare it with the controller's current
reported revision and require a successful operation phase:

```sh
cat <<'JSON' | jq -r '
  (.status.operationState.syncResult.revision // "") as $completed
  | (.status.sync.revision // "") as $reported
  | if .status.operationState.phase == "Succeeded"
       and $completed != "" and $completed == $reported
    then "OBSERVED " + $completed
    else "UNKNOWN"
    end
'
{"status":{"operationState":{"phase":"Succeeded","syncResult":{"revision":"test-rev-a"}},"sync":{"revision":"test-rev-a"}}}
JSON
```

Expect `OBSERVED test-rev-a`. Change one revision to `test-rev-b` and expect
`UNKNOWN`. If reading the Application itself fails, do not reuse an old result.

## Move the check to a disposable environment

Read a single named Application using a service account with only `get`,
scoped to that Application's namespace. Retain the namespace/name, completed
revision and observation time alongside your release ID. Start with one
Git-backed source. Treat a multi-source result, a missing revision or a mismatch
as unresolved rather than selecting a revision by position.

A successful sync records what the controller reports. It does not prove a
specific container image is running. For that claim, collect the observed image
digest separately from the workload and compare it to the artifact actually
approved for release. No cluster test is asserted by this guide.
