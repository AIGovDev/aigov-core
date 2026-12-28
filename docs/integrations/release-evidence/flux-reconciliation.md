# Flux: correlate a reconciliation event to a release record

**Use this when:** Flux already sends reconciliation events and your release
directory needs to find the matching internal ID. The
[Flux Event API](https://fluxcd.io/flux/components/notification/events/) describes
the event envelope. The receiver should normalize a documented event
convention; it should not infer a revision by scraping the human message.

## Try paired source and revision

This example starts with an event that has already been normalized. The source
and revision jointly select the release; checking only the revision would
misattribute an event from a different source.

```sh
cat <<'JSON' | jq -r '
  .event as $event
  | if ($event.source // "") == "" or ($event.revision // "") == ""
    then "UNKNOWN"
    else [.releases[]
          | select(.source == $event.source and .revision == $event.revision)
          | .id]
         | if length == 1 then .[0] else "UNKNOWN" end
    end
'
{"event":{"source":"GitRepository/flux-system/app","revision":"main@sha1:test-a"},"releases":[{"source":"GitRepository/flux-system/app","revision":"main@sha1:test-a","id":"REL-42"}]}
JSON
```

Expect `REL-42`; changing only the event source or revision yields
`UNKNOWN`. Missing input or duplicate matches must not silently turn into a
success. Preserve the normalized source identity and revision and, if available,
the event time and event identifier for troubleshooting.

## Replay the match rule locally

The `jq` example shows only the source and revision pairing. The example
[`observer.py`](../../../examples/integrations/expansion/observer.py) also
requires a successful reconciliation.

From `examples/integrations/expansion`, run:

```sh
python flux/replay.py
```

It needs Python 3.11+ and no cluster. It posts synthetic events to the example
recorder on 127.0.0.1, maps what the recorder keeps, and prints one JSON line per
case. It exits 1 if a result differs from the expected one or there are no cases.
To use your own cases, pass the path of a JSON file as the argument.

### Match rule

A case returns a release ID only when its source and revision are registered
together in `flux/release-map.json` and the event has all four fields:

- `severity: info`
- `reason: ReconciliationSucceeded`
- `action: Reconcile`
- `reportingController: kustomize-controller`

Anything else returns `UNKNOWN`, including an event with a conflicting, empty or
non-text revision. The recorder keeps a revision longer than 256 characters as
`null`, so it cannot match either.

### Limits

- A match is not independent proof of a deployment.
- The sender is not authenticated.
- An event without `action` returns `UNKNOWN`.
- A `Reconcile` event sent while a Kustomization is being deleted can still match.

## Keep the evidence boundary visible

Authenticate your event delivery at the receiver according to your platform
policy. Avoid exposing notification payloads to broad audiences. Correlation is
not independent evidence that a workload reached the intended state. Validate
the event wiring and the runtime observer in a disposable environment before
making any decision depend on either one. No hosted Flux test is asserted.
