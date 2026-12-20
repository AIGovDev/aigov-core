# One-command local quickstart audit

## Scope
Adds an explicit local developer script, README entry and pull-request workflow. It uses the existing Compose stack and four-route synthetic smoke assertions, with fresh run IDs and a named local Compose project. No hosted services, permissions, policies, backend routes or existing release tags are changed.

## Evaluation gate
Status: pass for Bash syntax and four mocked process-level cases; real container CI pending.
- bash -n passed.
- Executed the actual smoke script and fixture against mocked docker/curl commands: happy path exits 0; failed Compose start, liveness timeout and incorrect verdict all exit nonzero. No inherited hosted URL/key used. This does not prove real network/service compatibility.
- The new workflow runs the actual Docker-backed demo and removes volumes only on the dedicated disposable runner. Docker is unavailable in the local evaluation environment.

## Security assessment
Local development defaults only, loopback listener and existing test key. No curl-to-shell install, no external agent/model action, no hosted egress for smoke, no automatic deletion of local volumes. Requires a local Docker engine, Bash, curl and Python; first build can take several minutes. No production guarantee or legal compliance claim.

## Human approval gate
Status: pending maintainer review and successful real container CI under existing branch protections.
