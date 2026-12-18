# Prefect: check whether an approved ticket update took effect

A synthetic example of Prefect's [typed pause and resume](https://www.prefect.io/docs/v3/advanced/interactive) followed by a separate read-only observation. The Prefect UI/API handles the approval step; the second task ignores the first task's reported success and reads the temporary SQLite fixture. The approval is scoped to the intended row, starting version, target and operation ID by a SHA-256 fingerprint. A denial or mismatched fingerprint returns before the attempted update.

| Synthetic result | Meaning |
| --- | --- |
| `OBSERVED_EFFECT` | Read-only query saw the expected status, version and operation ID. |
| `APPROVED_NO_EFFECT` | The attempted action reported success, but the row remained unchanged. |
| `UNKNOWN` | The observed state was unavailable or did not match a supported fixture outcome. |
| `NOT_ATTEMPTED` | The approval was denied or did not match the intent. |

## Run the API smoke

Use a fresh virtual environment and the pinned Prefect version:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
PREFECT_HOME="$(mktemp -d)" PREFECT_SERVER_ANALYTICS_ENABLED=false python -B smoke.py
```

The smoke harness uses a disposable loopback Prefect server to exercise the typed schema and pause/resume API. It simulates an approver for normal effect, approved no-op, inaccessible observation, denial and mismatched approval. It does not involve a human or Prefect Cloud.

## Try it manually

In a fresh shell with the same environment, start `PREFECT_HOME="$(mktemp -d)" PREFECT_SERVER_ANALYTICS_ENABLED=false prefect server start --host 127.0.0.1 --port 4200`. In another shell with the same virtual environment, run:

```sh
PREFECT_HOME="$(mktemp -d)" PREFECT_API_URL=http://127.0.0.1:4200/api python -B demo.py no_effect
```

Open the run in the local UI (`http://127.0.0.1:4200`) before the two-minute pause expires. Choose Resume, approve or deny the typed request, and only approve the displayed fingerprint corresponding to the synthetic intent printed in the flow log. Try `effect` or `unreadable` instead for the other observations.

This proves no enforcement in a customer system, authorization of a user's identity, production security, crash/retry behavior, or a cryptographically independent evidence source. The local API is for this controlled demonstration only; the typed input does not establish approval authority. Do not copy the disposable server and same-process fixture trust assumptions into production.
