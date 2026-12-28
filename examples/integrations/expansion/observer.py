"""Small observation adapters for synthetic fixtures, not a Core verifier."""

import argparse
import hashlib
import json
import re
import ssl
import sys
import urllib.parse
import urllib.request
from pathlib import Path

FLUX_SUCCESS_FIELDS = {
    "severity": "info",
    "reason": "ReconciliationSucceeded",
    "action": "Reconcile",
    "reportingController": "kustomize-controller",
}


def argo(document):
    status = document.get("status", {})
    operation = status.get("operationState", {})
    observed = status.get("sync", {}).get("revision")
    completed = operation.get("syncResult", {}).get("revision")
    if (
        not isinstance(observed, str)
        or not observed
        or observed != completed
        or status.get("sync", {}).get("status") != "Synced"
        or status.get("health", {}).get("status") != "Healthy"
        or operation.get("phase") not in {"Running", "Succeeded"}
    ):
        return {"observation": "UNKNOWN", "revision": None}
    return {"observation": "CONTROLLER_REPORTED_REVISION", "revision": observed}


def argo_kubernetes(namespace, app):
    for value in (namespace, app):
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,62}", value):
            raise ValueError("Invalid Kubernetes object name")
    account = Path("/var/run/secrets/kubernetes.io/serviceaccount")
    url = f"https://kubernetes.default.svc/apis/argoproj.io/v1alpha1/namespaces/{namespace}/applications/{app}"
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    try:
        context = ssl.create_default_context(cafile=str(account / "ca.crt"))
        token = (account / "token").read_text().strip()
        request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
            NoRedirect(),
        )
        with opener.open(request, timeout=5) as response:
            payload = response.read(2_000_001)
        if len(payload) > 2_000_000:
            raise ValueError("Application response exceeds the fixture size limit")
        return argo(json.loads(payload))
    except (OSError, ValueError, AttributeError):
        return {"observation": "UNKNOWN", "revision": None}


def flux(event, releases):
    obj = event.get("involvedObject") if isinstance(event, dict) else None
    if not isinstance(obj, dict):
        return {"observation": "UNKNOWN", "reason": "unrecognized_source"}
    key_parts = (obj.get("kind"), obj.get("namespace"), obj.get("name"))
    if not all(isinstance(part, str) and part for part in key_parts):
        return {"observation": "UNKNOWN", "reason": "unrecognized_source"}
    key = "/".join(key_parts)
    if not all(event.get(field) == value for field, value in FLUX_SUCCESS_FIELDS.items()):
        return {"observation": "UNKNOWN", "reason": "not_a_successful_reconciliation"}
    metadata = event.get("metadata", {})
    if not isinstance(metadata, dict):
        return {"observation": "UNKNOWN", "reason": "missing_or_conflicting_revision"}
    revisions = [
        val for field, val in metadata.items()
        if field == "revision" or field.endswith("/revision")
    ]
    if not all(isinstance(val, str) and val for val in revisions) or len(set(revisions)) != 1:
        return {"observation": "UNKNOWN", "reason": "missing_or_conflicting_revision"}
    revision = revisions[0]
    release = releases.get(key, {}).get(revision)
    if not release:
        return {"observation": "UNKNOWN", "reason": "unmapped_revision"}
    return {
        "observation": "CONTROLLER_EVENT_CORRELATED",
        "source": key,
        "revision": revision,
        "release_id": release,
        "unverified": ["deployed image digest", "application state", "signer identity"],
    }


def snow_query(number):
    if not re.fullmatch(r"CHG[0-9]{7,16}", number):
        raise ValueError("Expected a ServiceNow change number")
    query = urllib.parse.urlencode({
        "sysparm_query": f"number={number}",
        "sysparm_fields": "sys_id,number",
        "sysparm_limit": "2",
    })
    return f"/api/now/table/change_request?{query}"


def snow_link(number, response, by_change):
    snow_query(number)
    rows = response.get("result", [])
    if len(rows) != 1 or rows[0].get("number") != number:
        raise ValueError("Change request missing or ambiguous")
    row_id = rows[0].get("sys_id", "")
    if not re.fullmatch(r"[0-9a-f]{32}", row_id):
        raise ValueError("Invalid change request sys_id")
    evidence = by_change.get(row_id)
    if not isinstance(evidence, dict) or evidence.get("change_number") != number:
        raise ValueError("Evidence link is missing or bound to another change")
    digest = evidence.get("evidence_sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Invalid evidence digest reference")
    return {
        "number": number, "sys_id": row_id, "evidence_sha256": digest,
        "observation": "REFERENCE_ONLY",
    }


def jira_plan(issue, evidence, current):
    if not re.fullmatch(r"[A-Z][A-Z0-9]{0,15}-[1-9][0-9]*", issue):
        raise ValueError("Invalid Jira issue key")
    digest = hashlib.sha256(evidence).hexdigest()
    filename = f"aigov-evidence-{digest}.json"
    matches = [item for item in current if item.get("filename") == filename]
    if not matches:
        return {
            "action": "UPLOAD_ONCE", "filename": filename, "sha256": digest,
            "path": f"/rest/api/3/issue/{issue}/attachments",
        }
    if len(matches) != 1 or matches[0].get("sha256") != digest:
        return {"action": "CONFLICT", "filename": filename, "sha256": digest}
    return {"action": "ALREADY_PRESENT", "filename": filename, "sha256": digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", choices=("argo", "argo-kubernetes", "flux", "servicenow", "jira"))
    parser.add_argument("input", help="Fixture input or namespace in argo-kubernetes mode")
    parser.add_argument("other", nargs="?", help="Flux map, ServiceNow number, Jira artifact or Argo application")
    args = parser.parse_args()
    if args.adapter != "argo" and args.other is None:
        parser.error(f"{args.adapter} requires a second argument")
    if args.adapter == "argo-kubernetes":
        result = argo_kubernetes(args.input, args.other)
    else:
        raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text()
        payload = json.loads(raw)
        if args.adapter == "argo":
            result = argo(payload)
        elif args.adapter == "flux":
            result = flux(payload, json.loads(Path(args.other).read_text()))
        elif args.adapter == "servicenow":
            result = snow_link(args.other, payload["table_response"], payload["evidence_by_sys_id"])
            result["table_query"] = snow_query(args.other)
        else:
            result = jira_plan(payload["issue"], Path(args.other).read_bytes(), payload["attachments"])
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
