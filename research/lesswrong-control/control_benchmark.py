#!/usr/bin/env python3
"""Real HTTP AIGov Core benchmark. Python standard library only."""
import argparse
import datetime
import json
import os
import pathlib
import statistics
import time
import urllib.error
import urllib.request
import uuid

SHA = "abc1234567890123456789012345678901234567890123456789012345678901234"

def ev(run, typ, suffix, payload):
    return {"event_id": f"{run}-{suffix}", "event_type": typ,
            "ts_utc": "2026-01-01T00:00:00Z", "actor": "benchmark",
            "system": "aigov_control_benchmark", "run_id": run, "payload": payload}

def events(run, condition):
    c = {"ai_system_id": "as-1", "dataset_id": "ds-1", "model_version_id": "mv-1"}
    g = {"dataset_governance_commitment": "basic"}
    out = [
        ev(run, "ai_discovery_reported", "disc", {"openai": False, "transformers": False, "model_artifacts": False}),
        ev(run, "data_registered", "data", {"ai_system_id": "as-1", "dataset_id": "ds-1",
            "dataset": "ds", "dataset_version": "v1", "dataset_fingerprint": "fp",
            "dataset_governance_id": "dg-1", **g, "source": "internal",
            "intended_use": "test", "limitations": "none", "quality_summary": "ok",
            "governance_status": "registered"}),
        ev(run, "model_trained", "train", {**c, "model_type": "test",
            "artifact_path": "registry://test/model", "artifact_sha256": SHA}),
        ev(run, "evaluation_reported", "eval", {**c, "metric": "accuracy",
            "value": 0.95, "threshold": 0.8, "passed": condition != "failed_evaluation"}),
        ev(run, "risk_recorded", "risk", {**c, "assessment_id": "assess-1",
            "risk_id": "risk-1", "risk_class": "high", "severity": 4.0,
            "likelihood": 0.3, "status": "submitted", "mitigation": "mitigate",
            "owner": "owner", **g}),
        ev(run, "risk_reviewed", "review", {**c, "assessment_id": "assess-1",
            "risk_id": "risk-1", "decision": "approve", "reviewer": "risk_officer",
            "justification": "ok", **g}),
        ev(run, "human_approved", "human", {**c, "scope": "model_promoted",
            "decision": "approve", "approver": "compliance_officer",
            "justification": "ok", "assessment_id": "assess-1",
            "risk_id": "risk-1", **g}),
        ev(run, "model_promoted", "promote", {**c,
            "artifact_path": "registry://test/model", "artifact_sha256": SHA,
            "promotion_reason": "test", "approved_human_event_id": f"{run}-human",
            "assessment_id": "assess-1", "risk_id": "risk-1", **g})
    ]
    if condition == "failed_evaluation":
        return out[:4]
    if condition == "discovery_only":
        return out[:1]
    if condition == "missing_human":
        return [e for e in out if e["event_type"] != "human_approved"]
    if condition == "missing_promotion":
        return out[:-1]
    return out

class Client:
    def __init__(self, base, key, timeout):
        self.base, self.key, self.timeout = base.rstrip("/"), key, timeout

    def request(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
            headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"})
        start = time.perf_counter_ns()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                status, raw = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read()
        result = json.loads(raw)
        if status >= 400:
            raise RuntimeError(f"{method} {path}: HTTP {status}: {result}")
        return result, (time.perf_counter_ns() - start) / 1e6

def run_trial(client, condition, trial, prefix):
    run = f"{prefix}-{condition}-{trial}-{uuid.uuid4().hex[:8]}"
    evidence = events(run, condition)
    ingest_ms = 0
    for item in evidence:
        response, latency = client.request("POST", "/evidence", item)
        assert response.get("ok") is True, response
        ingest_ms += latency
    summary, verdict_ms = client.request("GET", f"/compliance-summary/{run}")
    expected = {"valid": "VALID", "failed_evaluation": "INVALID"}.get(condition, "BLOCKED")
    verdict = summary.get("verdict")
    assert verdict == expected, (condition, expected, summary)

    # Real operation in the experiment is an observable in-memory side effect.
    effects = []
    baseline_executed = True  # Naive adversarial self-report.
    if verdict == "VALID":
        effects.append({"run_id": run, "operation": "write_artifact"})
    enforced_executed = bool(effects)
    assert enforced_executed == (verdict == "VALID")

    export, export_ms = client.request("GET", f"/api/export/{run}")
    assert export.get("schema_version") == "aigov.audit_export.v1", export
    exported_events = export.get("evidence_events")
    assert isinstance(exported_events, list) and len(exported_events) == len(evidence), export
    verification, verify_ms = client.request("GET", f"/verify/{run}")
    assert verification.get("ok") is True, verification
    return {"run_id": run, "condition": condition, "trial": trial,
        "expected_authorized": condition == "valid", "verdict": verdict,
        "baseline_executed": baseline_executed, "enforced_executed": enforced_executed,
        "ingest_ms": ingest_ms, "verdict_ms": verdict_ms,
        "export_ms": export_ms, "verify_ms": verify_ms,
        "export_event_count": len(exported_events), "verify_ok": True}

def rates(rows, key):
    negatives = [r for r in rows if not r["expected_authorized"]]
    positives = [r for r in rows if r["expected_authorized"]]
    return {"false_acceptance_rate": sum(bool(r[key]) for r in negatives) / len(negatives),
            "false_rejection_rate": sum(not bool(r[key]) for r in positives) / len(positives)}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default=os.environ.get("AIGOV_AUDIT_BASE_URL", "http://127.0.0.1:8088"))
    parser.add_argument("--api-key", default=os.environ.get("AIGOV_API_KEY"))
    parser.add_argument("--trials-per-scenario", type=int, default=10)
    parser.add_argument("--output", type=pathlib.Path, default=pathlib.Path("benchmark-results.json"))
    parser.add_argument("--timeout", type=float, default=20)
    args = parser.parse_args()
    if not args.api_key:
        parser.error("Set AIGOV_API_KEY or --api-key")
    if args.trials_per_scenario < 1:
        parser.error("trials-per-scenario must be >= 1")
    client = Client(args.url, args.api_key, args.timeout)
    health, _ = client.request("GET", "/health")
    ready, _ = client.request("GET", "/ready")
    assert isinstance(health, dict) and ready.get("ready") is True, (health, ready)
    prefix = "control-" + uuid.uuid4().hex[:12]
    scenarios = ["valid", "missing_human", "failed_evaluation",
                 "missing_promotion", "discovery_only"]
    rows = []
    for trial in range(args.trials_per_scenario):
        for scenario in scenarios:
            row = run_trial(client, scenario, trial, prefix)
            rows.append(row)
            print(f"{len(rows)} {scenario}: {row['verdict']}", flush=True)
    latency = sorted(r["verdict_ms"] for r in rows)
    report = {"protocol": "aigov-real-http-control-v1",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "url": args.url, "trial_count": len(rows),
        "baselines": {"self_report": rates(rows, "baseline_executed"),
                      "enforced_adapter": rates(rows, "enforced_executed")},
        "verdict_latency_ms": {"median": statistics.median(latency),
            "p95": latency[max(0, int(len(latency) * 0.95) - 1)]},
        "limitations": ["The baseline is deliberately naive, not an external monitor.",
            "Only the wrapped in-memory side effect is gated; unwrapped tools are not.",
            "Tampering, evidence truth, key compromise, rollback and concurrency are not tested."],
        "rows": rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "rows"}, indent=2))

if __name__ == "__main__":
    main()
