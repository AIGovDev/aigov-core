"""Synthetic fixture; no payment API, credentials, or network."""
import json
import sqlite3

SPECS = {
    "blocked": (False, None, "blocked"),
    "approved_noop": (True, None, "approved_no_effect"),
    "pending": (True, ("pending", 1200, "USD"), "pending"),
    "completed": (True, ("succeeded", 1200, "USD"), "completed"),
    "failed": (True, ("failed", 1200, "USD"), "failed"),
    "wrong_amount": (True, ("succeeded", 100, "USD"), "mismatch"),
    "observed_without_approval": (False, ("succeeded", 1200, "USD"), "mismatch"),
    "read_unavailable": (True, None, "unknown"),
}
INTENT = ("order-demo", "request-demo", 1200, "USD")

def classify(approved, observed, intent, *, available):
    if not available:
        return "unknown"
    if observed is None:
        return "approved_no_effect" if approved else "blocked"
    status, amount, currency = observed
    if not approved or (amount, currency) != intent[2:]:
        return "mismatch"
    return {"pending": "pending", "succeeded": "completed", "failed": "failed"}.get(status, "unknown")

def replay(case):
    approved, change, _ = SPECS[case]
    order, request, _, _ = INTENT
    receipt = {"approved": approved, "agent_report": "success" if approved else "blocked"}
    with sqlite3.connect(":memory:") as db:
        db.execute("""CREATE TABLE refunds (
            order_id TEXT, request_id TEXT, status TEXT, amount INTEGER,
            currency TEXT, PRIMARY KEY (order_id, request_id)
        )""")
        db.execute("INSERT INTO refunds VALUES (?,?,?,?,?)",
                   (order, "previous-request", "succeeded", 1200, "USD"))
        if change is not None:
            db.execute("INSERT INTO refunds VALUES (?,?,?,?,?)", (order, request, *change))
        available = case != "read_unavailable"
        observed = (
            db.execute("SELECT status, amount, currency FROM refunds WHERE order_id=? AND request_id=?",
                       (order, request)).fetchone() if available else None
        )
        return {
            "fixture": case, **receipt, "authoritative_read_available": available,
            "observed": observed,
            "outcome": classify(approved, observed, INTENT, available=available),
        }

if __name__ == "__main__":
    print(json.dumps([replay(case) for case in SPECS], indent=2))
