"""Offline AIONARA contract fixture. This does not execute Core or AIONARA."""
import hashlib
import json
import unittest


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Fixture:
    def __init__(self):
        self.callbacks = []
        self.receipts = {}
        self.bound = {}

    def submit(self, task_id, arguments, permitted):
        fingerprint = digest(arguments)
        if not permitted or (task_id in self.bound and self.bound[task_id] != fingerprint):
            return {"verdict": "DENY", "dispatched": False, "status": "submitted"}
        self.bound[task_id] = fingerprint
        self.callbacks.append(task_id)
        return {"verdict": "ALLOW", "dispatched": True, "status": "submitted"}


class OfflineContractTest(unittest.TestCase):
    def test_allowed_denied_and_changed_replay(self):
        fixture = Fixture()
        allowed = fixture.submit("synthetic-001", {"operation": "inspect"}, True)
        denied = fixture.submit("synthetic-002", {"operation": "inspect"}, False)
        replay = fixture.submit("synthetic-001", {"operation": "changed"}, True)
        self.assertEqual(fixture.callbacks, ["synthetic-001"])
        self.assertEqual(allowed, {"verdict": "ALLOW", "dispatched": True, "status": "submitted"})
        for result in (denied, replay):
            self.assertEqual(result["verdict"], "DENY")
            self.assertFalse(result["dispatched"])
        self.assertNotIn("synthetic-001", fixture.receipts)
        receipt = {"task_id": "synthetic-001", "result": "synthetic"}
        stored_digest = digest(receipt)
        fixture.receipts["synthetic-001"] = (receipt, stored_digest)
        observed, expected = fixture.receipts["synthetic-001"]
        self.assertEqual(digest(observed), expected)
        self.assertNotEqual(digest({**observed, "result": "modified"}), expected)


if __name__ == "__main__":
    unittest.main()
