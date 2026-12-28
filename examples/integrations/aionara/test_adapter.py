import unittest

from adapter import EXTENSION, OfflineWorker, canonical_digest, submit_envelope


class AdapterTest(unittest.TestCase):
    def test_submit_contract_and_no_acceptance(self):
        message = submit_envelope("synthetic-001", "inspect")
        action = message["params"]["message"]["metadata"][EXTENSION]
        self.assertEqual(action["action"], "submit")
        worker = OfflineWorker()
        result = worker("task.submit", {"task_id": "synthetic-001", "operation": "inspect"}, "local")
        self.assertTrue(result["success"])
        self.assertEqual(worker.status, "TASK_STATE_INPUT_REQUIRED")
        self.assertIsNone(worker.receipt)

    def test_unknown_task_and_digest(self):
        worker = OfflineWorker()
        result = worker("task.submit", {"task_id": "unknown", "operation": "inspect"}, "local")
        self.assertFalse(result["success"])
        self.assertEqual(worker.status, "TASK_STATE_WORKING")
        self.assertEqual(canonical_digest({"b": 2, "a": 1}), canonical_digest({"a": 1, "b": 2}))
        self.assertNotEqual(canonical_digest({"a": 1}), canonical_digest({"a": 2}))


if __name__ == "__main__":
    unittest.main()
