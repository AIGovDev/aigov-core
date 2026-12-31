"""Synthetic receipt integrity does not imply decision-history completeness."""
import hashlib
import json
import unittest


def digest(packet):
    data = json.dumps(packet, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def inspect_packet(packet, receipt_digest, expected_head):
    integrity = digest(packet) == receipt_digest
    records = {record["id"]: record for record in packet}
    if len(records) != len(packet) or expected_head not in records:
        return integrity, False
    seen = set()
    current = expected_head
    while current is not None:
        if current in seen or current not in records:
            return integrity, False
        seen.add(current)
        current = records[current].get("supersedes")
    return integrity, len(seen) == len(records)


class DecisionHistoryTest(unittest.TestCase):
    def setUp(self):
        self.packet = [
            {"id": "d1", "decision": "reject", "supersedes": None},
            {"id": "d2", "decision": "approve", "supersedes": "d1"},
        ]

    def test_complete_packet(self):
        self.assertEqual(inspect_packet(self.packet, digest(self.packet), "d2"), (True, True))

    def test_valid_receipt_with_missing_parent(self):
        incomplete = self.packet[1:]
        self.assertEqual(inspect_packet(incomplete, digest(incomplete), "d2"), (True, False))

    def test_modified_bytes_are_separate_from_completeness(self):
        changed = [dict(record) for record in self.packet]
        changed[0]["decision"] = "modified"
        self.assertEqual(inspect_packet(changed, digest(self.packet), "d2"), (False, True))

    def test_cycle_is_incomplete(self):
        cyclic = [dict(record) for record in self.packet]
        cyclic[0]["supersedes"] = "d2"
        self.assertEqual(inspect_packet(cyclic, digest(cyclic), "d2"), (True, False))


if __name__ == "__main__":
    unittest.main()
