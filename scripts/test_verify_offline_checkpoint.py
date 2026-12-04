import hashlib
import io
import json
import unittest
from verify_offline_checkpoint import verify

class CheckpointTests(unittest.TestCase):
    def test_checkpoint(self):
        event = '{"event_id":"a"}'
        head = hashlib.sha256(("GENESIS\n" + event).encode()).hexdigest()
        line = (json.dumps({"event_json":event,"prev_hash":"GENESIS","record_hash":head})+"\n").encode()
        self.assertTrue(verify(io.BytesIO(line),1,head)["verified"])
        for bad in (line[:-1], b"", line+line, line.replace(b'GENESIS',b'ALTERED')):
            with self.assertRaises(ValueError):
                verify(io.BytesIO(bad),1,head)
        with self.assertRaises(ValueError):
            verify(io.BytesIO(line),1,"0"*64)

    def test_rejects_malformed_record_shapes(self):
        for content in (b"[]\n", b'null\n', b'{"event_json":1}\n'):
            with self.subTest(content=content), self.assertRaises((ValueError, KeyError, TypeError)):
                verify(io.BytesIO(content), 1, "0" * 64)

    def test_bounds_line_and_total_input(self):
        event = '{"event_id":"a"}'
        head = hashlib.sha256(("GENESIS\n" + event).encode()).hexdigest()
        line = (json.dumps({"event_json":event,"prev_hash":"GENESIS","record_hash":head})+"\n").encode()
        with self.assertRaisesRegex(ValueError, "record exceeds size limit"):
            verify(io.BytesIO(line), 1, head, max_line_bytes=len(line) - 1)
        with self.assertRaisesRegex(ValueError, "ledger exceeds size limit"):
            verify(io.BytesIO(line), 1, head, max_bytes=len(line) - 1)

    def test_rejects_boolean_or_excessive_checkpoint_count(self):
        with self.assertRaises(ValueError):
            verify(io.BytesIO(), True, "0" * 64)
        with self.assertRaises(ValueError):
            verify(io.BytesIO(), 1_000_001, "0" * 64)
