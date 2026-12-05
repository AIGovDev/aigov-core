import unittest
from nacl.signing import SigningKey
from checkpoint_attestation import canonical_statement, verify_attestation

class AttestationTests(unittest.TestCase):
    def test_scope_and_integrity(self):
        key = SigningKey.generate()
        statement = {"schema":"aigov.checkpoint.v1","issuer":"org-a","tenant":"tenant-a","count":3,"head":"a"*64}
        signature = key.sign(canonical_statement(statement)).signature.hex()
        trust = {("org-a","tenant-a"): key.verify_key.encode().hex()}
        def check(value=statement, sig=signature, anchors=trust, tenant="tenant-a", floor=3):
            return verify_attestation(value,sig,anchors,expected_issuer="org-a",expected_tenant=tenant,minimum_count=floor)
        self.assertTrue(check())
        self.assertFalse(check(dict(statement,head="b"*64)))
        self.assertFalse(check(tenant="tenant-b"))
        self.assertFalse(check(floor=4))
        self.assertFalse(check(anchors={}))
        self.assertFalse(check(sig="00"*64))
        self.assertFalse(check(dict(statement,count=True)))

    def test_signed_chain_and_prior_anchor(self):
        import hashlib
        import io
        import json
        from checkpoint_attestation import verify_attested_ledger
        key = SigningKey.generate()
        trust = {("org-a","tenant-a"): key.verify_key.encode().hex()}
        event = '{"event_id":"a"}'
        head = hashlib.sha256(("GENESIS\n"+event).encode()).hexdigest()
        line = (json.dumps({"event_json":event,"prev_hash":"GENESIS","record_hash":head})+"\n").encode()
        statement = {"schema":"aigov.checkpoint.v1","issuer":"org-a","tenant":"tenant-a","count":1,"head":head}
        sig = key.sign(canonical_statement(statement)).signature.hex()
        def check(data=line, prior=head):
            return verify_attested_ledger(io.BytesIO(data),statement,sig,trust,expected_issuer="org-a",expected_tenant="tenant-a",previous_count=1,previous_head=prior)
        self.assertTrue(check()["verified"])
        with self.assertRaises(ValueError):
            check(prior="b"*64)
        with self.assertRaises(ValueError):
            check(data=b"")


class KeyLifecycleTests(unittest.TestCase):
    """Rotation overlap, kid selection, removal, and revocation for checkpoint attestation keys."""

    def setUp(self):
        from checkpoint_attestation import attestation_status, key_id_for_public_key
        self.status = attestation_status
        self.kid_for = key_id_for_public_key
        self.old = SigningKey.generate()
        self.new = SigningKey.generate()
        self.statement = {"schema": "aigov.checkpoint.v1", "issuer": "org-a", "tenant": "tenant-a", "count": 3, "head": "c" * 64}
        self.msg_sig_old = self.old.sign(canonical_statement(self.statement)).signature.hex()
        self.msg_sig_new = self.new.sign(canonical_statement(self.statement)).signature.hex()

    def _trust(self, *entries):
        return {("org-a", "tenant-a"): list(entries)}

    def _entry(self, key, **extra):
        return dict({"public_key_hex": key.verify_key.encode().hex()}, **extra)

    def _check(self, sig, trust, kid=None):
        return self.status(self.statement, sig, trust, expected_issuer="org-a", expected_tenant="tenant-a", minimum_count=3, kid=kid)

    def test_overlap_verifies_both_keys_by_kid(self):
        trust = self._trust(self._entry(self.old), self._entry(self.new))
        self.assertEqual(self._check(self.msg_sig_old, trust, kid=self.kid_for(bytes(self.old.verify_key))), "valid")
        self.assertEqual(self._check(self.msg_sig_new, trust, kid=self.kid_for(bytes(self.new.verify_key))), "valid")

    def test_kid_must_name_the_signing_key(self):
        trust = self._trust(self._entry(self.old), self._entry(self.new))
        self.assertEqual(self._check(self.msg_sig_old, trust, kid=self.kid_for(bytes(self.new.verify_key))), "invalid")

    def test_missing_kid_with_several_keys_is_refused_not_tried(self):
        trust = self._trust(self._entry(self.old), self._entry(self.new))
        self.assertEqual(self._check(self.msg_sig_old, trust), "invalid")

    def test_removed_key_no_longer_verifies(self):
        trust = self._trust(self._entry(self.new))
        self.assertEqual(self._check(self.msg_sig_old, trust, kid=self.kid_for(bytes(self.old.verify_key))), "invalid")

    def test_revoked_key_is_refused_live_and_reported_in_archival_status(self):
        trust = self._trust(self._entry(self.old, revoked_at_utc="2026-06-01T00:00:00Z"), self._entry(self.new))
        kid_old = self.kid_for(bytes(self.old.verify_key))
        self.assertEqual(self._check(self.msg_sig_old, trust, kid=kid_old), "key_revoked_time_unverified")
        from checkpoint_attestation import verify_attestation
        self.assertFalse(verify_attestation(self.statement, self.msg_sig_old, trust, expected_issuer="org-a",
                                            expected_tenant="tenant-a", minimum_count=3, kid=kid_old))

    def test_legacy_single_key_still_accepted_without_kid(self):
        trust = {("org-a", "tenant-a"): self.old.verify_key.encode().hex()}
        self.assertEqual(self._check(self.msg_sig_old, trust), "valid")
