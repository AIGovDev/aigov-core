"""Verify corporate CLA approvals reviewed on the protected staging branch.

Signed documents stay in the private legal archive. Only a reviewed digest and
the authorized GitHub identity are recorded here. PR-head files are never read.
"""
import base64
import hashlib
import json
import pathlib
import re
from datetime import datetime

ROOT = pathlib.Path(__file__).resolve().parents[1]
APPROVALS = ROOT / "legal" / "corporate-cla-approvals.json"
AGREEMENT = "legal/published/corporate-contributor-license-agreement.md"
HEX = re.compile(r"[0-9a-f]{64}")
LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")


def approved(repo, login, uid, get, approvals_path=APPROVALS):
    """Return true only for an explicitly reviewed, identity-bound approval.

    The caller must load this module and approvals from protected staging.
    The reviewer is responsible for verifying signatory authority and privately
    archiving the executed agreement before a reviewed approval is merged.
    """
    if type(uid) is not int or uid <= 0 or not isinstance(login, str) or not LOGIN.fullmatch(login):
        return False
    try:
        doc = json.loads(pathlib.Path(approvals_path).read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("schema") != 1 or not isinstance(doc.get("approvals"), list):
            raise ValueError("Invalid corporate CLA approval store")
        entries = doc["approvals"]
        seen_ids, seen_logins = set(), set()
        match = None
        for item in entries:
            if not isinstance(item, dict):
                raise ValueError("Invalid corporate CLA approval")
            user, user_id = item.get("github_login"), item.get("github_user_id")
            if (not isinstance(user, str) or not LOGIN.fullmatch(user)
                    or type(user_id) is not int or user_id <= 0
                    or user.casefold() in seen_logins or user_id in seen_ids
                    or item.get("repo") != repo or item.get("status") != "approved"
                    or not isinstance(item.get("organization"), str) or not item["organization"].strip()
                    or not isinstance(item.get("reviewed_by"), str) or not LOGIN.fullmatch(item["reviewed_by"])
                    or not isinstance(item.get("reviewed_at"), str)
                    or not item["reviewed_at"].endswith("Z")
                    or not isinstance(item.get("agreement_sha256"), str) or not HEX.fullmatch(item["agreement_sha256"])
                    or not isinstance(item.get("evidence_sha256"), str) or not HEX.fullmatch(item["evidence_sha256"])):
                raise ValueError("Invalid or duplicate corporate CLA approval")
            datetime.fromisoformat(item["reviewed_at"].replace("Z", "+00:00"))
            seen_ids.add(user_id)
            seen_logins.add(user.casefold())
            if (user.casefold(), user_id) == (login.casefold(), uid):
                match = item
        if not match:
            return False
        # Bind the approval to the published corporate agreement on main.
        blob = get(f"/repos/{repo}/contents/{AGREEMENT}?ref=main")
        if not isinstance(blob, dict) or blob.get("encoding") != "base64":
            raise ValueError("Invalid published corporate agreement")
        digest = hashlib.sha256(base64.b64decode(blob["content"], validate=False)).hexdigest()
        return digest == match["agreement_sha256"]
    except (OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Corporate CLA verification unavailable") from exc
