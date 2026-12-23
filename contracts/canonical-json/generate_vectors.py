"""Generate contracts/canonical-json/vectors_<version>.json from the three canonicalizers in Core.

Run from the repository root with the Core Python environment installed:
    python contracts/canonical-json/generate_vectors.py <version-label> <output-path>
Each case records the canonical bytes (hex) or the exception class for the audit serializer,
the standards digest serializer, and the policy-signature payload serializer.
"""
import hashlib, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import canonical_cases
from aigov_py.canonical_json import canonical_bytes
from aigov_py.standards.common import canonical_json as standards_canonical_json
from aigov_py.policy_bundle_signing import canonical_policy_payload_bytes

def outcome(fn, obj):
    try:
        out = fn(obj)
        data = out if isinstance(out, bytes) else out.encode("utf-8")
        return {"hex": data.hex()}
    except Exception as e:  # record the failure class
        return {"error": type(e).__name__}

vectors = []
for name, factory in canonical_cases.CASES:
    obj = factory()
    if isinstance(obj, dict) and "signatures" not in obj:
        pol_obj = obj  # policy payload removes "signatures" only; cases never contain it
    vectors.append({
        "name": name,
        "audit": outcome(canonical_bytes, obj),
        "standards": outcome(standards_canonical_json, obj),
        "policy": outcome(lambda o: canonical_policy_payload_bytes(o) if isinstance(o, dict) else canonical_policy_payload_bytes({"v": o}), obj),
    })
doc = {
    "contract": "aigov.canonical_json_vectors",
    "version": sys.argv[1],
    "cases_sha256": hashlib.sha256((Path(__file__).resolve().parent / "canonical_cases.py").read_bytes()).hexdigest(),
    "vectors": vectors,
}
Path(sys.argv[2]).write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print("wrote", sys.argv[2], len(vectors), "cases")
