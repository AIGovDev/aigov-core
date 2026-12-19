"""Offline check of the exact public synthetic fixture; not a production verifier."""
import copy, hashlib, json, sys, zipfile
from base64 import b64decode, b64encode
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ZIP_SHA = 'bd730afc2b30a5e5636c45dd6e96f81e13b0281f625b17a51b7900ae54b8d4bf'

def sha(b): return hashlib.sha256(b).hexdigest()
def canon(x): return sha(json.dumps(x, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode())

def verify(doc, key):
    s, = doc['signatures']
    if (s['kind'], s['payload_version'], s['issuer_id']) != ('ed25519', 2, 'aigov-export-signer'):
        raise ValueError('only the synthetic v2 fixture is supported')
    v = dict(s['canonical_payload'])
    v.update({k:s[k] for k in ('payload_version','issuer_id','signer','created_at_utc','expires_at_utc')})
    v['document_sha256'] = canon({k:v for k,v in doc.items() if k != 'signatures'})
    d = canon(v)
    if d != s['payload_digest_sha256']:
        raise ValueError('signed document mismatch')
    Ed25519PublicKey.from_public_bytes(key).verify(b64decode(s['signature']['value'],validate=True),d.encode())

def reject(doc,key):
    try:
        verify(doc,key)
    except (ValueError,InvalidSignature):
        return
    raise RuntimeError('expected rejection')

def main(p):
    anchor, = json.loads(p.with_name("trust-demo.json").read_text())
    if anchor["issuer_id"] != "aigov-export-signer" or len(anchor["pubkeys_base64"]) != 1:
        raise ValueError("unexpected synthetic trust fixture")
    key=b64decode(anchor["pubkeys_base64"][0],validate=True)
    if sha(p.read_bytes()) != ZIP_SHA:
        raise ValueError('not the pinned public synthetic ZIP')
    with zipfile.ZipFile(p) as z:
        m=json.loads(z.read('manifest.json'))
        expected=m.pop('canonical_bundle_digest_sha256')
        m['files'].sort(key=lambda row:row['path'])
        if canon(m) != expected or not all(sha(z.read(f['path']))==f['sha256'] for f in m['files']):
            raise ValueError('manifest or content hash mismatch')
        doc=json.loads(z.read('audit_export.json'))
    verify(doc,key)
    t=copy.deepcopy(doc)
    t['decision']['verdict'] = 'SYNTHETIC_TAMPER_CHECK'
    reject(t,key)
    t=copy.deepcopy(doc)
    s=t['signatures'][0]['signature']
    raw=bytearray(b64decode(s['value']))
    raw[0]^=1
    s['value']=b64encode(raw).decode()
    reject(t,key)
    reject(doc,bytes(32))
    print('PASS: archive, manifest, file hashes, v2 Ed25519; changed verdict, bit-flip and wrong key rejected. Replay and real-world meaning not tested.')

if __name__ == '__main__':
    main(Path(sys.argv[1]))
