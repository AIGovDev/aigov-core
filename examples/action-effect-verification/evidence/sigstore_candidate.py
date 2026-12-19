"""Unsigned synthetic in-toto shape; not an integration or attestation."""
import argparse, hashlib, json, re

SHA=re.compile(r'sha256:[0-9a-f]{64}')

def candidate(approved,observed):
    if not SHA.fullmatch(approved) or (observed is not None and not SHA.fullmatch(observed)):
        raise ValueError('expected immutable sha256 digest')
    report={'synthetic':True,'source':'synthetic-kind-pod-status','observedDigest':observed}
    return {
        '_type':'https://in-toto.io/Statement/v1',
        'subject':[{'name':'example.invalid/aigov/demo','digest':{'sha256':approved[7:]}}],
        'predicateType':'https://example.invalid/aigov/approval-observation/v1',
        'predicate':{
            'synthetic':True,'approvedDigest':approved,'observedDigest':observed,
            'result':'UNKNOWN' if observed is None else 'MATCH' if observed==approved else 'MISMATCH',
            'observationReportSha256':hashlib.sha256(json.dumps(report,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'meaning':'report only; no admission or execution authorization',
        },
    }

if __name__=='__main__':
    p=argparse.ArgumentParser(description='Synthetic unsigned candidate. Never sign or publish this fixture.')
    p.add_argument('--case',choices=('match','mismatch','unknown'),default='match')
    p.add_argument('--predicate-only',action='store_true')
    p.add_argument('--self-test',action='store_true')
    a=p.parse_args()
    d='sha256:'+'1'*64
    cases={'match':d,'mismatch':'sha256:'+'2'*64,'unknown':None}
    if a.self_test:
        for k,v in cases.items():
            c=candidate(d,v)
            assert c['predicate']['result']==k.upper()
            assert c['subject'][0]['digest']['sha256']==d[7:]
        try:
            candidate(d,'latest')
        except ValueError:
            pass
        else:
            raise RuntimeError('mutable tag should be rejected')
        assert len({candidate(d,v)['predicate']['observationReportSha256'] for v in cases.values()})==3
        print('PASS 5 checks: MATCH, MISMATCH, UNKNOWN, immutable digest, observation sensitivity')
    else:
        c=candidate(d,cases[a.case])
        print(json.dumps(c['predicate'] if a.predicate_only else c,indent=2))
