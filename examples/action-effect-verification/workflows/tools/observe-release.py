"""Read-only, staging-only example. Report Kubernetes API observations."""
import datetime, json, os, re, subprocess, sys
from pathlib import Path

CONTEXT = NAMESPACE = 'aigov-demo-staging'
DIGEST = r'sha256:[0-9a-f]{64}'
IMAGE_ID = re.compile(r'@(' + DIGEST + r')$')

def get(resource, name=None):
    cmd = ['kubectl', '--context', CONTEXT, '--namespace', NAMESPACE, '--request-timeout=8s', 'get', resource]
    if name:
        cmd.append(name)
    return json.loads(subprocess.run(cmd+['-o','json'], check=True, capture_output=True, timeout=12).stdout)

def owned(obj, uid, kind):
    return any(r.get('controller') is True and r.get('uid') == uid and r.get('kind') == kind
               for r in obj.get('metadata', {}).get('ownerReferences', []) or [])

def verify(expected, container, d, d2, sets, pods):
    def result(verdict, reason, seen=None):
        return dict(verdict=verdict, reason=reason, observed_digests=sorted(set(seen or [])))
    md, md2 = d['metadata'], d2['metadata']
    status = d.get('status', {})
    count = d['spec'].get('replicas', 1)
    if not md.get('uid') or not md.get('resourceVersion') or md.get('generation') is None or (
          md.get('uid'), md.get('resourceVersion')) != (md2.get('uid'), md2.get('resourceVersion')):
        return result('UNKNOWN','Deployment changed during observation')
    if not count or status.get('observedGeneration') != md.get('generation') or any(
          status.get(k, 0) != count for k in ('replicas','updatedReplicas','readyReplicas','availableReplicas')):
        return result('UNKNOWN','Rollout is not fully reported ready')
    uids = {r['metadata']['uid'] for r in sets.get('items', []) if owned(r, md['uid'], 'Deployment')}
    active = [p for p in pods.get('items', []) if not p.get('metadata', {}).get('deletionTimestamp')
              and any(owned(p, uid, 'ReplicaSet') for uid in uids)]
    if len(active) != count:
        return result('UNKNOWN','Missing or excess non-terminating workload pods')
    seen = []
    for p in active:
        candidates = [s for s in p.get('status', {}).get('containerStatuses', []) if s.get('name') == container]
        if len(candidates) != 1 or candidates[0].get('ready') is not True:
            return result('UNKNOWN','Target container not uniquely ready', seen)
        c = candidates[0]
        m = IMAGE_ID.search(c.get('imageID') or '')
        if not m or not isinstance(c.get('state', {}).get('running'), dict):
            return result('UNKNOWN','Runtime manifest digest not observable', seen)
        seen.append(m[1])
    if any(v != expected for v in seen):
        return result('MISMATCH','At least one runtime digest differs', seen)
    return result('MATCH','All observed ready pod digests match', seen)

def main():
    report = {'source': 'kubernetes_pod_status_imageID', 'context': CONTEXT,
              'namespace': NAMESPACE, 'verdict': 'UNKNOWN', 'reason': 'Observation failed',
              'time_utc': datetime.datetime.now(datetime.timezone.utc).isoformat()}
    try:
        name, container, expected = (os.environ[key] for key in ('DEPLOYMENT','CONTAINER','EXPECTED_DIGEST'))
        if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,62}', name) or not re.fullmatch(
                r'[a-z0-9][a-z0-9-]{0,62}', container) or not re.fullmatch(DIGEST, expected):
            raise ValueError('Invalid input')
        report['expected_digest'] = expected
        d = get('deployment', name)
        sets, pods = get('replicasets'), get('pods')
        report.update(verify(expected,container,d,get('deployment',name),sets,pods))
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        pass
    Path('aigov-release-verification.json').write_text(json.dumps(report,indent=2)+'\n')
    print(report['verdict']+': '+report['reason'])
    return 0 if report['verdict']=='MATCH' else 1

if __name__ == '__main__':
    sys.exit(main())
