"""Reproduce the fixture checks without any live services."""
from pathlib import Path
import copy
import runpy

root=Path(__file__).resolve().parents[1]
v=runpy.run_path(str(root/'workflows/tools/observe-release.py'))['verify']
a,b=('sha256:'+ch*64 for ch in 'ab')
d={'metadata':{'uid':'d','generation':1,'resourceVersion':'a'},'spec':{'replicas':2},'status':{k:2 for k in ['replicas','updatedReplicas','readyReplicas','availableReplicas']}}
d['status']['observedGeneration']=1
def owner(kind,uid): return [{'controller':True,'uid':uid,'kind':kind}]
rs={'items':[{'metadata':{'uid':'s','ownerReferences':owner('Deployment','d')}}]}
def pod(im): return {'metadata':{'ownerReferences':owner('ReplicaSet','s')},'status':{'containerStatuses':[{'name':'app','ready':True,'state':{'running':{}},'imageID':im}]}}
pa='example/app@'+a
pb='example/app@'+b
changed=copy.deepcopy(d); changed['metadata']['resourceVersion']='b'
cases=[(d,[pa,pa],'MATCH'),(d,[pa,pb],'MISMATCH'),(d,[pa],'UNKNOWN'),(d,[a,pa],'UNKNOWN'),(changed,[pa,pa],'UNKNOWN')]
for d2, names, expected in cases:
    assert v(a,'app',d,d2,rs,{'items':[pod(x) for x in names]})['verdict']==expected
print('Kubernetes observer: 5/5 synthetic snapshot cases')

demo=runpy.run_path(str(root/'evaluation/refund_demo.py'))
for name, spec in demo['SPECS'].items():
    assert demo['replay'](name)['outcome']==spec[2]
print('Refund observer: 8/8 synthetic scenarios')
