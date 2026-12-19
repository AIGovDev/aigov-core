"""Run the exact observer CLI against a fake, read-only kubectl; no API/network."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

OBSERVER = Path(__file__).resolve().parents[1] / "tools" / "observe-release.py"
EXPECTED = "sha256:" + "1" * 64
OTHER = "sha256:" + "2" * 64
MOCK = r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
assert args[:6] == ['--context','aigov-demo-staging','--namespace','aigov-demo-staging','--request-timeout=8s','get']
assert args[-2:] == ['-o','json']
resource = args[6]
scenario = os.environ['FIXTURE']
if scenario == 'error':
    sys.exit(12)
def owner(kind, uid):
    return {'controller':True,'kind':kind,'uid':uid}
def pod(parent,digest):
    return {'metadata':{'ownerReferences':[owner('ReplicaSet',parent)]},'status':{'containerStatuses':[{'name':'app','ready':True,'state':{'running':{}},'imageID':'docker-pullable://repo@'+digest}]}}
a,b='sha256:'+'1'*64,'sha256:'+'2'*64
if resource == 'deployment':
    assert args[7]=='app'
    val={'metadata':{'uid':'dep','generation':1,'resourceVersion':'50'},'spec':{'replicas':2},'status':{'observedGeneration':1,'replicas':2,'updatedReplicas':2,'readyReplicas':2,'availableReplicas':2}}
elif resource == 'replicasets':
    val={'items':[{'metadata':{'uid':'rs','ownerReferences':[owner('Deployment','dep')]}}]}
else:
    assert resource == 'pods'
    val={'items':[pod('rs',a),pod('other',b)]}
    if scenario != 'missing':
        val['items'].append(pod('rs',b if scenario == 'different' else a))
print(json.dumps(val))
'''


class CliTest(unittest.TestCase):
    def exercise(self, scenario, expected, rc, digest=EXPECTED):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            kubectl = root / "kubectl"
            kubectl.write_text(MOCK, encoding="utf-8")
            kubectl.chmod(0o700)
            env = dict(os.environ, PATH=f"{root}{os.pathsep}{os.environ['PATH']}",
                       EXPECTED_DIGEST=digest, DEPLOYMENT="app", CONTAINER="app",
                       FIXTURE=scenario)
            result = subprocess.run([sys.executable, str(OBSERVER)], cwd=root, env=env,
                                    text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, rc, result.stderr)
            report = json.loads((root / "aigov-release-verification.json").read_text())
            self.assertEqual(report["verdict"], expected)
            self.assertEqual(report["namespace"], "aigov-demo-staging")
            self.assertEqual(report["context"], "aigov-demo-staging")
            if expected == "MISMATCH":
                self.assertEqual(report["observed_digests"], [EXPECTED, OTHER])
            if expected == "MATCH":
                self.assertEqual(report["observed_digests"], [EXPECTED])

    def test_exact_match(self):
        self.exercise("match", "MATCH", 0)

    def test_different_digest(self):
        self.exercise("different", "MISMATCH", 1)

    def test_missing_owned_pod(self):
        self.exercise("missing", "UNKNOWN", 1)

    def test_api_denied(self):
        self.exercise("error", "UNKNOWN", 1)

    def test_invalid_expected_digest(self):
        self.exercise("match", "UNKNOWN", 1, "tag:not-a-digest")


if __name__ == "__main__":
    unittest.main(verbosity=2)
