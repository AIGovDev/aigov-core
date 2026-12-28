"""Replay synthetic Flux events through the recorder and the observer on 127.0.0.1."""

import contextlib
import importlib.util
import json
import subprocess
import sys
import threading
import urllib.request
from http.server import HTTPServer
from pathlib import Path

FLUX = Path(__file__).resolve().parent
OBSERVER = FLUX.parent / "observer.py"
RELEASE_MAP = FLUX / "release-map.json"
CASES = FLUX / "replay-cases.json"

spec = importlib.util.spec_from_file_location("receiver", FLUX / "live/receiver.py")
receiver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receiver)

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Recorder(receiver.Receiver):
    def record(self, observed):
        self.server.observed.append(observed)


@contextlib.contextmanager
def recorder():
    server = HTTPServer(("127.0.0.1", 0), Recorder)
    server.observed = []
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


class ReplayError(Exception):
    pass


def observe(server, event):
    request = urllib.request.Request(
        f"http://127.0.0.1:{server.server_port}/events", data=json.dumps(event).encode(),
    )
    try:
        with OPENER.open(request, timeout=5):
            pass
    except OSError as error:
        raise ReplayError(f"recorder_rejected: {error}") from error
    try:
        call = subprocess.run(
            [sys.executable, str(OBSERVER), "flux", "-", str(RELEASE_MAP)],
            input=json.dumps(server.observed.pop()), capture_output=True, text=True, check=True,
        )
    except subprocess.CalledProcessError as error:
        raise ReplayError(f"observer_failed: exit status {error.returncode}") from error
    return json.loads(call.stdout)


def replay(server, case):
    try:
        report = observe(server, case["event"])
    except ReplayError as error:
        return {"case": case["name"], "result": "UNKNOWN", "reason": str(error),
                "as_expected": False}
    return {
        "case": case["name"],
        "result": report.get("release_id", "UNKNOWN"),
        "reason": report.get("reason"),
        "as_expected": all(
            report.get(field) == case["expected"].get(field)
            for field in ("observation", "release_id", "reason")
        ),
    }


def main(argv):
    cases = json.loads((Path(argv[0]) if argv else CASES).read_text())
    outcomes = []
    with recorder() as server:
        for case in cases:
            line = replay(server, case)
            print(json.dumps(line))
            outcomes.append(line["as_expected"])
    return 0 if outcomes and all(outcomes) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
