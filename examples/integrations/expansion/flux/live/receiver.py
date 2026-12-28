"""Cluster-internal event sink only for the disposable Kind fixture."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Receiver(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204 if self.path == "/healthz" else 404)
        self.end_headers()

    def record(self, observed):
        print(json.dumps(observed), flush=True)

    def do_POST(self):
        if self.path != "/events":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return
        if not 0 < length <= 65_536:
            self.send_error(413)
            return
        try:
            event = json.loads(self.rfile.read(length))
            obj = event["involvedObject"]
            metadata = event.get("metadata", {})
            if not isinstance(obj, dict) or not isinstance(metadata, dict):
                raise TypeError("invalid event shape")
            observed = {
                "involvedObject": {key: obj.get(key) for key in ("kind", "namespace", "name")},
                # An unusable revision is kept as null: dropping it would hide a conflict.
                "metadata": {
                    key: value if isinstance(value, str) and 0 < len(value) <= 256 else None
                    for key, value in metadata.items()
                    if key == "revision" or key.endswith("/revision")
                },
                "reportingController": event.get("reportingController"),
                "severity": event.get("severity"),
                "reason": event.get("reason"),
                "action": event.get("action"),
            }
        except (ValueError, KeyError, TypeError, AttributeError):
            self.send_error(400)
            return
        self.record(observed)
        self.send_response(202)
        self.end_headers()

    def log_message(self, _format, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Receiver).serve_forever()
