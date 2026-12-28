"""Verify the local Prometheus scrape and provisioned Grafana dashboard."""
import base64
import json
import os
import time
import urllib.parse
import urllib.error
import urllib.request


def fetch_json(url, authorization=None):
    request = urllib.request.Request(url)
    if authorization:
        request.add_header("Authorization", authorization)
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.load(response)


def main():
    password = os.environ.get("GRAFANA_ADMIN_PASSWORD")
    if not password:
        raise SystemExit("Set GRAFANA_ADMIN_PASSWORD to the local admin password.")
    token = base64.b64encode(("admin:" + password).encode()).decode()
    prometheus_url = os.environ.get("AIGOV_PROMETHEUS_URL", "http://127.0.0.1:9090").rstrip("/")
    grafana_url = os.environ.get("AIGOV_GRAFANA_URL", "http://127.0.0.1:3000").rstrip("/")
    deadline = time.monotonic() + 120
    while True:
        try:
            result = fetch_json(
                prometheus_url + "/api/v1/query?query=up%7Bjob%3D%22aigov-core%22%7D"
            )
            samples = result["data"]["result"]
            if result["status"] != "success" or not samples or not all(
                sample["value"][1] == "1" for sample in samples
            ):
                raise ValueError("AIGov scrape is not up")
            dashboard = fetch_json(
                grafana_url + "/api/dashboards/uid/aigov-core-runtime",
                "Basic " + token,
            )
            if dashboard["dashboard"]["title"] != "AIGov Core Runtime":
                raise ValueError("Unexpected dashboard")
            for panel in dashboard["dashboard"]["panels"]:
                for target in panel["targets"]:
                    query = urllib.parse.urlencode({"query": target["expr"]})
                    data = fetch_json(prometheus_url + "/api/v1/query?" + query)
                    if data["status"] != "success" or not data["data"]["result"]:
                        raise ValueError("A dashboard query has no series")
            print("AIGov scrape and all Grafana dashboard queries passed.")
            return
        except (OSError, ValueError, KeyError, urllib.error.URLError):
            if time.monotonic() >= deadline:
                raise SystemExit(
                    "Smoke check timed out. Check Compose logs, target status and Grafana credentials."
                ) from None
            time.sleep(2)


if __name__ == "__main__":
    main()
