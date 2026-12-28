"""Check the local Grafana example against Core's exported metric names."""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples/observability/grafana"


class GrafanaIntegrationTests(unittest.TestCase):
    def test_dashboard_queries_use_exported_metrics(self):
        dashboard = json.loads((EXAMPLE / "dashboards/aigov-core.json").read_text())
        source = (ROOT / "rust/src/runtime_metrics.rs").read_text()
        exported = set(re.findall(r'"(aigov_[a-z_]+)"', source))
        self.assertTrue(exported)
        for panel in dashboard["panels"]:
            self.assertEqual(panel["datasource"]["uid"], "aigov-prometheus")
            for target in panel["targets"]:
                names = set(re.findall(r"\baigov_[a-z_]+\b", target["expr"]))
                self.assertTrue(names or target["expr"] == 'up{job="aigov-core"}')
                self.assertTrue(names <= exported, names - exported)
                self.assertIn('job="aigov-core"', target["expr"])
        self.assertEqual(len({p["id"] for p in dashboard["panels"]}), len(dashboard["panels"]))

    def test_provisioned_source_and_scrape_target(self):
        source = (EXAMPLE / "provisioning/datasources/prometheus.yml").read_text()
        scrape = (EXAMPLE / "prometheus/prometheus.yml").read_text()
        compose = (EXAMPLE / "compose.yml").read_text()
        base = (ROOT / "docker-compose.yml").read_text()
        self.assertIn("uid: aigov-prometheus", source)
        self.assertIn("http://prometheus:9090", source)
        self.assertIn("aigov-core", scrape)
        self.assertIn("aigov-audit:8088", scrape)
        self.assertIn("  aigov-audit:", base)
        self.assertIn("/metrics", scrape)
        self.assertIn("127.0.0.1:3000:3000", compose)
        self.assertIn("127.0.0.1:9090:9090", compose)
        self.assertIn("GRAFANA_ADMIN_PASSWORD:?", compose)


if __name__ == "__main__":
    unittest.main()
