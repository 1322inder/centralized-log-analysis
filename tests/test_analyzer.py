import datetime as dt
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("analyzer", ROOT / "scripts" / "log-analyzer.py")
analyzer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyzer)

class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.now = dt.datetime(2026, 12, 17, 10, 30, tzinfo=dt.timezone.utc)

    def test_detects_repeated_failures_and_success(self):
        paths = [ROOT / "tests/fixtures/auth.log"]
        result = analyzer.analyze(paths, 5, 24, self.now)
        self.assertEqual(result["failed_ssh_by_ip"]["203.0.113.10"], 5)
        self.assertEqual(result["successful_ssh_by_ip"]["192.0.2.20"], 1)
        self.assertEqual(len(result["alerts"]), 1)
        self.assertEqual(result["alerts"][0]["severity"], "HIGH")

    def test_detects_sudo_and_critical(self):
        paths = [ROOT / "tests/fixtures/auth.log", ROOT / "tests/fixtures/syslog.log"]
        result = analyzer.analyze(paths, 5, 24, self.now)
        self.assertGreaterEqual(len(result["sudo_events"]), 1)
        self.assertGreaterEqual(len(result["critical_events"]), 2)

    def test_below_threshold_no_alert(self):
        result = analyzer.analyze([ROOT / "tests/fixtures/auth.log"], 6, 24, self.now)
        self.assertEqual(result["alerts"], [])

if __name__ == "__main__":
    unittest.main()
