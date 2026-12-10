import base64
import gzip
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dashboard_app import update_output

try:
    from tests.test_log_analyzer import log_line
except ImportError:
    from test_log_analyzer import log_line


class DashboardTests(unittest.TestCase):
    @staticmethod
    def visible_text(component):
        if isinstance(component, (list, tuple)):
            return " ".join(DashboardTests.visible_text(child) for child in component)
        if isinstance(component, (str, int, float)):
            return str(component)
        return DashboardTests.visible_text(getattr(component, "children", None)) if component is not None else ""

    def test_upload_analysis(self):
        encoded = base64.b64encode(log_line().encode()).decode()
        status, content = update_output(f"data:text/plain;base64,{encoded}", "access.log")
        self.assertIn("Successfully analyzed", status.children)
        self.assertEqual(len(content), 5)
        self.assertIn("Bandwidth Over Time", self.visible_text(content))

    def test_dashboard_shows_error_ips_and_anomaly_details(self):
        data = "\n".join([
            log_line(ip="192.0.2.5", url="/.env", status=404),
            log_line(ip="192.0.2.5", url="/large", size=str(11 * 1024 * 1024)),
        ])
        encoded = base64.b64encode(data.encode()).decode()
        _, content = update_output(f"data:text/plain;base64,{encoded}", "access.log")
        display = self.visible_text(content)
        self.assertIn("Top Error IPs", display)
        self.assertIn("192.0.2.5", display)
        self.assertIn("50.00%", display)
        self.assertIn("Anomaly Details", display)
        self.assertIn("Sensitive file probing", display)
        self.assertIn("Potential Data Exfiltration", display)
        self.assertIn("url: /large", display)

    def test_invalid_upload(self):
        status, _ = update_output("data:text/plain;base64,not-base64", "bad.log")
        self.assertIn("Error analyzing file", status.children)

    def test_gzip_upload(self):
        compressed = gzip.compress(log_line().encode("utf-8"))
        encoded = base64.b64encode(compressed).decode("ascii")
        status, content = update_output(f"data:application/gzip;base64,{encoded}", "access.log.gz")
        self.assertIn("Successfully analyzed", status.children)
        self.assertIn("Total Requests: 1", self.visible_text(content))

        invalid = base64.b64encode(b"not gzip").decode("ascii")
        status, _ = update_output(f"data:application/gzip;base64,{invalid}", "bad.log.gz")
        self.assertIn("Error analyzing file", status.children)


if __name__ == "__main__":
    unittest.main()
