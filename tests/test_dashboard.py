import base64
import bz2
import csv
import gzip
import lzma
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dashboard_app import app, download_anomalies_csv, download_anomalies_json, download_csv_rows, download_html_report, download_json_report, download_summary_csv, refresh_dashboard, show_applied_filters, update_output
from dash.exceptions import PreventUpdate

try:
    from tests.test_log_analyzer import log_line
except ImportError:
    from test_log_analyzer import log_line


class DashboardTests(unittest.TestCase):
    def test_source_size_percentiles_csv_download_uses_known_sizes(self):
        first = "data:text/plain;base64," + base64.b64encode("\n".join([
            log_line(size="0"), log_line(size="100"),
        ]).encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(size="-").encode()).decode()
        result = download_summary_csv(1, "source_size_percentiles", [first, second],
                                      ["first.log", "second.log"], None)
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual(rows, [
            {"source_file": "first.log", "p50_response_bytes": "0", "p95_response_bytes": "100"},
            {"source_file": "second.log", "p50_response_bytes": "", "p95_response_bytes": ""},
        ])

    def test_source_query_summaries_csv_download_uses_applied_source(self):
        first = "data:text/plain;base64," + base64.b64encode(
            log_line(url="/api?token=private").encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(url="/other").encode()).decode()
        result = download_summary_csv(1, "source_query_summaries", [first, second],
                                      ["first.log", "second.log"],
                                      {"source_file": "first.log"})
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual([(row["source_file"], row["query_requests"])
                          for row in rows], [("first.log", "1"), ("second.log", "0")])
        self.assertNotIn("private", result["content"])

    def test_source_top_referrer_hosts_csv_download_redacts_referrer_url(self):
        line = log_line().replace('"-"', '"https://example.test/path?token=secret"', 1)
        upload = "data:text/plain;base64," + base64.b64encode(line.encode()).decode()
        result = download_summary_csv(1, "source_top_referrer_hosts", upload,
                                      "access.log", None)
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual(rows[0]["referrer_host"], "example.test")
        self.assertNotIn("secret", result["content"])

    def test_source_top_user_agents_csv_download_keeps_source_labels(self):
        first = "data:text/plain;base64," + base64.b64encode(
            log_line().replace("Mozilla/5.0 (Example Browser)", "ExampleBot/1.0").encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(log_line().encode()).decode()
        result = download_summary_csv(1, "source_top_user_agents", [first, second],
                                      ["first.log", "second.log"], None)
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual([(row["source_file"], row["user_agent"]) for row in rows],
                         [("first.log", "ExampleBot/1.0"),
                          ("second.log", "Mozilla/5.0 (Example Browser)")])

    def test_source_top_error_paths_csv_download_uses_applied_source(self):
        first = "data:text/plain;base64," + base64.b64encode(
            log_line(url="/api?secret=value", status=404).encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(url="/other", status=500).encode()).decode()
        result = download_summary_csv(1, "source_top_error_paths", [first, second],
                                      ["first.log", "second.log"],
                                      {"source_file": "first.log"})
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual([(row["source_file"], row["path"], row["errors"])
                          for row in rows], [("first.log", "/api", "1")])
        self.assertNotIn("secret", result["content"])

    def test_source_top_bandwidth_paths_csv_download_matches_source_filter(self):
        first = "data:text/plain;base64," + base64.b64encode(
            log_line(url="/api?token=private", size="10").encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(url="/other", size="20").encode()).decode()
        result = download_summary_csv(1, "source_top_bandwidth_paths", [first, second],
                                      ["first.log", "second.log"],
                                      {"source_file": "first.log"})
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual([(row["source_file"], row["path"], row["response_bytes"])
                          for row in rows], [("first.log", "/api", "10")])
        self.assertNotIn("private", result["content"])

    def test_source_top_bandwidth_ips_csv_download_uses_known_sizes(self):
        upload = "data:text/plain;base64," + base64.b64encode("\n".join([
            log_line(ip="192.0.2.1", size="10"),
            log_line(ip="192.0.2.1", size="-"),
        ]).encode()).decode()
        result = download_summary_csv(1, "source_top_bandwidth_ips", upload,
                                      "access.log", None)
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual([(row["ip"], row["response_bytes"]) for row in rows],
                         [("192.0.2.1", "10")])

    def test_source_top_paths_csv_download_uses_applied_source(self):
        first = "data:text/plain;base64," + base64.b64encode(
            log_line(url="/api?token=private").encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(url="/other").encode()).decode()
        result = download_summary_csv(1, "source_top_paths", [first, second],
                                      ["first.log", "second.log"],
                                      {"source_file": "first.log"})
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual([(row["source_file"], row["path"]) for row in rows],
                         [("first.log", "/api")])
        self.assertNotIn("private", result["content"])

    def test_source_top_ips_csv_download_matches_uploads(self):
        first = "data:text/plain;base64," + base64.b64encode(log_line(ip="192.0.2.1").encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(log_line(ip="198.51.100.2").encode()).decode()
        result = download_summary_csv(1, "source_top_ips", [first, second],
                                      ["first.log", "second.log"], None)
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual([(row["source_file"], row["ip"]) for row in rows],
                         [("first.log", "192.0.2.1"),
                          ("second.log", "198.51.100.2")])

    def test_source_status_csv_download_uses_applied_source_filter(self):
        first = "data:text/plain;base64," + base64.b64encode(log_line(status=404).encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(log_line(status=503).encode()).decode()
        result = download_summary_csv(1, "source_status_distributions", [first, second],
                                      ["first.log", "second.log"],
                                      {"source_file": "second.log"})
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual([(row["source_file"], row["status"]) for row in rows],
                         [("second.log", "503")])

    def test_top_error_path_csv_download_groups_queries_after_filtering(self):
        first = "data:text/plain;base64," + base64.b64encode("\n".join([
            log_line(url="/api?token=one", status=404),
            log_line(url="/api?token=two", status=500),
        ]).encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(url="/other?token=private", status=404).encode()).decode()
        result = download_summary_csv(1, "top_error_paths", [first, second],
                                      ["first.log", "second.log"],
                                      {"source_file": "first.log"})
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["path"], "/api")
        self.assertEqual(rows[0]["errors"], "2")
        self.assertNotIn("token", result["content"])
        self.assertEqual(result["filename"], "network-log-top-error-paths.csv")

    def test_top_error_ip_csv_download_uses_applied_filter(self):
        data = "\n".join([
            log_line(ip="192.0.2.1", status=404),
            log_line(ip="198.51.100.2", status=500),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        result = download_summary_csv(1, "top_error_ips", upload, "access.log",
                                      {"ip": "198.51.100.2"})
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "198.51.100.2")
        self.assertEqual(rows[0]["server_errors"], "1")
        self.assertEqual(result["filename"], "network-log-top-error-ips.csv")
        with self.assertRaises(PreventUpdate):
            download_summary_csv(1, "top_error_ips", upload, "access.log",
                                 {"start_date": "bad-date"})

    def test_source_summary_csv_download_includes_each_upload(self):
        first = "data:text/plain;base64," + base64.b64encode(
            (log_line() + "\nbad line").encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            b"bad line").decode()
        result = download_summary_csv(1, "source_summaries", [first, second],
                                      ["first.log", "second.log"], None)
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual([row["source_file"] for row in rows],
                         ["first.log", "second.log"])
        self.assertEqual([row["valid_requests"] for row in rows], ["1", "0"])
        self.assertEqual([row["malformed_lines"] for row in rows], ["1", "1"])
        self.assertEqual(result["filename"], "network-log-source-summaries.csv")

    def test_daily_summary_csv_download_uses_observed_days(self):
        data = "\n".join([
            log_line(ip="192.0.2.1"),
            log_line(ip="198.51.100.2").replace("10/Oct/2000", "12/Oct/2000"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        result = download_summary_csv(1, "daily_traffic", upload, "access.log", None)
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual([row["date_utc"] for row in rows], ["2000-10-10", "2000-10-12"])
        self.assertEqual(result["filename"], "network-log-daily-traffic.csv")
        def find_section(component):
            if isinstance(component, (list, tuple)):
                return next((found for child in component
                             if (found := find_section(child)) is not None), None)
            if getattr(component, "id", None) == "summary-csv-section":
                return component
            return find_section(getattr(component, "children", None)) if component is not None else None
        select = find_section(app.layout)
        self.assertIn("daily_traffic", [option["value"] for option in select.options])

    def test_hourly_summary_csv_download_uses_last_applied_filters(self):
        data = "\n".join([
            log_line(ip="192.0.2.1", status=404),
            log_line(ip="198.51.100.2", status=200),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, _, applied = refresh_dashboard(upload, "access.log", 1,
                                          "192.0.2.1", None, None, False)
        result = download_summary_csv(1, "hourly_traffic", upload, "access.log", applied)
        rows = list(csv.DictReader(StringIO(result["content"])))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["requests"], "1")
        self.assertEqual(rows[0]["errors"], "1")
        self.assertEqual(result["filename"], "network-log-hourly-traffic.csv")
        with self.assertRaises(PreventUpdate):
            download_summary_csv(1, "invalid", upload, "access.log", applied)

    def test_download_clicks_do_not_refresh_analysis(self):
        dependencies = app.server.test_client().get("/_dash-dependencies").json
        refresh = next(item for item in dependencies
                       if "upload-status.children" in item["output"])
        self.assertEqual([item["id"] for item in refresh["inputs"]],
                         ["upload-data", "upload-data", "apply-filters"])
        self.assertIn("applied-filters.data", refresh["output"])

    def test_applied_filter_summary_shows_active_filters_and_zero_bound(self):
        self.assertEqual(show_applied_filters(None), "Applied filters: All requests")
        self.assertEqual(show_applied_filters({"query_filter": "all",
                                               "errors_only": False,
                                               "error_rate_threshold": 0.1}),
                         "Applied filters: All requests")
        summary = show_applied_filters({"ip": "192.0.2.1", "errors_only": True,
                                        "min_response_bytes": 0,
                                        "error_rate_threshold": 0.5})
        self.assertIn("ip: 192.0.2.1", summary)
        self.assertIn("errors only: True", summary)
        self.assertIn("min response bytes: 0", summary)
        self.assertNotIn("error rate threshold", summary)

    def test_downloads_use_last_applied_filters(self):
        data = "\n".join([
            log_line(ip="192.0.2.1", url="/.env", status=404),
            log_line(ip="198.51.100.2", url="/home", status=200),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1,
                                               "192.0.2.1", None, None, False)
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        json_data = download_json_report(1, upload, "access.log", "198.51.100.2",
                                         None, None, False, applied_filters=applied)
        csv_data = download_csv_rows(1, upload, "access.log", "198.51.100.2",
                                     None, None, False, applied_filters=applied)
        anomaly_data = download_anomalies_csv(1, upload, "access.log", "198.51.100.2",
                                               None, None, False, applied_filters=applied)
        html_data = download_html_report(1, upload, "access.log", applied)
        anomaly_json = download_anomalies_json(1, upload, "access.log", applied)
        self.assertEqual(json.loads(json_data["content"])["summary"]["top_ips"],
                         {"192.0.2.1": 1})
        self.assertEqual([row["ip"] for row in csv.DictReader(StringIO(csv_data["content"]))],
                         ["192.0.2.1"])
        self.assertIn("Sensitive file probing", anomaly_data["content"])
        self.assertIn("192.0.2.1", html_data["content"])
        self.assertNotIn("198.51.100.2", html_data["content"])
        self.assertEqual(html_data["filename"], "network-log-analysis.html")
        self.assertIn("Sensitive file probing",
                      {item["type"] for item in json.loads(anomaly_json["content"])})

    def test_invalid_dashboard_analysis_suppresses_downloads(self):
        upload = "data:text/plain;base64," + base64.b64encode(log_line().encode()).decode()
        status, _ = update_output(upload, "access.log", start_date="not-a-date")
        self.assertIn("Error analyzing file", status.children)
        invalid_filters = {"start_date": "not-a-date"}
        for download in (download_json_report, download_csv_rows, download_anomalies_csv):
            with self.assertRaises(PreventUpdate):
                download(1, upload, "access.log", None, None, None, False,
                         applied_filters=invalid_filters)
        with self.assertRaises(PreventUpdate):
            download_html_report(1, upload, "access.log", invalid_filters)
        with self.assertRaises(PreventUpdate):
            download_anomalies_json(1, upload, "access.log", invalid_filters)
        with self.assertRaises(PreventUpdate):
            download_json_report(1, "data:text/plain;base64,invalid", "bad.log",
                                 None, None, None, False)

    @staticmethod
    def visible_text(component):
        if isinstance(component, (list, tuple)):
            return " ".join(DashboardTests.visible_text(child) for child in component)
        if isinstance(component, (str, int, float)):
            return str(component)
        return DashboardTests.visible_text(getattr(component, "children", None)) if component is not None else ""

    @staticmethod
    def component_ids(component):
        if isinstance(component, (list, tuple)):
            return set().union(*(DashboardTests.component_ids(child) for child in component))
        if component is None:
            return set()
        own_id = getattr(component, "id", None)
        return ({own_id} if own_id else set()) | DashboardTests.component_ids(
            getattr(component, "children", None)
        )

    def test_upload_analysis(self):
        encoded = base64.b64encode(log_line().encode()).decode()
        status, content = update_output(f"data:text/plain;base64,{encoded}", "access.log")
        self.assertIn("Successfully analyzed", status.children)
        self.assertIn("Daily Traffic", self.visible_text(content))
        self.assertIn("Busiest URL Paths", self.visible_text(content))
        self.assertIn("Bandwidth Over Time", self.visible_text(content))
        self.assertIn("Daily Bandwidth", self.visible_text(content))
        self.assertIn("Hourly Likely Bot Rate", self.visible_text(content))
        self.assertIn("Daily Likely Bot Rate", self.visible_text(content))
        self.assertIn("Hourly Status Families", self.visible_text(content))
        self.assertIn("Daily Status Families", self.visible_text(content))
        self.assertIn("Hourly Authentication Failure Rate", self.visible_text(content))
        self.assertIn("Daily Authentication Failure Rate", self.visible_text(content))
        self.assertIn("Hourly 429 Rate", self.visible_text(content))
        self.assertIn("Daily 429 Rate", self.visible_text(content))
        self.assertIn("Peak Authentication Failure Hour (UTC): N/A", self.visible_text(content))
        self.assertIn("Peak 429 Hour (UTC): N/A", self.visible_text(content))
        self.assertIn("Peak Likely Bot Hour (UTC): N/A", self.visible_text(content))
        self.assertIn("Peak 4xx Hour (UTC): N/A", self.visible_text(content))
        self.assertIn("Peak 5xx Hour (UTC): N/A", self.visible_text(content))
        self.assertIn("Top Client IPs by Source", self.visible_text(content))
        self.assertIn("Top Paths by Source", self.visible_text(content))
        self.assertIn("Top Error Paths by Source", self.visible_text(content))
        self.assertIn("Top User Agents by Source", self.visible_text(content))
        self.assertIn("Top Referrer Hosts by Source", self.visible_text(content))
        self.assertIn("Top Response-Byte Client IPs by Source", self.visible_text(content))
        self.assertIn("Top Response-Byte Paths by Source", self.visible_text(content))
        self.assertIn("Query Use by Source", self.visible_text(content))
        self.assertIn("Known Response Size Percentiles by Source", self.visible_text(content))
        self.assertIn("Status Families by Source", self.visible_text(content))
        self.assertIn("Likely Bot Requests: 0", self.visible_text(content))
        self.assertIn("Response Size Coverage: 100.00%", self.visible_text(content))
        self.assertIn("Status Families: 1xx 0, 2xx 1", self.visible_text(content))
        self.assertIn("Request Protocols: HTTP/1.1 1", self.visible_text(content))
        self.assertIn("Status Codes by Source", self.visible_text(content))
        self.assertIn("0 errors, 0.00%", self.visible_text(content))
        self.assertIn("Busiest Hour (UTC): 2000-10-10T20:00:00Z (1 request)",
                      self.visible_text(content))
        self.assertIn("Busiest Day (UTC): 2000-10-10 (1 request)",
                      self.visible_text(content))
        self.assertIn("Daily Traffic (UTC)", self.visible_text(content))
        self.assertIn("Hourly Error Rate", self.visible_text(content))
        self.assertIn("Daily Error Rate", self.visible_text(content))
        self.assertIn("Top Client Details", self.visible_text(content))
        self.assertIn("No HTTP 404 responses found.", self.visible_text(content))
        self.assertIn("No HTTP 3xx responses found.", self.visible_text(content))
        self.assertIn("No HTTP 429 responses found.", self.visible_text(content))
        self.assertIn("No HTTP 5xx responses found.", self.visible_text(content))

    def test_dashboard_shows_overall_client_and_server_error_rates(self):
        data = "\n".join([
            log_line(status=200), log_line(status=404),
            log_line(status=429), log_line(status=503),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("4xx Client Errors: 2 (50.00% of requests)", display)
        self.assertIn("5xx Server Errors: 1 (25.00% of requests)", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["client_error_rate"], 0.5)
        self.assertEqual(report["summary"]["server_error_rate"], 0.25)

    def test_dashboard_shows_top_user_agents(self):
        data = "\n".join([
            log_line().replace("Mozilla/5.0 (Example Browser)", "ExampleBot/1.0"),
            log_line(ip="198.51.100.2", status=503, size="-").replace(
                "Mozilla/5.0 (Example Browser)", "ExampleBot/1.0"),
            log_line(combined=False),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Top User Agents", display)
        self.assertIn("ExampleBot/1.0", display)
        self.assertIn("Error rate", display)
        self.assertIn("Unique client IPs", display)
        self.assertIn("Size coverage", display)
        self.assertIn("4xx", display)
        self.assertIn("5xx", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["top_user_agent_details"]
                         ["ExampleBot/1.0"]["unique_ips"], 2)
        self.assertEqual(report["summary"]["top_user_agent_details"]
                         ["ExampleBot/1.0"]["size_coverage"], 0.5)
        self.assertEqual(report["summary"]["top_user_agent_details"]
                         ["ExampleBot/1.0"]["server_errors"], 1)

    def test_dashboard_shows_user_agent_authentication_failures(self):
        data = "\n".join([
            log_line(status=401).replace("Mozilla/5.0 (Example Browser)", "Client/1.0"),
            log_line(status=404).replace("Mozilla/5.0 (Example Browser)", "Client/1.0"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("401/403", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["top_user_agent_details"]
                         ["Client/1.0"]["auth_failures"], 1)

    def test_dashboard_shows_suspicious_agent_source_location(self):
        line = log_line().replace("Mozilla/5.0 (Example Browser)", "curl/8.0")
        upload = "data:text/plain;base64," + base64.b64encode(line.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Suspicious User Agent", display)
        self.assertIn("source_file: access.log", display)
        self.assertIn("line_number: 1", display)

    def test_dashboard_shows_referrer_hosts_without_query_values(self):
        data = "\n".join([
            log_line().replace('"-" "', '"https://example.com/path?token=secret" "'),
            log_line(ip="198.51.100.2", status=503, size="-").replace(
                '"-" "', '"https://example.com/other?token=private" "'),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Top Referrer Hosts", display)
        self.assertIn("example.com", display)
        self.assertIn("Error rate", display)
        self.assertIn("Unique client IPs", display)
        self.assertIn("Size coverage", display)
        self.assertIn("4xx", display)
        self.assertIn("5xx", display)
        self.assertNotIn("token=secret", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["top_referrer_host_details"]
                         ["example.com"]["unique_ips"], 2)
        self.assertEqual(report["summary"]["top_referrer_host_details"]
                         ["example.com"]["size_coverage"], 0.5)
        self.assertEqual(report["summary"]["top_referrer_host_details"]
                         ["example.com"]["server_errors"], 1)
        self.assertNotIn("token=private", json.dumps(report))

    def test_dashboard_shows_referrer_host_authentication_failures(self):
        data = "\n".join([
            log_line(status=401).replace('"-" "', '"https://example.com/a?token=one" "'),
            log_line(status=404).replace('"-" "', '"https://example.com/b?token=two" "'),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("401/403", display)
        self.assertNotIn("token=one", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["top_referrer_host_details"]
                         ["example.com"]["auth_failures"], 1)
        self.assertNotIn("token=two", json.dumps(report))

    def test_dashboard_excludes_literal_user_agent_text_in_downloads(self):
        self.assertIn("exclude-user-agent-text", self.component_ids(app.layout))
        data = "\n".join([
            log_line(url="/excluded").replace("Mozilla/5.0 (Example Browser)", "Scanner.X/1.0"),
            log_line(url="/kept").replace("Mozilla/5.0 (Example Browser)", "Scanner-X/1.0"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            exclude_user_agent_text="scanner.x")
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        self.assertIn("exclude user agent text: scanner.x", show_applied_filters(applied))
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["top_urls"], {"/kept": 1})
        rows = download_csv_rows(1, upload, "access.log", None, None, None,
                                 False, applied_filters=applied)
        self.assertEqual([row["url"] for row in csv.DictReader(StringIO(rows["content"]))],
                         ["/kept"])

    def test_dashboard_user_agent_search_matches_view_and_download(self):
        data = "\n".join([
            log_line(url="/match").replace("Mozilla/5.0 (Example Browser)", "Scanner.X/1.0"),
            log_line(url="/other").replace("Mozilla/5.0 (Example Browser)", "Scanner-X/1.0"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False, user_agent_text="scanner.x")
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["top_urls"],
                         {"/match": 1})

    def test_dashboard_shows_error_ips_and_anomaly_details(self):
        data = "\n".join([
            log_line(ip="192.0.2.5", url="/.env", status=404),
            log_line(ip="192.0.2.5", url="/large", size=str(11 * 1024 * 1024)),
        ])
        encoded = base64.b64encode(data.encode()).decode()
        _, content = update_output(f"data:text/plain;base64,{encoded}", "access.log")
        display = self.visible_text(content)
        self.assertIn("Top Error IPs", display)
        self.assertIn("Share of all errors", display)
        self.assertIn("4xx", display)
        self.assertEqual(json.loads(download_json_report(
            1, f"data:text/plain;base64,{encoded}", "access.log",
            None, None, None, False,
        )["content"])["summary"]["top_error_ips"]["192.0.2.5"]["client_errors"], 1)
        self.assertIn("Distinct error paths", display)
        self.assertIn("First error UTC", display)
        self.assertIn("Last error UTC", display)
        self.assertIn("401/403", display)
        self.assertIn("192.0.2.5", display)
        self.assertIn("50.00%", display)
        self.assertIn("Anomaly Details", display)
        self.assertIn("Sensitive file probing", display)
        self.assertIn("ip: 192.0.2.5", display)
        self.assertIn("Potential Data Exfiltration", display)
        self.assertIn("url: /large", display)
        self.assertIn("source_file: access.log", display)
        self.assertIn("line_number: 1", display)

    def test_dashboard_shows_bandwidth_path_size_coverage(self):
        data = "\n".join([
            log_line(url="/mixed?token=one", size="2048"),
            log_line(url="/mixed?token=two", status=503, size="-"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Top Bandwidth Paths", display)
        self.assertIn("First error UTC", display)
        self.assertIn("Last error UTC", display)
        self.assertIn("Share of measured bytes", display)
        self.assertIn("Average known response size", display)
        self.assertIn("50.00%", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["top_bandwidth_paths"]["/mixed"]
                         ["avg_known_response_bytes"], 2048.0)
        self.assertEqual(report["summary"]["top_bandwidth_paths"]["/mixed"]
                         ["error_rate"], 0.5)
        self.assertEqual(report["summary"]["top_bandwidth_paths"]["/mixed"]
                         ["byte_share"], 1.0)
        self.assertNotIn("token=one", json.dumps(report))

    def test_dashboard_shows_bandwidth_client_size_coverage(self):
        data = "\n".join([
            log_line(ip="192.0.2.1", size="2048"),
            log_line(ip="192.0.2.1", status=503, size="-"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Top Bandwidth Consumers", display)
        self.assertIn("Share of measured bytes", display)
        self.assertIn("50.00%", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["top_bandwidth_ip_details"]
                         ["192.0.2.1"]["known_size_responses"], 1)
        self.assertEqual(report["summary"]["top_bandwidth_ip_details"]
                         ["192.0.2.1"]["errors"], 1)
        self.assertEqual(report["summary"]["top_bandwidth_ip_details"]
                         ["192.0.2.1"]["error_rate"], 0.5)
        self.assertEqual(report["summary"]["top_bandwidth_ip_details"]
                         ["192.0.2.1"]["byte_share"], 1.0)

    def test_dashboard_applies_high_error_rate_threshold_to_view_and_download(self):
        data = "\n".join([log_line(status=200), log_line(status=500)])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, content, applied = refresh_dashboard(upload, "access.log", 1,
                                                     None, None, None, False,
                                                     error_rate_threshold=0.5)
        self.assertIn("Showing 2 of 2 valid requests", status.children)
        self.assertIn("High Error Rate threshold: 50%", self.visible_text(content))
        self.assertNotIn("High Error Rate -", self.visible_text(content))
        current, current_content = update_output(upload, "access.log",
                                                 error_rate_threshold=0.4)
        self.assertIn("High Error Rate -", self.visible_text(current_content))
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, error_rate_threshold=0.4,
                                      applied_filters=applied)
        payload = json.loads(report["content"])
        self.assertEqual(payload["metadata"]["high_error_rate_threshold"], 0.5)
        self.assertNotIn("High Error Rate", {item["type"] for item in payload["anomalies"]})
        invalid, _ = update_output(upload, "access.log", error_rate_threshold=1.5)
        self.assertIn("high_error_rate_threshold must be between 0 and 1", invalid.children)

    def test_dashboard_shows_error_rates_by_method(self):
        data = "\n".join([
            log_line(status=200),
            log_line(ip="198.51.100.2", status=500),
            log_line(status=401).replace('"GET ', '"POST '),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("GET: 1/2 failed (50.00%)", display)
        self.assertIn("2 client IPs", display)
        self.assertIn("POST: 1/1 failed (100.00%)", display)
        self.assertIn("4xx 0, 5xx 1", display)
        self.assertIn("4xx 1, 5xx 0", display)
        self.assertIn("401/403 1", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["method_error_rates"]["GET"]
                         ["server_errors"], 1)
        self.assertEqual(report["summary"]["method_error_rates"]["GET"]
                         ["unique_ips"], 2)
        self.assertEqual(report["summary"]["method_error_rates"]["POST"]
                         ["auth_failures"], 1)

    def test_dashboard_shows_rate_limited_requests_by_method(self):
        data = "\n".join([
            log_line(status=429),
            log_line(status=404).replace('"GET ', '"POST '),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("GET: 1/1 failed", display)
        self.assertIn("429 1", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["method_error_rates"]["GET"]["rate_limited"], 1)
        self.assertEqual(report["summary"]["method_error_rates"]["POST"]["rate_limited"], 0)

    def test_dashboard_shows_redirects_by_method(self):
        data = "\n".join([
            log_line(status=301),
            log_line(status=404).replace('"GET ', '"POST '),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("3xx 1", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["method_error_rates"]["GET"]["redirects"], 1)
        self.assertEqual(report["summary"]["method_error_rates"]["POST"]["redirects"], 0)

    def test_dashboard_shows_protocol_bytes_and_size_coverage(self):
        data = "\n".join([
            log_line(size="2048").replace("HTTP/1.1", "HTTP/2"),
            log_line(ip="198.51.100.2", status=401, size="-").replace("HTTP/1.1", "HTTP/2"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Request Protocols: HTTP/2 2", display)
        self.assertIn("4xx 1, 5xx 0", display)
        self.assertIn("401/403 1", display)
        self.assertIn("2 client IPs", display)
        self.assertIn("2.00 KiB responses, size coverage 50.00%", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["protocol_error_rates"]["HTTP/2"]
                         ["known_size_responses"], 1)
        self.assertEqual(report["summary"]["protocol_error_rates"]["HTTP/2"]
                         ["unique_ips"], 2)
        self.assertEqual(report["summary"]["protocol_error_rates"]["HTTP/2"]
                         ["auth_failures"], 1)

    def test_dashboard_shows_rate_limited_requests_by_protocol(self):
        data = "\n".join([
            log_line(status=429).replace("HTTP/1.1", "HTTP/2"),
            log_line(status=404),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("429 1", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["protocol_error_rates"]["HTTP/2"]["rate_limited"], 1)
        self.assertEqual(report["summary"]["protocol_error_rates"]["HTTP/1.1"]["rate_limited"], 0)

    def test_dashboard_shows_redirects_by_protocol(self):
        data = "\n".join([
            log_line(status=301).replace("HTTP/1.1", "HTTP/2"),
            log_line(status=404),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("3xx 1", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["protocol_error_rates"]["HTTP/2"]["redirects"], 1)
        self.assertEqual(report["summary"]["protocol_error_rates"]["HTTP/1.1"]["redirects"], 0)

    def test_dashboard_groups_error_paths(self):
        data = "\n".join([
            log_line(url="/checkout?cart=one", status=500),
            log_line(url="/checkout?cart=two", status=200, size="-"),
        ])
        encoded = base64.b64encode(data.encode()).decode()
        _, content = update_output(f"data:text/plain;base64,{encoded}", "access.log")
        display = self.visible_text(content)
        self.assertIn("Top Error Paths", display)
        self.assertIn("Share of all errors", display)
        self.assertIn("401/403", display)
        self.assertIn("Top Bandwidth Paths", display)
        self.assertIn("/checkout", display)
        self.assertNotIn("cart=one", display)
        self.assertIn("Busiest URL Paths", display)
        self.assertIn("4xx", display)
        self.assertIn("5xx", display)
        self.assertEqual(json.loads(download_json_report(
            1, f"data:text/plain;base64,{encoded}", "access.log", None, None, None, False,
        )["content"])["summary"]["top_paths"]["/checkout"]["server_errors"], 1)
        self.assertEqual(json.loads(download_json_report(
            1, f"data:text/plain;base64,{encoded}", "access.log", None, None, None, False,
        )["content"])["summary"]["top_paths"]["/checkout"]["size_coverage"], 0.5)
        self.assertEqual(json.loads(download_json_report(
            1, f"data:text/plain;base64,{encoded}", "access.log", None, None, None, False,
        )["content"])["summary"]["top_error_paths"]["/checkout"]["server_errors"], 1)

    def test_dashboard_shows_top_404_paths(self):
        data = "\n".join([
            log_line(ip="192.0.2.1", url="/missing?token=one", status=404),
            log_line(ip="198.51.100.2", url="/missing?token=two", status=404),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Top 404 Paths", display)
        self.assertIn("/missing", display)
        self.assertNotIn("token=one", display)

    def test_dashboard_shows_authentication_failure_paths(self):
        data = "\n".join([
            log_line(url="/login?token=one", status=401),
            log_line(url="/login?token=two", status=403),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Top Authentication Failure Paths", display)
        self.assertIn("/login", display)
        self.assertNotIn("token=one", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["top_paths"]["/login"]["auth_failures"], 2)

    def test_dashboard_shows_client_authentication_failure_counts(self):
        data = "\n".join([
            log_line(status=401), log_line(status=403), log_line(status=404),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Top Client Details", display)
        self.assertIn("401/403", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["top_ip_summaries"]
                         ["192.0.2.1"]["auth_failures"], 2)

    def test_dashboard_shows_authentication_failures_by_source(self):
        first = "data:text/plain;base64," + base64.b64encode(
            "\n".join([log_line(status=401), log_line(status=403)]).encode()
        ).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(status=404).encode()
        ).decode()
        _, content = update_output([first, second], ["first.log", "second.log"])
        self.assertIn("401/403", self.visible_text(content))
        report = json.loads(download_json_report(
            1, [first, second], ["first.log", "second.log"],
            None, None, None, False,
        )["content"])
        self.assertEqual([source["auth_failures"]
                          for source in report["summary"]["source_summaries"]], [2, 0])

    def test_dashboard_shows_distinct_paths_by_source(self):
        first = "data:text/plain;base64," + base64.b64encode("\n".join([
            log_line(url="/api?token=one"), log_line(url="/api?token=two"),
            log_line(url="/other"),
        ]).encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(url="/api?token=three").encode()).decode()
        _, content = update_output([first, second], ["first.log", "second.log"])
        self.assertIn("Unique paths", self.visible_text(content))
        report = json.loads(download_json_report(
            1, [first, second], ["first.log", "second.log"],
            None, None, None, False,
        )["content"])
        self.assertEqual([source["unique_paths"]
                          for source in report["summary"]["source_summaries"]], [2, 1])
        self.assertNotIn("token=one", json.dumps(report))

    def test_dashboard_shows_likely_bot_rate_by_source(self):
        data = "\n".join([
            log_line().replace("Mozilla/5.0 (Example Browser)", "ExampleBot/1.0"),
            log_line(),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("Likely bot rate", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["source_summaries"][0]["bot_request_rate"], 0.5)

    def test_dashboard_shows_source_share_of_measured_bytes(self):
        first = "data:text/plain;base64," + base64.b64encode(
            log_line(size="3000").encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(size="1000").encode()).decode()
        _, content = update_output([first, second], ["first.log", "second.log"])
        self.assertIn("Share of measured bytes", self.visible_text(content))
        report = json.loads(download_json_report(
            1, [first, second], ["first.log", "second.log"],
            None, None, None, False,
        )["content"])
        self.assertEqual([source["byte_share"] for source in
                          report["summary"]["source_summaries"]], [0.75, 0.25])

    def test_dashboard_shows_source_share_of_all_errors(self):
        first = "data:text/plain;base64," + base64.b64encode("\n".join([
            log_line(status=500), log_line(status=404),
        ]).encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(status=503).encode()).decode()
        _, content = update_output([first, second], ["first.log", "second.log"])
        self.assertIn("Share of all errors", self.visible_text(content))
        report = json.loads(download_json_report(
            1, [first, second], ["first.log", "second.log"],
            None, None, None, False,
        )["content"])
        self.assertEqual([source["error_share"] for source in
                          report["summary"]["source_summaries"]], [2 / 3, 1 / 3])
        self.assertIn("First error UTC", self.visible_text(content))
        self.assertIn("Last error UTC", self.visible_text(content))

    def test_dashboard_shows_protocols_by_source(self):
        first = "data:text/plain;base64," + base64.b64encode("\n".join([
            log_line(), log_line().replace("HTTP/1.1", "HTTP/2"),
        ]).encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line().replace("HTTP/1.1", "HTTP/2").encode()).decode()
        _, content = update_output([first, second], ["first.log", "second.log"])
        self.assertIn("Request Protocols by Source", self.visible_text(content))
        report = json.loads(download_json_report(
            1, [first, second], ["first.log", "second.log"],
            None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["source_protocol_distributions"], {
            "first.log": {"HTTP/1.1": 1, "HTTP/2": 1},
            "second.log": {"HTTP/2": 1},
        })

    def test_dashboard_shows_methods_by_source(self):
        first = "data:text/plain;base64," + base64.b64encode("\n".join([
            log_line(), log_line().replace('"GET ', '"POST '),
        ]).encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line().replace('"GET ', '"POST ').encode()).decode()
        _, content = update_output([first, second], ["first.log", "second.log"])
        self.assertIn("HTTP Methods by Source", self.visible_text(content))
        report = json.loads(download_json_report(
            1, [first, second], ["first.log", "second.log"],
            None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["source_method_distributions"], {
            "first.log": {"GET": 1, "POST": 1},
            "second.log": {"POST": 1},
        })

    def test_dashboard_shows_daily_authentication_failures(self):
        data = "\n".join([
            log_line(status=401),
            log_line(status=403),
            log_line(status=404).replace("10/Oct/2000", "11/Oct/2000"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("Daily Traffic (UTC)", self.visible_text(content))
        self.assertIn("401/403", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual([row["auth_failures"]
                          for row in report["summary"]["daily_traffic"]], [2, 0])
        self.assertEqual([row["client_errors"]
                          for row in report["summary"]["daily_traffic"]], [2, 1])

    def test_dashboard_shows_daily_redirect_counts(self):
        data = "\n".join([
            log_line(status=301),
            log_line(status=302),
            log_line(status=404).replace("10/Oct/2000", "11/Oct/2000"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("3xx", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual([row["redirects"]
                          for row in report["summary"]["daily_traffic"]], [2, 0])

    def test_dashboard_shows_daily_unique_client_counts(self):
        data = "\n".join([
            log_line(ip="192.0.2.1"),
            log_line(ip="198.51.100.2"),
            log_line(ip="192.0.2.1").replace("10/Oct/2000", "11/Oct/2000"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("Unique client IPs", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual([row["unique_ips"]
                          for row in report["summary"]["daily_traffic"]], [2, 1])

    def test_dashboard_shows_daily_unique_path_counts(self):
        data = "\n".join([
            log_line(url="/api?token=one"),
            log_line(url="/api?token=two"),
            log_line(url="/other").replace("10/Oct/2000", "11/Oct/2000"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("Unique paths", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual([row["unique_paths"] for row in report["summary"]["daily_traffic"]],
                         [1, 1])

    def test_dashboard_shows_daily_likely_bot_counts(self):
        data = "\n".join([
            log_line().replace("Mozilla/5.0 (Example Browser)", "ExampleBot/1.0"),
            log_line(),
            log_line().replace("10/Oct/2000", "11/Oct/2000"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("Likely bot requests", self.visible_text(content))
        self.assertIn("Likely bot rate", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual([row["bot_requests"]
                          for row in report["summary"]["daily_traffic"]], [1, 0])
        self.assertEqual([row["bot_request_rate"]
                          for row in report["summary"]["daily_traffic"]], [0.5, 0.0])

    def test_dashboard_shows_daily_client_error_rate(self):
        data = "\n".join([
            log_line(status=404), log_line(status=500),
            log_line(status=200).replace("10/Oct/2000", "11/Oct/2000"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("4xx rate", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual([row["client_error_rate"] for row in
                          report["summary"]["daily_traffic"]], [0.5, 0.0])

    def test_dashboard_shows_daily_server_error_rate(self):
        data = "\n".join([
            log_line(status=503), log_line(status=404),
            log_line(status=200).replace("10/Oct/2000", "11/Oct/2000"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("5xx rate", self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual([row["server_error_rate"] for row in
                          report["summary"]["daily_traffic"]], [0.5, 0.0])

    def test_dashboard_shows_peak_error_periods(self):
        data = "\n".join([
            log_line(status=500),
            log_line(status=404).replace("13:55:36", "13:56:36"),
            log_line(status=503).replace("10/Oct/2000", "11/Oct/2000"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Peak Error Hour (UTC): 2000-10-10T20:00:00Z (2 errors)", display)
        self.assertIn("Peak Error Day (UTC): 2000-10-10 (2 errors)", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["peak_error_hour"]["errors"], 2)

    def test_dashboard_shows_peak_response_byte_periods(self):
        data = "\n".join([
            log_line(size="1000"),
            log_line(size="500").replace("10/Oct/2000", "11/Oct/2000"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Peak Response Bytes Hour (UTC): 2000-10-10T20:00:00Z (1000 B)",
                      display)
        self.assertIn("Peak Response Bytes Day (UTC): 2000-10-10 (1000 B)", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["peak_bandwidth_hour"]["bytes"], 1000)

    def test_dashboard_shows_authentication_failure_rate(self):
        data = "\n".join([log_line(status=401), log_line(status=200)])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("Authentication Failures (401/403): 1 (50.00% of requests)",
                      self.visible_text(content))
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["auth_failures"], 1)
        self.assertEqual(report["summary"]["auth_failure_rate"], 0.5)

    def test_dashboard_authentication_failures_filter_matches_download(self):
        data = "\n".join([
            log_line(status=401), log_line(status=403),
            log_line(status=404), log_line(status=200),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, content, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            auth_failures_only=True,
        )
        self.assertIn("Showing 2 of 4 valid requests", status.children)
        self.assertIn("auth failures only: True", show_applied_filters(applied))
        self.assertIn("Authentication Failures (401/403): 2 (100.00% of requests)",
                      self.visible_text(content))
        report = download_json_report(
            1, upload, "access.log", None, None, None, False,
            auth_failures_only=False, applied_filters=applied,
        )
        summary = json.loads(report["content"])["summary"]
        self.assertEqual(summary["total_requests"], 2)
        self.assertEqual(summary["status_distribution"], {"401": 1, "403": 1})

    def test_dashboard_shows_top_3xx_paths(self):
        data = "\n".join([
            log_line(ip="192.0.2.1", url="/login?token=one", status=302),
            log_line(ip="198.51.100.2", url="/login?token=two", status=301),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Top 3xx Paths", display)
        self.assertIn("/login", display)
        self.assertNotIn("token=one", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["top_paths"]["/login"]["redirects"], 2)

    def test_dashboard_shows_top_429_paths(self):
        data = "\n".join([
            log_line(ip="192.0.2.1", url="/api?token=one", status=429),
            log_line(ip="198.51.100.2", url="/api?token=two", status=429),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Top 429 Paths", display)
        self.assertIn("/api", display)
        self.assertNotIn("token=one", display)
        report = json.loads(download_json_report(
            1, upload, "access.log", None, None, None, False,
        )["content"])
        self.assertEqual(report["summary"]["top_paths"]["/api"]["rate_limited"], 2)

    def test_dashboard_shows_404_burst_finding(self):
        data = "\n".join(log_line(url=f"/missing/{index}", status=404)
                         for index in range(20))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("404 Burst IP", display)
        self.assertIn("unique_paths: 20", display)

    def test_dashboard_shows_429_burst_finding(self):
        data = "\n".join(log_line(url=f"/api/{index}", status=429)
                         for index in range(10))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("429 Burst IP", display)
        self.assertIn("unique_paths: 10", display)

    def test_dashboard_applies_429_burst_settings_to_view_and_download(self):
        data = "\n".join(log_line(url=f"/api/{index}", status=429)
                         for index in range(3))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            rate_limit_threshold=3, rate_limit_window_seconds=60,
        )
        self.assertIn("429 burst: 3 responses in 60 seconds", self.visible_text(content))
        self.assertIn("429 Burst IP", self.visible_text(content))
        report = download_json_report(
            1, upload, "access.log", None, None, None, False,
            rate_limit_threshold=4, applied_filters=applied,
        )
        payload = json.loads(report["content"])
        self.assertEqual(payload["metadata"]["rate_limit_threshold"], 3)
        self.assertEqual(payload["metadata"]["rate_limit_window_seconds"], 60)
        self.assertIn("429 Burst IP", {item["type"] for item in payload["anomalies"]})
        _, current = update_output(upload, "access.log", rate_limit_threshold=4)
        self.assertNotIn("429 Burst IP", self.visible_text(current))
        invalid, _ = update_output(upload, "access.log", rate_limit_window_seconds=1.5)
        self.assertIn("429 burst window must be a positive integer", invalid.children)

    def test_dashboard_applies_high_frequency_ip_threshold(self):
        data = "\n".join(log_line(url=f"/api/{index}") for index in range(3))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            high_frequency_threshold=3,
        )
        self.assertIn("High frequency IP: 3 requests", self.visible_text(content))
        self.assertIn("High Frequency IP", self.visible_text(content))
        self.assertNotIn("high frequency threshold", show_applied_filters(applied))
        report = download_json_report(
            1, upload, "access.log", None, None, None, False,
            high_frequency_threshold=4, applied_filters=applied,
        )
        payload = json.loads(report["content"])
        self.assertEqual(payload["metadata"]["high_frequency_threshold"], 3)
        self.assertIn("High Frequency IP", {item["type"] for item in payload["anomalies"]})
        _, current = update_output(upload, "access.log", high_frequency_threshold=4)
        self.assertNotIn("High Frequency IP", self.visible_text(current))
        invalid, _ = update_output(upload, "access.log", high_frequency_threshold=2.5)
        self.assertIn("High frequency IP requests must be a positive integer", invalid.children)

    def test_dashboard_applies_auth_brute_force_settings(self):
        data = "\n".join(log_line(url=f"/login/{index}", status=401)
                         for index in range(3))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            auth_failure_threshold=3, auth_window_seconds=60,
        )
        self.assertIn("Auth brute force: 3 failures in 60 seconds",
                      self.visible_text(content))
        self.assertIn("Potential Auth Brute Force", self.visible_text(content))
        self.assertNotIn("auth failure threshold", show_applied_filters(applied))
        report = download_json_report(
            1, upload, "access.log", None, None, None, False,
            auth_failure_threshold=4, applied_filters=applied,
        )
        payload = json.loads(report["content"])
        self.assertEqual(payload["metadata"]["auth_failure_threshold"], 3)
        self.assertEqual(payload["metadata"]["auth_window_seconds"], 60)
        self.assertIn("Potential Auth Brute Force",
                      {item["type"] for item in payload["anomalies"]})
        _, current = update_output(upload, "access.log", auth_failure_threshold=4)
        self.assertNotIn("Potential Auth Brute Force", self.visible_text(current))
        invalid, _ = update_output(upload, "access.log", auth_window_seconds=1.5)
        self.assertIn("Auth window must be a positive integer", invalid.children)

    def test_dashboard_applies_request_burst_settings(self):
        data = "\n".join(log_line(url=f"/api/{index}") for index in range(3))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            burst_threshold=3, burst_window_seconds=60,
        )
        self.assertIn("Request burst: 3 requests in 60 seconds",
                      self.visible_text(content))
        self.assertIn("Request Burst IP", self.visible_text(content))
        self.assertNotIn("burst threshold", show_applied_filters(applied))
        report = download_json_report(
            1, upload, "access.log", None, None, None, False,
            burst_threshold=4, applied_filters=applied,
        )
        payload = json.loads(report["content"])
        self.assertEqual(payload["metadata"]["burst_threshold"], 3)
        self.assertEqual(payload["metadata"]["burst_window_seconds"], 60)
        self.assertIn("Request Burst IP", {item["type"] for item in payload["anomalies"]})
        _, current = update_output(upload, "access.log", burst_threshold=4)
        self.assertNotIn("Request Burst IP", self.visible_text(current))
        invalid, _ = update_output(upload, "access.log", burst_window_seconds=1.5)
        self.assertIn("Request burst window must be a positive integer", invalid.children)

    def test_dashboard_applies_large_response_threshold(self):
        data = log_line(url="/download", size="2048")
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            exfiltration_threshold=1024,
        )
        self.assertIn("Large response threshold: 1.00 KiB", self.visible_text(content))
        self.assertIn("Potential Data Exfiltration", self.visible_text(content))
        self.assertNotIn("exfiltration threshold", show_applied_filters(applied))
        report = download_json_report(
            1, upload, "access.log", None, None, None, False,
            exfiltration_threshold=4096, applied_filters=applied,
        )
        payload = json.loads(report["content"])
        self.assertEqual(payload["metadata"]["exfiltration_threshold"], 1024)
        self.assertIn("Potential Data Exfiltration",
                      {item["type"] for item in payload["anomalies"]})
        _, current = update_output(upload, "access.log", exfiltration_threshold=4096)
        self.assertNotIn("Potential Data Exfiltration", self.visible_text(current))
        invalid, _ = update_output(upload, "access.log", exfiltration_threshold=1.5)
        self.assertIn("Large response threshold must be a positive integer", invalid.children)

    def test_dashboard_applies_short_user_agent_length(self):
        data = log_line().replace("Mozilla/5.0 (Example Browser)", "a" * 25)
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            suspicious_user_agent_max_length=26,
        )
        self.assertIn("Short user agent: fewer than 26 characters",
                      self.visible_text(content))
        self.assertIn("Suspicious User Agent", self.visible_text(content))
        self.assertNotIn("suspicious user agent max length", show_applied_filters(applied))
        report = download_json_report(
            1, upload, "access.log", None, None, None, False,
            suspicious_user_agent_max_length=20, applied_filters=applied,
        )
        payload = json.loads(report["content"])
        self.assertEqual(payload["metadata"]["suspicious_user_agent_max_length"], 26)
        self.assertIn("Suspicious User Agent",
                      {item["type"] for item in payload["anomalies"]})
        _, current = update_output(upload, "access.log",
                                   suspicious_user_agent_max_length=20)
        self.assertNotIn("Suspicious User Agent", self.visible_text(current))
        invalid, _ = update_output(upload, "access.log",
                                   suspicious_user_agent_max_length=1.5)
        self.assertIn("Short user agent length must be a positive integer", invalid.children)

    def test_dashboard_shows_5xx_burst_finding(self):
        data = "\n".join(log_line(url=f"/api/{index}", status=503)
                         for index in range(10))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("5xx Burst IP", display)
        self.assertIn("unique_paths: 10", display)

    def test_dashboard_applies_5xx_burst_settings_to_view_and_download(self):
        data = "\n".join(log_line(url=f"/api/{index}", status=503)
                         for index in range(3))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            server_error_threshold=3, server_error_window_seconds=60,
        )
        self.assertIn("5xx burst: 3 responses in 60 seconds", self.visible_text(content))
        self.assertIn("5xx Burst IP", self.visible_text(content))
        report = download_json_report(
            1, upload, "access.log", None, None, None, False,
            server_error_threshold=4, applied_filters=applied,
        )
        payload = json.loads(report["content"])
        self.assertEqual(payload["metadata"]["server_error_threshold"], 3)
        self.assertEqual(payload["metadata"]["server_error_window_seconds"], 60)
        self.assertIn("5xx Burst IP", {item["type"] for item in payload["anomalies"]})
        _, current = update_output(upload, "access.log", server_error_threshold=4)
        self.assertNotIn("5xx Burst IP", self.visible_text(current))
        invalid, _ = update_output(upload, "access.log", server_error_window_seconds=1.5)
        self.assertIn("5xx burst window must be a positive integer", invalid.children)

    def test_dashboard_applies_client_error_rate_settings(self):
        data = "\n".join([log_line(status=500)] * 3 + [log_line(status=200)])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            ip_error_rate_threshold=0.5, ip_error_min_requests=4,
        )
        self.assertIn("Client error rate: above 50% across at least 4 requests",
                      self.visible_text(content))
        self.assertIn("High Error Rate IP", self.visible_text(content))
        report = download_json_report(
            1, upload, "access.log", None, None, None, False,
            ip_error_min_requests=5, applied_filters=applied,
        )
        payload = json.loads(report["content"])
        self.assertEqual(payload["metadata"]["ip_error_min_requests"], 4)
        self.assertIn("High Error Rate IP", {item["type"] for item in payload["anomalies"]})
        _, current = update_output(upload, "access.log", ip_error_min_requests=5)
        self.assertNotIn("High Error Rate IP", self.visible_text(current))
        invalid, _ = update_output(upload, "access.log", ip_error_rate_threshold=1.5)
        self.assertIn("ip_error_rate_threshold must be between 0 and 1", invalid.children)

    def test_dashboard_applies_404_burst_settings_to_view_and_download(self):
        data = "\n".join(log_line(url=f"/missing/{index}", status=404)
                         for index in range(3))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            not_found_threshold=3, not_found_window_seconds=60,
        )
        self.assertIn("404 burst: 3 responses in 60 seconds", self.visible_text(content))
        self.assertIn("404 Burst IP", self.visible_text(content))
        report = download_json_report(
            1, upload, "access.log", None, None, None, False,
            not_found_threshold=4, not_found_window_seconds=10,
            applied_filters=applied,
        )
        payload = json.loads(report["content"])
        self.assertEqual(payload["metadata"]["not_found_threshold"], 3)
        self.assertEqual(payload["metadata"]["not_found_window_seconds"], 60)
        self.assertIn("404 Burst IP", {item["type"] for item in payload["anomalies"]})
        _, current = update_output(upload, "access.log", not_found_threshold=4)
        self.assertNotIn("404 Burst IP", self.visible_text(current))
        invalid, _ = update_output(upload, "access.log", not_found_window_seconds=1.5)
        self.assertIn("404 burst window must be a positive integer", invalid.children)

    def test_dashboard_shows_top_5xx_paths(self):
        data = "\n".join([
            log_line(ip="192.0.2.1", url="/api?token=one", status=500),
            log_line(ip="198.51.100.2", url="/api?token=two", status=503),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        display = self.visible_text(content)
        self.assertIn("Top 5xx Paths", display)
        self.assertIn("/api", display)
        self.assertNotIn("token=one", display)

    def test_dashboard_summarizes_query_request_share(self):
        data = "\n".join([log_line(url="/search?q=one"), log_line(url="/home")])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "access.log")
        self.assertIn("Requests with Query Parameters: 1 (50.00%)",
                      self.visible_text(content))

    def test_dashboard_filters_query_presence_in_view_and_download(self):
        data = "\n".join([
            log_line(url="/search?q=one"),
            log_line(url="/home"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _ = update_output(upload, "access.log", query_filter="with")
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, query_filter="without")
        self.assertEqual(json.loads(report["content"])["summary"]["top_urls"],
                         {"/home": 1})

    def test_dashboard_shows_source_size_coverage(self):
        data = "\n".join([log_line(size="-"), log_line(size="100")])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        _, content = update_output(upload, "mixed.log")
        display = self.visible_text(content)
        self.assertIn("Unknown sizes", display)
        self.assertIn("Size coverage", display)
        self.assertIn("50.00%", display)
        self.assertIn("Known Response Size P50 / P95: 100 B / 100 B", display)

    def test_dashboard_filters_known_and_unknown_response_sizes(self):
        data = "\n".join([
            log_line(url="/unknown", size="-"),
            log_line(url="/zero", size="0"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _ = update_output(upload, "access.log", size_filter="unknown")
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, size_filter="known")
        self.assertEqual(json.loads(report["content"])["summary"]["top_urls"],
                         {"/zero": 1})

    def test_dashboard_filters_response_byte_range(self):
        data = "\n".join([
            log_line(url="/unknown", size="-"),
            log_line(url="/zero", size="0"),
            log_line(url="/middle", size="100"),
            log_line(url="/large", size="200"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False, min_response_bytes=0,
                                               max_response_bytes=100)
        self.assertIn("Showing 2 of 4 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["top_urls"],
                         {"/zero": 1, "/middle": 1})
        invalid, _ = update_output(upload, "access.log", min_response_bytes=101,
                                   max_response_bytes=100)
        self.assertIn("Error analyzing file", invalid.children)

    def test_dashboard_excludes_exact_ip_in_view_and_download(self):
        data = "\n".join([
            log_line(ip="192.0.2.1", url="/health"),
            log_line(ip="198.51.100.2", url="/real"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False, exclude_ip="192.0.2.1")
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["top_ips"],
                         {"198.51.100.2": 1})

    def test_dashboard_filters_ip_network_in_view_and_download(self):
        data = "\n".join([
            log_line(ip="192.0.2.1"),
            log_line(ip="192.0.2.200"),
            log_line(ip="198.51.100.2"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False, ip_cidr="192.0.2.0/24")
        self.assertIn("Showing 2 of 3 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["top_ips"],
                         {"192.0.2.1": 1, "192.0.2.200": 1})
        invalid, _ = update_output(upload, "access.log", ip_cidr="bad-network")
        self.assertIn("invalid IP network", invalid.children)

    def test_dashboard_excludes_ip_network_in_view_and_download(self):
        data = "\n".join([
            log_line(ip="192.0.2.1"), log_line(ip="192.0.2.200"),
            log_line(ip="198.51.100.2"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False,
                                               exclude_cidr="192.0.2.0/24")
        self.assertIn("Showing 1 of 3 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["top_ips"],
                         {"198.51.100.2": 1})
        invalid, _ = update_output(upload, "access.log", exclude_cidr="bad-network")
        self.assertIn("invalid IP network", invalid.children)

    def test_dashboard_excludes_uploaded_source_in_view_and_download(self):
        first = "data:text/plain;base64," + base64.b64encode(
            log_line(status=200).encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(status=503).encode()).decode()
        uploads = [first, second]
        names = ["first.log", "second.log"]
        status, _, applied = refresh_dashboard(uploads, names, 1, None, None,
                                               None, False,
                                               exclude_source_file="first.log")
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        report = download_json_report(1, uploads, names, None, None, None,
                                      False, exclude_source_file="second.log",
                                      applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["status_distribution"],
                         {"503": 1})

    def test_dashboard_excludes_status_family_in_view_and_download(self):
        data = "\n".join(log_line(status=status)
                         for status in (200, 301, 404, 429, 503))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False, exclude_status_family="4xx")
        self.assertIn("Showing 3 of 5 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, exclude_status_family="5xx",
                                      applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["total_requests"], 3)
        invalid, _ = update_output(upload, "access.log", exclude_status_family="6xx")
        self.assertIn("exclude_status_family must be", invalid.children)

    def test_dashboard_excludes_url_path_prefix_in_view_and_download(self):
        data = "\n".join([
            log_line(url="/health/live?token=one"),
            log_line(url="/health/ready"),
            log_line(url="/healthy"),
            log_line(url="/api?next=/health/live"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False,
                                               exclude_path_prefix="/health/")
        self.assertIn("Showing 2 of 4 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, exclude_path_prefix="/api",
                                      applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["total_requests"], 2)

    def test_dashboard_filters_url_path_prefix_in_view_and_download(self):
        data = "\n".join([
            log_line(url="/api/one?token=one"),
            log_line(url="/api/two?token=two"),
            log_line(url="/apian"),
            log_line(url="/other?next=/api/three"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False, path_prefix="/api/")
        self.assertIn("Showing 2 of 4 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, path_prefix="/other",
                                      applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["total_requests"], 2)

    def test_dashboard_excludes_method_in_view_and_download(self):
        data = "\n".join([
            log_line().replace('"GET ', '"OPTIONS '),
            log_line().replace('"GET ', '"POST '),
            log_line(),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False, exclude_method="options")
        self.assertIn("Showing 2 of 3 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, exclude_method="POST",
                                      applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["method_distribution"],
                         {"POST": 1, "GET": 1})

    def test_dashboard_excludes_exact_status_in_view_and_download(self):
        data = "\n".join(log_line(status=status)
                         for status in (200, 404, 429, 503))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False, exclude_status=404)
        self.assertIn("Showing 3 of 4 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, exclude_status=503,
                                      applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["status_distribution"],
                         {"200": 1, "429": 1, "503": 1})
        invalid, _ = update_output(upload, "access.log", exclude_status=700)
        self.assertIn("Excluded status must be an integer from 100 to 599", invalid.children)

    def test_dashboard_filters_status_family_in_view_and_download(self):
        data = "\n".join(log_line(status=status)
                         for status in (200, 404, 500, 503))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False, status_family="5xx")
        self.assertIn("Showing 2 of 4 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, status_family="2xx",
                                      applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["status_distribution"],
                         {"500": 1, "503": 1})
        invalid, _ = update_output(upload, "access.log", status_family="6xx")
        self.assertIn("status_family must be", invalid.children)

    def test_dashboard_filters_exact_referrer_host(self):
        data = "\n".join([
            log_line(url="/match").replace('"-" "', '"https://example.com/a?q=secret" "'),
            log_line(url="/other").replace('"-" "', '"https://elsewhere.test/b" "'),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False,
                                               referrer_host_filter="EXAMPLE.COM")
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["top_urls"],
                         {"/match": 1})

    def test_dashboard_excludes_referrer_host_in_view_and_downloads(self):
        self.assertIn("exclude-referrer-host", self.component_ids(app.layout))
        data = "\n".join([
            log_line(url="/excluded").replace('"-" "', '"https://EXAMPLE.com/a?q=one" "'),
            log_line(url="/kept").replace('"-" "', '"https://elsewhere.test/b" "'),
            log_line(url="/none"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            exclude_referrer_host="example.com")
        self.assertIn("Showing 2 of 3 valid requests", status.children)
        self.assertIn("exclude referrer host: example.com", show_applied_filters(applied))
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["top_urls"],
                         {"/kept": 1, "/none": 1})
        html_data = download_html_report(1, upload, "access.log", applied)
        self.assertNotIn("/excluded", html_data["content"])
        none_status, _ = update_output(upload, "access.log", exclude_referrer_host="(none)")
        self.assertIn("Showing 2 of 3 valid requests", none_status.children)

    def test_invalid_upload(self):
        status, _ = update_output("data:text/plain;base64,not-base64", "bad.log")
        self.assertIn("Error analyzing file", status.children)

    def test_upload_skips_invalid_utf8_lines_and_keeps_valid_requests(self):
        raw = (log_line(url="/bad").encode().replace(b"/bad", b"/bad\xff")
               + b"\n" + log_line(url="/good").encode())
        upload = "data:text/plain;base64," + base64.b64encode(raw).decode()
        status, content = update_output(upload, "access.log")
        self.assertIn("1 malformed line", status.children)
        self.assertIn("Showing 1 of 1 valid requests", status.children)
        self.assertIn("Invalid UTF-8", self.visible_text(content))

    def test_gzip_upload(self):
        compressed = gzip.compress(log_line().encode("utf-8"))
        encoded = base64.b64encode(compressed).decode("ascii")
        status, content = update_output(f"data:application/gzip;base64,{encoded}", "access.log.gz")
        self.assertIn("Successfully analyzed", status.children)
        self.assertIn("Total Requests: 1", self.visible_text(content))

        invalid = base64.b64encode(b"not gzip").decode("ascii")
        status, _ = update_output(f"data:application/gzip;base64,{invalid}", "bad.log.gz")
        self.assertIn("Error analyzing file", status.children)

    def test_bz2_and_xz_uploads(self):
        for suffix, compressor in [("bz2", bz2.compress), ("xz", lzma.compress)]:
            encoded = base64.b64encode(compressor(log_line().encode())).decode("ascii")
            status, content = update_output(
                f"data:application/octet-stream;base64,{encoded}", f"access.log.{suffix}")
            self.assertIn("Successfully analyzed", status.children)
            self.assertIn("Total Requests: 1", self.visible_text(content))

    def test_upload_limit_checks_plain_gzip_and_combined_sizes(self):
        def upload(data, name):
            encoded = base64.b64encode(data).decode("ascii")
            return f"data:application/octet-stream;base64,{encoded}", name

        plain, plain_name = upload(b"x" * 257, "large.log")
        compressed, compressed_name = upload(gzip.compress(b"x" * 1000), "large.log.gz")
        small, small_name = upload(log_line().encode(), "access.log")
        with patch("dashboard_app.MAX_UPLOAD_BYTES", 256):
            for content, name in [(plain, plain_name), (compressed, compressed_name),
                                  ([small, small, small], [small_name] * 3)]:
                status, _ = update_output(content, name)
                self.assertIn("uploads exceed", status.children)

    def test_multiple_uploads_combine_counts_and_reject_invalid_file(self):
        plain = base64.b64encode((log_line() + "\nmalformed\n").encode()).decode()
        compressed = base64.b64encode(gzip.compress(
            log_line(ip="198.51.100.2", size="456").encode()
        )).decode()
        contents = [f"data:text/plain;base64,{plain}", f"data:application/gzip;base64,{compressed}"]
        names = ["access.log", "access.log.1.gz"]
        status, content = update_output(contents, names)
        self.assertIn("Analyzed 2 files with 1 malformed line", status.children)
        self.assertEqual(status.color, "warning")
        display = self.visible_text(content)
        self.assertIn("Total Requests: 2", display)
        self.assertIn("Malformed Lines: 1", display)
        self.assertIn("Malformed Rate: 33.33%", display)
        self.assertIn("Malformed rate", display)
        self.assertIn("579 B", display)
        self.assertIn("Input Sources", display)
        self.assertIn("4xx", display)
        self.assertIn("5xx", display)
        self.assertIn("First request UTC", display)
        self.assertIn("Last request UTC", display)
        self.assertIn("access.log.1.gz", display)
        self.assertIn("Malformed Line Locations", display)
        self.assertIn("Malformed Line Reasons", display)
        self.assertIn("Invalid log format: 1", display)
        self.assertIn("Malformed Reasons by Source", display)
        self.assertIn("Invalid log format", display)

        status, _ = update_output([contents[0], "data:text/plain;base64,invalid"], names)
        self.assertIn("Error analyzing file", status.children)

    def test_dashboard_warns_for_malformed_only_and_empty_uploads(self):
        malformed = "data:text/plain;base64," + base64.b64encode(b"bad line\n").decode()
        status, content = update_output(malformed, "bad.log")
        self.assertIn("No valid requests in bad.log", status.children)
        self.assertIn("Skipped 1 malformed line", status.children)
        self.assertEqual(status.color, "warning")
        self.assertIn("Malformed Lines: 1", self.visible_text(content))
        self.assertIn("Malformed Rate: 100.00%", self.visible_text(content))
        empty = "data:text/plain;base64,"
        status, _ = update_output(empty, "empty.log")
        self.assertIn("No requests found in empty.log", status.children)
        self.assertEqual(status.color, "warning")

    def test_duplicate_upload_names_remain_separate_sources(self):
        first = "data:text/plain;base64," + base64.b64encode(
            log_line(status=200).encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(status=503).encode()).decode()
        contents = [first, second]
        names = ["access.log", "access.log"]
        status, content = update_output(contents, names)
        self.assertIn("Successfully analyzed 2 files", status.children)
        self.assertIn("access.log (2)", self.visible_text(content))
        download = download_json_report(1, contents, names, None, None, None, False)
        report = json.loads(download["content"])
        self.assertEqual(report["metadata"]["source_files"],
                         ["access.log", "access.log (2)"])
        filtered, _ = update_output(contents, names, source_file="access.log (2)")
        self.assertIn("Showing 1 of 2 valid requests", filtered.children)
        selected = download_json_report(1, contents, names, None, None, None, False,
                                        source_file="access.log (2)")
        self.assertEqual(json.loads(selected["content"])["summary"]["status_distribution"],
                         {"503": 1})

    def test_dashboard_filters_recompute_all_results(self):
        self.assertTrue({
            "filter-ip", "filter-status", "filter-method", "filter-errors", "apply-filters",
            "download-json-button", "download-json", "download-csv-button", "download-csv",
            "filter-start", "filter-end", "filter-url", "filter-bots",
            "filter-status-end",
            "filter-source", "filter-path", "filter-protocol", "filter-query",
            "download-anomalies-button", "download-anomalies"
        }.issubset(self.component_ids(app.layout)))
        data = "\n".join([
            log_line(ip="192.0.2.1", status=200, size="100"),
            log_line(ip="192.0.2.1", status=404, size="200"),
            log_line(ip="198.51.100.2", status=500, size="300"),
        ])
        encoded = base64.b64encode(data.encode()).decode()
        upload = f"data:text/plain;base64,{encoded}"
        status, content, _ = refresh_dashboard(upload, "access.log", 1,
                                            "192.0.2.1", 404, "get", True)
        self.assertIn("Showing 1 of 3 valid requests", status.children)
        display = self.visible_text(content)
        self.assertIn("Total Requests: 1", display)
        self.assertIn("Total Bandwidth: 200 B", display)
        self.assertIn("Error Rate: 100.00%", display)
        self.assertNotIn("198.51.100.2", display)

        invalid, _ = update_output(upload, "access.log", status=404.5)
        self.assertIn("Error analyzing file", invalid.children)

    def test_dashboard_json_download_matches_filtered_view(self):
        data = "\n".join([
            log_line(ip="192.0.2.1", status=200, size="100"),
            log_line(ip="192.0.2.1", status=404, size="200"),
            log_line(ip="198.51.100.2", status=500, size="300"),
        ])
        encoded = base64.b64encode(data.encode()).decode()
        upload = f"data:text/plain;base64,{encoded}"
        status, _, _ = refresh_dashboard(upload, "access.log", None,
                                      "192.0.2.1", 404, "GET", True)
        download = download_json_report(1, upload, "access.log", "192.0.2.1", 404, "GET", True)
        report = json.loads(download["content"])
        self.assertEqual(download["filename"], "network-log-analysis.json")
        self.assertIn("Showing 1 of 3 valid requests", status.children)
        self.assertEqual(report["summary"]["total_requests"], 1)
        self.assertEqual(report["summary"]["total_bytes"], 200)
        self.assertEqual(report["summary"]["status_distribution"], {"404": 1})
        with self.assertRaises(PreventUpdate):
            download_json_report(1, None, None, None, None, None, False)

    def test_dashboard_source_filter_matches_all_downloads(self):
        first = "data:text/plain;base64," + base64.b64encode(
            log_line(status=200).encode()).decode()
        second = "data:text/plain;base64," + base64.b64encode(
            log_line(status=503, url="/.env").encode()).decode()
        uploads = [first, second]
        names = ["first.log", "second.log"]
        status, content = update_output(uploads, names, source_file="second.log")
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        self.assertIn("Error Rate: 100.00%", self.visible_text(content))
        json_data = download_json_report(1, uploads, names, None, None, None,
                                         False, source_file="second.log")
        csv_data = download_csv_rows(1, uploads, names, None, None, None,
                                     False, source_file="second.log")
        anomaly_data = download_anomalies_csv(1, uploads, names, None, None, None,
                                               False, source_file="second.log")
        self.assertEqual(json.loads(json_data["content"])["summary"]["status_distribution"],
                         {"503": 1})
        self.assertEqual([row["source_file"] for row in csv.DictReader(
            StringIO(csv_data["content"]))], ["second.log"])
        self.assertIn("Sensitive file probing", anomaly_data["content"])

    def test_dashboard_exact_path_filter_matches_query_variants(self):
        data = "\n".join([
            log_line(url="/search?q=one", size="100"),
            log_line(url="/search?q=two", size="200"),
            log_line(url="/searching", size="300"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _ = update_output(upload, "access.log", path="/search")
        self.assertIn("Showing 2 of 3 valid requests", status.children)
        json_data = download_json_report(1, upload, "access.log", None, None, None,
                                         False, path="/search")
        csv_data = download_csv_rows(1, upload, "access.log", None, None, None,
                                     False, path="/search")
        self.assertEqual(json.loads(json_data["content"])["summary"]["total_bytes"], 300)
        self.assertEqual(len(list(csv.DictReader(StringIO(csv_data["content"])))), 2)

    def test_dashboard_excludes_exact_path_in_view_and_download(self):
        data = "\n".join([
            log_line(url="/health?probe=one"),
            log_line(url="/health?probe=two"),
            log_line(url="/real", status=500),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False, exclude_path="/health")
        self.assertIn("Showing 1 of 3 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["top_urls"],
                         {"/real": 1})

    def test_dashboard_protocol_filter_matches_download(self):
        data = "\n".join([log_line(), log_line().replace("HTTP/1.1", "HTTP/2")])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, content = update_output(upload, "access.log", protocol="http/2")
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        self.assertIn("Request Protocols: HTTP/2 1", self.visible_text(content))
        downloaded = download_json_report(1, upload, "access.log", None, None, None,
                                          False, protocol="HTTP/2")
        self.assertEqual(json.loads(downloaded["content"])["summary"]["total_requests"], 1)

    def test_dashboard_excludes_protocol_in_view_and_downloads(self):
        self.assertIn("exclude-protocol", self.component_ids(app.layout))
        data = "\n".join([
            log_line(status=200),
            log_line(status=404).replace("HTTP/1.1", "HTTP/2"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, content, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            exclude_protocol="http/2")
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        self.assertIn("exclude protocol: http/2", show_applied_filters(applied))
        self.assertIn("Request Protocols: HTTP/1.1 1", self.visible_text(content))
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["status_distribution"],
                         {"200": 1})
        rows = download_csv_rows(1, upload, "access.log", None, None, None,
                                 False, applied_filters=applied)
        self.assertEqual([row["status"] for row in csv.DictReader(StringIO(rows["content"]))],
                         ["200"])

    def test_dashboard_csv_download_matches_filters_and_escapes_formulas(self):
        data = "\n".join([
            log_line(ip="=1+1", status=404, size="200"),
            log_line(ip="198.51.100.2", status=200, size="300"),
        ])
        encoded = base64.b64encode(data.encode()).decode()
        upload = f"data:text/plain;base64,{encoded}"
        status, _, _ = refresh_dashboard(upload, "access.log", None,
                                      "=1+1", 404, "GET", True)
        download = download_csv_rows(1, upload, "access.log", "=1+1", 404, "GET", True)
        rows = list(csv.DictReader(StringIO(download["content"])))
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        self.assertEqual(download["filename"], "network-log-rows.csv")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "'=1+1")
        self.assertEqual(rows[0]["status"], "404")
        with self.assertRaises(PreventUpdate):
            download_csv_rows(1, None, None, None, None, None, False)

    def test_dashboard_utc_time_filter_applies_to_view_and_downloads(self):
        data = "\n".join([
            log_line(status=200, size="100"),
            log_line(status=404, size="200").replace("13:55:36", "13:55:37"),
            log_line(status=500, size="300").replace("13:55:36", "14:00:00"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        start = "2000-10-10T20:55:37Z"
        end = "2000-10-10T20:55:37Z"
        status, content = update_output(upload, "access.log", start_date=start, end_date=end)
        self.assertIn("Showing 1 of 3 valid requests", status.children)
        self.assertIn("Total Bandwidth: 200 B", self.visible_text(content))
        json_data = download_json_report(1, upload, "access.log", None, None, None,
                                         False, start, end)
        csv_data = download_csv_rows(1, upload, "access.log", None, None, None,
                                     False, start, end)
        self.assertEqual(json.loads(json_data["content"])["summary"]["total_requests"], 1)
        self.assertEqual(len(list(csv.DictReader(StringIO(csv_data["content"])))), 1)
        invalid, _ = update_output(upload, "access.log", start_date="2000-10-11",
                                   end_date="2000-10-10")
        self.assertIn("start_date must be at or before end_date", invalid.children)

    def test_dashboard_excludes_literal_url_text_in_downloads(self):
        self.assertIn("exclude-url-text", self.component_ids(app.layout))
        data = "\n".join([
            log_line(url="/items?token=x.y", status=500),
            log_line(url="/items?token=X.Y", status=200),
            log_line(url="/other?token=xzy", status=404),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            exclude_url_text="x.y")
        self.assertIn("Showing 2 of 3 valid requests", status.children)
        self.assertIn("exclude url text: x.y", show_applied_filters(applied))
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["status_distribution"],
                         {"200": 1, "404": 1})
        rows = download_csv_rows(1, upload, "access.log", None, None, None,
                                 False, applied_filters=applied)
        self.assertEqual([row["url"] for row in csv.DictReader(StringIO(rows["content"]))],
                         ["/items?token=X.Y", "/other?token=xzy"])

    def test_dashboard_url_filter_treats_pattern_chars_as_literal(self):
        data = "\n".join([
            log_line(url="/items?token=x.y", size="100"),
            log_line(url="/items?token=xzy", size="200"),
            log_line(url="/home", size="300"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, content = update_output(upload, "access.log", url_text="x.y")
        self.assertIn("Showing 1 of 3 valid requests", status.children)
        self.assertIn("Total Bandwidth: 100 B", self.visible_text(content))
        json_data = download_json_report(1, upload, "access.log", None, None, None,
                                         False, None, None, "x.y")
        csv_data = download_csv_rows(1, upload, "access.log", None, None, None,
                                     False, None, None, "x.y")
        self.assertEqual(json.loads(json_data["content"])["summary"]["total_requests"], 1)
        rows = list(csv.DictReader(StringIO(csv_data["content"])))
        self.assertEqual([row["url"] for row in rows], ["/items?token=x.y"])

    def test_dashboard_bots_only_matches_downloads(self):
        data = "\n".join([
            log_line(url="/bot", size="100").replace(
                "Mozilla/5.0 (Example Browser)", "Googlebot/2.1"),
            log_line(url="/human", size="200"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, content = update_output(upload, "access.log", bot_only=True)
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        self.assertIn("Likely Bot Requests: 1", self.visible_text(content))
        json_data = download_json_report(1, upload, "access.log", None, None, None,
                                         False, None, None, None, True)
        csv_data = download_csv_rows(1, upload, "access.log", None, None, None,
                                     False, None, None, None, True)
        self.assertEqual(json.loads(json_data["content"])["summary"]["total_bytes"], 100)
        rows = list(csv.DictReader(StringIO(csv_data["content"])))
        self.assertEqual([row["url"] for row in rows], ["/bot"])

    def test_dashboard_excludes_bots_in_view_and_download(self):
        data = "\n".join([
            log_line(url="/bot").replace("Mozilla/5.0 (Example Browser)", "Googlebot/2.1"),
            log_line(url="/human"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(upload, "access.log", 1, None, None,
                                               None, False, exclude_bots=True)
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["top_urls"],
                         {"/human": 1})
        invalid, _ = update_output(upload, "access.log", bot_only=True,
                                   exclude_bots=True)
        self.assertIn("cannot both be selected", invalid.children)

    def test_dashboard_anomaly_csv_download_uses_current_filter(self):
        data = "\n".join([
            log_line(ip="=1+1", url="/.env", status=404),
            log_line(ip="198.51.100.2", url="/normal", status=200),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, _ = refresh_dashboard(upload, "access.log", None,
                                      "=1+1", None, None, False)
        download = download_anomalies_csv(1, upload, "access.log", "=1+1",
                                          None, None, False)
        rows = list(csv.DictReader(StringIO(download["content"])))
        self.assertIn("Showing 1 of 2 valid requests", status.children)
        self.assertEqual(download["filename"], "network-log-anomalies.csv")
        probes = [row for row in rows if row["type"] == "Sensitive file probing"]
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0]["ip"], "'=1+1")

        clean = download_anomalies_csv(1, upload, "access.log", "192.0.2.9",
                                       None, None, False)
        reader = csv.DictReader(StringIO(clean["content"]))
        self.assertEqual(list(reader), [])
        self.assertIn("type", reader.fieldnames)
        with self.assertRaises(PreventUpdate):
            download_anomalies_csv(1, None, None, None, None, None, False)

    def test_dashboard_excludes_status_range_in_view_and_downloads(self):
        ids = self.component_ids(app.layout)
        self.assertIn("exclude-status-start", ids)
        self.assertIn("exclude-status-end", ids)
        data = "\n".join(log_line(status=status)
                         for status in (200, 399, 400, 404, 429, 500))
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, _, applied = refresh_dashboard(
            upload, "access.log", 1, None, None, None, False,
            exclude_status_start=400, exclude_status_end=429)
        self.assertIn("Showing 3 of 6 valid requests", status.children)
        summary = show_applied_filters(applied)
        self.assertIn("exclude status start: 400", summary)
        self.assertIn("exclude status end: 429", summary)
        report = download_json_report(1, upload, "access.log", None, None, None,
                                      False, applied_filters=applied)
        self.assertEqual(json.loads(report["content"])["summary"]["status_distribution"],
                         {"200": 1, "399": 1, "500": 1})
        rows = download_csv_rows(1, upload, "access.log", None, None, None,
                                 False, applied_filters=applied)
        self.assertEqual([row["status"] for row in csv.DictReader(StringIO(rows["content"]))],
                         ["200", "399", "500"])
        incomplete, _ = update_output(upload, "access.log", exclude_status_start=400)
        self.assertIn("requires both start and end", incomplete.children)
        reversed_bounds, _ = update_output(
            upload, "access.log", exclude_status_start=429, exclude_status_end=400)
        self.assertIn("must be ascending", reversed_bounds.children)

    def test_dashboard_status_range_matches_view_and_downloads(self):
        data = "\n".join([
            log_line(status=404, size="100"),
            log_line(status=500, size="200"),
            log_line(status=503, size="300"),
            log_line(status=599, size="400"),
        ])
        upload = "data:text/plain;base64," + base64.b64encode(data.encode()).decode()
        status, content = update_output(upload, "access.log", status=500, status_end=503)
        self.assertIn("Showing 2 of 4 valid requests", status.children)
        self.assertIn("Total Bandwidth: 500 B", self.visible_text(content))
        json_data = download_json_report(1, upload, "access.log", None, 500, None,
                                         False, None, None, None, False, 503)
        csv_data = download_csv_rows(1, upload, "access.log", None, 500, None,
                                     False, None, None, None, False, 503)
        self.assertEqual(json.loads(json_data["content"])["summary"]["total_requests"], 2)
        rows = list(csv.DictReader(StringIO(csv_data["content"])))
        self.assertEqual([row["status"] for row in rows], ["500", "503"])
        missing_start, _ = update_output(upload, "access.log", status_end=503)
        self.assertIn("requires a start status", missing_start.children)
        reversed_range, _ = update_output(upload, "access.log", status=503, status_end=500)
        self.assertIn("status range must be", reversed_range.children)


if __name__ == "__main__":
    unittest.main()
