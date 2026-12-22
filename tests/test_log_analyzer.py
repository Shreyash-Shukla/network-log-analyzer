import json
import csv
import bz2
import gzip
import lzma
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from log_analyzer import NetworkLogAnalyzer, format_bytes, safe_csv_cell


STAMP = "10/Oct/2000:13:55:36 -0700"
AGENT = "Mozilla/5.0 (Example Browser)"


def log_line(ip="192.0.2.1", url="/", status=200, combined=True, size="123"):
    line = f'{ip} - - [{STAMP}] "GET {url} HTTP/1.1" {status} {size}'
    return line + (f' "-" "{AGENT}"' if combined else "")


class AnalyzerTests(unittest.TestCase):
    def test_source_size_percentiles_csv_uses_blank_for_unknown_only_source(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("known.log", "\n".join([
                log_line(size="10"), log_line(size="20"), log_line(size="30"),
            ])),
            ("unknown.log", log_line(size="-")),
        ])
        rows = list(csv.DictReader(analyzer.to_summary_csv("source_size_percentiles").splitlines()))
        self.assertEqual(rows, [
            {"source_file": "known.log", "p50_response_bytes": "20", "p95_response_bytes": "30"},
            {"source_file": "unknown.log", "p50_response_bytes": "", "p95_response_bytes": ""},
        ])

    def test_source_query_summaries_csv_includes_empty_source(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(url="/api?token=secret"), log_line(url="/api"),
            ])),
            ("empty.log", "bad line"),
        ])
        csv_text = analyzer.to_summary_csv("source_query_summaries")
        rows = list(csv.DictReader(csv_text.splitlines()))
        self.assertEqual(rows, [
            {"source_file": "first.log", "query_requests": "1", "query_request_rate": "0.5"},
            {"source_file": "empty.log", "query_requests": "0", "query_request_rate": "0.0"},
        ])
        self.assertNotIn("secret", csv_text)

    def test_source_top_referrer_hosts_csv_excludes_paths_and_queries(self):
        analyzer = NetworkLogAnalyzer()
        line = log_line().replace('"-"', '"https://example.test/private?token=secret"', 1)
        analyzer.load_log_texts([
            ("first.log", line + "\n" + log_line()),
            ("second.log", log_line()),
        ])
        csv_text = analyzer.to_summary_csv("source_top_referrer_hosts")
        rows = list(csv.DictReader(csv_text.splitlines()))
        self.assertEqual([(row["source_file"], row["referrer_host"], row["requests"])
                          for row in rows], [
            ("first.log", "(none)", "1"),
            ("first.log", "example.test", "1"),
            ("second.log", "(none)", "1"),
        ])
        self.assertNotIn("private", csv_text)
        self.assertNotIn("secret", csv_text)

    def test_source_top_user_agents_csv_escapes_formula_cells(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line().replace(AGENT, "=HYPERLINK(1)"),
                log_line().replace(AGENT, "=HYPERLINK(1)"),
            ])),
            ("second.log", log_line()),
        ])
        rows = list(csv.DictReader(analyzer.to_summary_csv("source_top_user_agents").splitlines()))
        self.assertEqual([(row["source_file"], row["user_agent"], row["requests"])
                          for row in rows], [
            ("first.log", "'=HYPERLINK(1)", "2"),
            ("second.log", AGENT, "1"),
        ])

    def test_source_top_error_paths_csv_counts_only_errors_and_redacts_queries(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(url="/api?token=one", status=404),
                log_line(url="/api?token=two", status=503),
                log_line(url="/other", status=200),
            ])),
            ("second.log", log_line(url="/different", status=429)),
        ])
        csv_text = analyzer.to_summary_csv("source_top_error_paths")
        rows = list(csv.DictReader(csv_text.splitlines()))
        self.assertEqual([(row["source_file"], row["path"], row["errors"])
                          for row in rows], [
            ("first.log", "/api", "2"), ("second.log", "/different", "1"),
        ])
        self.assertNotIn("token", csv_text)

    def test_source_top_bandwidth_paths_csv_groups_queries_and_redacts_values(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(url="/api?token=one", size="10"),
                log_line(url="/api?token=two", size="20"),
                log_line(url="/other", size="-"),
            ])),
            ("second.log", log_line(url="/second", size="40")),
        ])
        csv_text = analyzer.to_summary_csv("source_top_bandwidth_paths")
        rows = list(csv.DictReader(csv_text.splitlines()))
        self.assertEqual([(row["source_file"], row["path"], row["response_bytes"])
                          for row in rows], [
            ("first.log", "/api", "30"), ("second.log", "/second", "40"),
        ])
        self.assertNotIn("token", csv_text)

    def test_source_top_bandwidth_ips_csv_keeps_large_integer_sum(self):
        analyzer = NetworkLogAnalyzer()
        maximum = (1 << 63) - 1
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(ip="192.0.2.1", size=str(maximum)),
                log_line(ip="192.0.2.1", size="2"),
                log_line(ip="192.0.2.2", size="-"),
            ])),
            ("second.log", log_line(ip="198.51.100.2", size="10")),
        ])
        rows = list(csv.DictReader(analyzer.to_summary_csv(
            "source_top_bandwidth_ips").splitlines()))
        self.assertEqual([(row["source_file"], row["ip"], row["response_bytes"])
                          for row in rows], [
            ("first.log", "192.0.2.1", str(maximum + 2)),
            ("second.log", "198.51.100.2", "10"),
        ])

    def test_source_top_paths_summary_csv_groups_queries(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(url="/api?token=secret-one"),
                log_line(url="/api?token=secret-two"),
            ])),
            ("second.log", log_line(url="/other")),
        ])
        csv_text = analyzer.to_summary_csv("source_top_paths")
        rows = list(csv.DictReader(csv_text.splitlines()))
        self.assertEqual([(row["source_file"], row["path"], row["requests"])
                          for row in rows], [
            ("first.log", "/api", "2"), ("second.log", "/other", "1"),
        ])
        self.assertNotIn("secret", csv_text)

    def test_source_top_ips_summary_csv_preserves_ranked_counts(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(ip="192.0.2.1"), log_line(ip="192.0.2.1"),
                log_line(ip="192.0.2.2"),
            ])),
            ("second.log", log_line(ip="198.51.100.2")),
        ])
        rows = list(csv.DictReader(analyzer.to_summary_csv("source_top_ips").splitlines()))
        self.assertEqual([(row["source_file"], row["ip"], row["requests"])
                          for row in rows], [
            ("first.log", "192.0.2.1", "2"),
            ("first.log", "192.0.2.2", "1"),
            ("second.log", "198.51.100.2", "1"),
        ])

    def test_source_status_distribution_summary_csv_flattens_sources(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([log_line(status=200), log_line(status=404)])),
            ("second.log", log_line(status=503)),
            ("empty.log", "bad line"),
        ])
        rows = list(csv.DictReader(analyzer.to_summary_csv(
            "source_status_distributions").splitlines()))
        self.assertEqual(rows, [
            {"source_file": "first.log", "status": "200", "requests": "1"},
            {"source_file": "first.log", "status": "404", "requests": "1"},
            {"source_file": "second.log", "status": "503", "requests": "1"},
        ])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(log_line(status=404), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path), "--no-html",
                "--summary-csv", "source_status_distributions", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(csv.DictReader(result.stdout.splitlines()))[0]["status"], "404")

    def test_top_error_paths_summary_csv_redacts_queries_and_escapes_cells(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/api?token=secret-one", status=404),
            log_line(url="/api?token=secret-two", status=500),
            log_line(url="/ok", status=200),
        ]))
        csv_text = analyzer.to_summary_csv("top_error_paths")
        rows = list(csv.DictReader(csv_text.splitlines()))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["path"], "/api")
        self.assertEqual(rows[0]["errors"], "2")
        self.assertEqual(rows[0]["unique_error_ips"], "1")
        self.assertNotIn("secret", csv_text)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(log_line(url="/missing?q=hidden", status=404), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path), "--no-html",
                "--summary-csv", "top_error_paths", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(csv.DictReader(result.stdout.splitlines()))[0]["path"],
                             "/missing")
            self.assertNotIn("hidden", result.stdout)
        analyzer.load_log_text(log_line(status=200))
        self.assertEqual(len(analyzer.to_summary_csv("top_error_paths").splitlines()), 1)

    def test_top_error_ips_summary_csv_has_ip_column_and_empty_header(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", status=404),
            log_line(ip="192.0.2.1", status=500),
            log_line(ip="198.51.100.2", status=200),
        ]))
        rows = list(csv.DictReader(analyzer.to_summary_csv("top_error_ips").splitlines()))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "192.0.2.1")
        self.assertEqual(rows[0]["errors"], "2")
        self.assertEqual(rows[0]["client_errors"], "1")
        self.assertEqual(rows[0]["server_errors"], "1")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(log_line(status=404), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path), "--no-html",
                "--summary-csv", "top_error_ips", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(csv.DictReader(result.stdout.splitlines()))[0]["errors"], "1")
        analyzer.load_log_text(log_line(status=200))
        self.assertEqual(len(analyzer.to_summary_csv("top_error_ips").splitlines()), 1)

    def test_source_summaries_csv_includes_empty_sources_and_escapes_names(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("=first.log", log_line() + "\nbad line"),
            ("empty.log", "bad line"),
        ])
        report = analyzer.generate_traffic_report()
        rows = list(csv.DictReader(analyzer.to_summary_csv("source_summaries").splitlines()))
        self.assertEqual(len(rows), 2)
        self.assertEqual(set(rows[0]), set(report["source_summaries"][0]))
        self.assertEqual(rows[0]["source_file"], "'=first.log")
        self.assertEqual(rows[0]["valid_requests"], "1")
        self.assertEqual(rows[1]["valid_requests"], "0")
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first.log"
            second = Path(directory) / "second.log"
            first.write_text(log_line(), encoding="utf-8")
            second.write_text("bad line", encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(first), str(second),
                "--no-html", "--summary-csv", "source_summaries", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(list(csv.DictReader(result.stdout.splitlines()))), 2)

    def test_daily_traffic_summary_csv_api_and_file_cli(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(size="10"),
            log_line(status=404, size="20").replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        rows = list(csv.DictReader(analyzer.to_summary_csv("daily_traffic").splitlines()))
        self.assertEqual([row["date_utc"] for row in rows], ["2000-10-10", "2000-10-11"])
        self.assertEqual([row["bytes"] for row in rows], ["10", "20"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            output = Path(directory) / "daily.csv"
            path.write_text(log_line(), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path), "--no-html",
                "--summary-csv", "daily_traffic", str(output),
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            with output.open(newline="", encoding="utf-8") as stream:
                exported = list(csv.DictReader(stream))
            self.assertEqual(exported[0]["requests"], "1")
            conflict = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path), "--no-html",
                "--json", "-", "--summary-csv", "daily_traffic", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(conflict.returncode, 0)
        analyzer.load_log_text("")
        self.assertEqual(len(analyzer.to_summary_csv("daily_traffic").splitlines()), 1)

    def test_hourly_traffic_summary_csv_api_and_cli(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(size="10"), log_line(status=404, size="20"),
        ]))
        rows = list(csv.DictReader(analyzer.to_summary_csv("hourly_traffic").splitlines()))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["requests"], "2")
        self.assertEqual(rows[0]["bytes"], "30")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(log_line(), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path), "--no-html",
                "--summary-csv", "hourly_traffic", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(csv.DictReader(result.stdout.splitlines()))[0]["requests"], "1")
            collision = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path), "--no-html",
                "--summary-csv", "hourly_traffic", str(path),
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(collision.returncode, 0)
            self.assertEqual(path.read_text(encoding="utf-8"), log_line())
        analyzer.load_log_text("")
        self.assertEqual(len(analyzer.to_summary_csv("hourly_traffic").splitlines()), 1)

    def test_status_families_by_source_include_zero_families(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([log_line(status=200), log_line(status=404)])),
            ("second.log", log_line(status=503)),
            ("empty.log", "bad line"),
        ])
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["source_status_family_distributions"], {
            "first.log": {"1xx": 0, "2xx": 1, "3xx": 0, "4xx": 1, "5xx": 0},
            "second.log": {"1xx": 0, "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 1},
            "empty.log": {"1xx": 0, "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0},
        })
        self.assertIn("Status Families by Source", analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["source_status_family_distributions"],
                         report["source_status_family_distributions"])

    def test_known_response_size_percentiles_by_source_use_nearest_rank(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(size="0"), log_line(size="10"),
                log_line(size="20"), log_line(size="30"), log_line(size="-"),
            ])),
            ("second.log", log_line(size="100")),
            ("unknown.log", log_line(size="-")),
            ("empty.log", "bad line"),
        ])
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["source_size_percentiles"], {
            "first.log": {"p50_response_bytes": 10, "p95_response_bytes": 30},
            "second.log": {"p50_response_bytes": 100, "p95_response_bytes": 100},
            "unknown.log": {"p50_response_bytes": None, "p95_response_bytes": None},
            "empty.log": {"p50_response_bytes": None, "p95_response_bytes": None},
        })
        self.assertIn("Known Response Size Percentiles by Source", analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["source_size_percentiles"], report["source_size_percentiles"])

    def test_query_use_by_source_counts_requests_without_exposing_values(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(url="/api?token=secret"), log_line(url="/api"),
            ])),
            ("second.log", log_line(url="/other?x=hidden")),
            ("empty.log", "bad line"),
        ])
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["source_query_summaries"], {
            "first.log": {"query_requests": 1, "query_request_rate": 0.5},
            "second.log": {"query_requests": 1, "query_request_rate": 1.0},
            "empty.log": {"query_requests": 0, "query_request_rate": 0.0},
        })
        self.assertIn("Query Use by Source", analyzer.to_html())
        self.assertNotIn("secret", analyzer.to_json())
        self.assertNotIn("hidden", analyzer.to_html())

    def test_top_response_byte_paths_by_source_group_queries(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(url="/api?token=one", size="10"),
                log_line(url="/api?token=two", size="20"),
                log_line(url="/unknown", size="-"),
                log_line(url="/other", size="15"),
            ])),
            ("second.log", log_line(url="/second", size="40")),
            ("empty.log", "bad line"),
        ])
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["source_top_bandwidth_paths"], {
            "first.log": {"/api": 30, "/other": 15},
            "second.log": {"/second": 40}, "empty.log": {},
        })
        self.assertIn("Top Response-Byte Paths by Source", analyzer.to_html())
        self.assertNotIn("token=one", analyzer.to_json())

    def test_top_response_byte_ips_by_source_ignore_unknown_sizes(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(ip="192.0.2.1", size="10"),
                log_line(ip="192.0.2.1", size="20"),
                log_line(ip="192.0.2.2", size="-"),
                log_line(ip="192.0.2.3", size="15"),
            ])),
            ("second.log", log_line(ip="198.51.100.1", size="40")),
            ("empty.log", "bad line"),
        ])
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["source_top_bandwidth_ips"], {
            "first.log": {"192.0.2.1": 30, "192.0.2.3": 15},
            "second.log": {"198.51.100.1": 40}, "empty.log": {},
        })
        self.assertIn("Top Response-Byte Client IPs by Source", analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["source_top_bandwidth_ips"], report["source_top_bandwidth_ips"])

    def test_top_referrer_hosts_by_source_hide_paths_and_query_values(self):
        analyzer = NetworkLogAnalyzer()
        first = log_line().replace('"-"', '"https://example.test/one?token=secret-one"', 1)
        second = log_line().replace('"-"', '"https://example.test/two?token=secret-two"', 1)
        analyzer.load_log_texts([
            ("first.log", "\n".join([first, second, log_line()])),
            ("second.log", log_line().replace('"-"', '"https://other.test/path"', 1)),
            ("empty.log", "bad line"),
        ])
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["source_top_referrer_hosts"], {
            "first.log": {"example.test": 2, "(none)": 1},
            "second.log": {"other.test": 1}, "empty.log": {},
        })
        self.assertIn("Top Referrer Hosts by Source", analyzer.to_html())
        self.assertNotIn("secret-one", analyzer.to_html())
        self.assertNotIn("secret-two", analyzer.to_json())

    def test_top_user_agents_by_source_escape_html(self):
        analyzer = NetworkLogAnalyzer()
        unsafe = "<script>alert(1)</script>"
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line().replace(AGENT, unsafe),
                log_line().replace(AGENT, unsafe),
                log_line(),
            ])),
            ("second.log", log_line()),
            ("empty.log", "bad line"),
        ])
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["source_top_user_agents"], {
            "first.log": {unsafe: 2, AGENT: 1},
            "second.log": {AGENT: 1}, "empty.log": {},
        })
        html_report = analyzer.to_html()
        self.assertIn("Top User Agents by Source", html_report)
        self.assertNotIn(unsafe, html_report)
        self.assertIn("&lt;script&gt;", html_report)

    def test_top_error_paths_by_source_excludes_successes_and_queries(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(url="/api?token=one", status=404),
                log_line(url="/api?token=two", status=503),
                log_line(url="/other", status=200),
            ])),
            ("second.log", log_line(url="/other", status=429)),
            ("empty.log", "bad line"),
        ])
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["source_top_error_paths"], {
            "first.log": {"/api": 2}, "second.log": {"/other": 1}, "empty.log": {},
        })
        self.assertIn("Top Error Paths by Source", analyzer.to_html())
        self.assertNotIn("token=one", analyzer.to_json())

    def test_top_paths_by_source_groups_query_variants_without_values(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(url="/api?token=secret-one"),
                log_line(url="/api?token=secret-two"),
                log_line(url="/other"),
            ])),
            ("second.log", log_line(url="/second")),
            ("empty.log", "bad line"),
        ])
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["source_top_paths"], {
            "first.log": {"/api": 2, "/other": 1},
            "second.log": {"/second": 1}, "empty.log": {},
        })
        self.assertIn("Top Paths by Source", analyzer.to_html())
        self.assertNotIn("secret-one", analyzer.to_html())
        self.assertNotIn("secret-two", analyzer.to_json())

    def test_top_client_ips_by_source_limits_and_keeps_empty_source(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(ip="192.0.2.2"), log_line(ip="192.0.2.1"),
                log_line(ip="192.0.2.1"),
            ])),
            ("second.log", log_line(ip="198.51.100.1")),
            ("empty.log", "bad line"),
        ])
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["source_top_ips"], {
            "first.log": {"192.0.2.1": 2, "192.0.2.2": 1},
            "second.log": {"198.51.100.1": 1}, "empty.log": {},
        })
        self.assertIn("Top Client IPs by Source", analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["source_top_ips"],
                         report["source_top_ips"])

    def test_peak_server_error_periods_use_earliest_tie_and_none_without_5xx(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=500),
            log_line(status=503).replace("13:55:36", "14:55:36"),
            log_line(status=502).replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["peak_server_error_hour"]["hour_start_utc"],
                         report["hourly_traffic"][0]["hour_start_utc"])
        self.assertEqual(report["peak_server_error_day"]["date_utc"], "2000-10-10")
        self.assertIn("Peak 5xx day (UTC): 2000-10-10 · 2 errors", analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["peak_server_error_day"]["server_errors"], 2)
        analyzer.load_log_text(log_line(status=404))
        self.assertIsNone(analyzer.generate_traffic_report()["peak_server_error_hour"])
        self.assertIsNone(analyzer.generate_traffic_report()["peak_server_error_day"])

    def test_peak_client_error_periods_use_earliest_tie_and_none_without_4xx(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=404),
            log_line(status=429).replace("13:55:36", "14:55:36"),
            log_line(status=404).replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["peak_client_error_hour"]["hour_start_utc"],
                         report["hourly_traffic"][0]["hour_start_utc"])
        self.assertEqual(report["peak_client_error_day"]["date_utc"], "2000-10-10")
        self.assertIn("Peak 4xx day (UTC): 2000-10-10 · 2 errors", analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["peak_client_error_day"]["client_errors"], 2)
        analyzer.load_log_text(log_line(status=500))
        self.assertIsNone(analyzer.generate_traffic_report()["peak_client_error_hour"])
        self.assertIsNone(analyzer.generate_traffic_report()["peak_client_error_day"])

    def test_peak_bot_periods_use_earliest_tie_and_none_without_bots(self):
        analyzer = NetworkLogAnalyzer()
        bot = log_line().replace(AGENT, "ExampleBot/1.0")
        analyzer.load_log_text("\n".join([
            bot, bot.replace("13:55:36", "14:55:36"),
            bot.replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["peak_bot_hour"]["hour_start_utc"],
                         report["hourly_traffic"][0]["hour_start_utc"])
        self.assertEqual(report["peak_bot_day"]["date_utc"], "2000-10-10")
        self.assertIn("Peak likely bot day (UTC): 2000-10-10 · 2 requests",
                      analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["peak_bot_day"]["bot_requests"], 2)
        analyzer.load_log_text(log_line())
        self.assertIsNone(analyzer.generate_traffic_report()["peak_bot_hour"])
        self.assertIsNone(analyzer.generate_traffic_report()["peak_bot_day"])

    def test_peak_429_periods_use_earliest_tie_and_none_without_429(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=429),
            log_line(status=429).replace("13:55:36", "14:55:36"),
            log_line(status=429).replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["peak_rate_limited_hour"]["hour_start_utc"],
                         report["hourly_traffic"][0]["hour_start_utc"])
        self.assertEqual(report["peak_rate_limited_day"]["date_utc"], "2000-10-10")
        self.assertIn("Peak 429 day (UTC): 2000-10-10 · 2 responses", analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["peak_rate_limited_day"]["rate_limited"], 2)
        analyzer.load_log_text(log_line(status=404))
        self.assertIsNone(analyzer.generate_traffic_report()["peak_rate_limited_hour"])
        self.assertIsNone(analyzer.generate_traffic_report()["peak_rate_limited_day"])

    def test_peak_auth_failure_periods_use_earliest_tie_and_none_without_failures(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=401),
            log_line(status=403).replace("13:55:36", "14:55:36"),
            log_line(status=401).replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["peak_auth_failure_hour"]["hour_start_utc"],
                         report["hourly_traffic"][0]["hour_start_utc"])
        self.assertEqual(report["peak_auth_failure_day"]["date_utc"], "2000-10-10")
        self.assertIn("Peak authentication failure day (UTC): 2000-10-10 · 2 failures",
                      analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["peak_auth_failure_day"]["auth_failures"], 2)
        analyzer.load_log_text(log_line(status=200))
        self.assertIsNone(analyzer.generate_traffic_report()["peak_auth_failure_hour"])
        self.assertIsNone(analyzer.generate_traffic_report()["peak_auth_failure_day"])

    def test_daily_traffic_chart_uses_observed_days_and_distinct_clients(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1"),
            log_line(ip="198.51.100.2").replace(AGENT, "ExampleBot/1.0"),
            log_line(ip="192.0.2.1").replace("10/Oct/2000", "12/Oct/2000"),
        ]))
        fig = analyzer.create_visualizations()["daily_traffic_timeline"]
        self.assertEqual([trace.name for trace in fig.data],
                         ["Requests", "Unique client IPs", "Likely bot requests"])
        self.assertEqual([list(trace.y) for trace in fig.data], [[2, 1], [2, 1], [1, 0]])
        self.assertEqual(len(fig.data[0].x), 2)

    def test_daily_bandwidth_chart_sums_known_bytes_without_filling_gaps(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(size="10"), log_line(size="-"),
            log_line(size="30").replace("10/Oct/2000", "12/Oct/2000"),
        ]))
        fig = analyzer.create_visualizations()["daily_bandwidth_timeline"]
        self.assertEqual(list(fig.data[0].y), [10, 30])
        self.assertEqual(len(fig.data[0].x), 2)

    def test_hourly_bot_rate_chart_uses_request_denominators(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line().replace(AGENT, "ExampleBot/1.0"),
            log_line(),
            log_line().replace("13:55:36", "14:55:36"),
        ]))
        fig = analyzer.create_visualizations()["hourly_bot_rate_timeline"]
        self.assertEqual(list(fig.data[0].y), [0.5, 0.0])
        self.assertEqual(fig.layout.yaxis.tickformat, ".0%")

    def test_daily_bot_rate_chart_uses_observed_days(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line().replace(AGENT, "ExampleBot/1.0"),
            log_line(),
            log_line().replace("10/Oct/2000", "12/Oct/2000"),
        ]))
        fig = analyzer.create_visualizations()["daily_bot_rate_timeline"]
        self.assertEqual(list(fig.data[0].y), [0.5, 0.0])
        self.assertEqual(len(fig.data[0].x), 2)
        self.assertEqual(fig.layout.yaxis.tickformat, ".0%")

    def test_hourly_status_family_chart_counts_each_family(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=101), log_line(status=200), log_line(status=302),
            log_line(status=404), log_line(status=503),
            log_line(status=200).replace("13:55:36", "14:55:36"),
        ]))
        fig = analyzer.create_visualizations()["hourly_status_family_timeline"]
        self.assertEqual([trace.name for trace in fig.data],
                         ["1xx", "2xx", "3xx", "4xx", "5xx"])
        self.assertEqual([list(trace.y) for trace in fig.data],
                         [[1, 0], [1, 1], [1, 0], [1, 0], [1, 0]])

    def test_daily_status_family_chart_counts_observed_days(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=101), log_line(status=200), log_line(status=302),
            log_line(status=404), log_line(status=503),
            log_line(status=200).replace("10/Oct/2000", "12/Oct/2000"),
        ]))
        fig = analyzer.create_visualizations()["daily_status_family_timeline"]
        self.assertEqual([trace.name for trace in fig.data],
                         ["1xx", "2xx", "3xx", "4xx", "5xx"])
        self.assertEqual([list(trace.y) for trace in fig.data],
                         [[1, 0], [1, 1], [1, 0], [1, 0], [1, 0]])
        self.assertEqual(len(fig.data[0].x), 2)

    def test_hourly_auth_failure_rate_chart_counts_only_401_and_403(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=401), log_line(status=403),
            log_line(status=404), log_line(status=200),
            log_line(status=200).replace("13:55:36", "14:55:36"),
        ]))
        fig = analyzer.create_visualizations()["hourly_auth_failure_rate_timeline"]
        self.assertEqual(list(fig.data[0].y), [0.5, 0.0])
        self.assertEqual(fig.layout.yaxis.tickformat, ".0%")

    def test_daily_auth_failure_rate_chart_counts_only_401_and_403(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=401), log_line(status=403),
            log_line(status=404), log_line(status=200),
            log_line(status=200).replace("10/Oct/2000", "12/Oct/2000"),
        ]))
        fig = analyzer.create_visualizations()["daily_auth_failure_rate_timeline"]
        self.assertEqual(list(fig.data[0].y), [0.5, 0.0])
        self.assertEqual(len(fig.data[0].x), 2)
        self.assertEqual(fig.layout.yaxis.tickformat, ".0%")

    def test_hourly_429_rate_chart_counts_only_rate_limited_responses(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=429), log_line(status=404),
            log_line(status=200).replace("13:55:36", "14:55:36"),
        ]))
        fig = analyzer.create_visualizations()["hourly_rate_limited_timeline"]
        self.assertEqual(list(fig.data[0].y), [0.5, 0.0])
        self.assertEqual(fig.layout.yaxis.tickformat, ".0%")

    def test_daily_429_rate_chart_counts_observed_days(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=429), log_line(status=404),
            log_line(status=200).replace("10/Oct/2000", "12/Oct/2000"),
        ]))
        fig = analyzer.create_visualizations()["daily_rate_limited_timeline"]
        self.assertEqual(list(fig.data[0].y), [0.5, 0.0])
        self.assertEqual(len(fig.data[0].x), 2)
        self.assertEqual(fig.layout.yaxis.tickformat, ".0%")

    def test_visualizations_keep_only_observed_hours(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(size="10"),
            log_line(size="20").replace("13:55:36", "13:59:36"),
            log_line(size="30").replace("2000:13:55:36", "2020:13:55:36"),
        ]))
        figures = analyzer.create_visualizations()
        traffic = figures["traffic_timeline"].data[0]
        bandwidth = figures["bandwidth_timeline"].data[0]
        self.assertEqual(len(traffic.x), 2)
        self.assertEqual(list(traffic.y), [2, 1])
        self.assertEqual(list(bandwidth.y), [30, 30])
        self.assertEqual(traffic.mode, "markers")

    def test_daily_error_rate_chart_uses_observed_utc_days(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=200),
            log_line(status=404),
            log_line(status=500).replace("10/Oct/2000", "12/Oct/2000"),
        ]))
        fig = analyzer.create_visualizations()["daily_error_rate_timeline"]
        self.assertEqual([trace.name for trace in fig.data], ["All errors", "4xx", "5xx"])
        self.assertEqual(len(fig.data[0].x), 2)
        self.assertEqual(list(fig.data[0].y), [0.5, 1.0])
        self.assertEqual(list(fig.data[1].y), [0.5, 0.0])
        self.assertEqual(list(fig.data[2].y), [0.0, 1.0])
        self.assertEqual(fig.layout.yaxis.tickformat, ".0%")

    def test_common_combined_and_malformed_lines(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(combined=False, size="-"),
            log_line(ip="198.51.100.2", status=404),
            "invalid log line",
            '192.0.2.3 - - [invalid] "GET / HTTP/1.1" 200 1',
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["total_requests"], 2)
        self.assertEqual(report["malformed_lines"], 2)
        self.assertEqual(report["malformed_samples"], [
            {"source_file": None, "line_number": 3, "reason": "Invalid log format"},
            {"source_file": None, "line_number": 4, "reason": "Invalid timestamp"},
        ])
        self.assertEqual(report["status_distribution"], {200: 1, 404: 1})
        self.assertEqual(report["error_rate"], 0.5)
        self.assertEqual(report["date_range"]["start"], "2000-10-10 20:55:36 UTC")
        self.assertEqual(analyzer.df.iloc[0]["size"], 0)

    def test_missing_request_field_still_counts_http_responses(self):
        combined = log_line(status=400, size="0").replace('"GET / HTTP/1.1"', '"-"')
        common = log_line(status=502, combined=False, size="-")
        common = common.replace('"GET / HTTP/1.1"', '"-"')
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(combined + "\n" + common)
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["total_requests"], 2)
        self.assertEqual(report["malformed_lines"], 0)
        self.assertEqual(report["status_distribution"], {400: 1, 502: 1})
        self.assertEqual(report["error_rate"], 1.0)
        self.assertEqual(report["method_distribution"], {"-": 2})
        self.assertEqual(report["protocol_distribution"], {"-": 2})
        self.assertEqual(analyzer.df["url"].tolist(), ["-", "-"])
        self.assertEqual([row["method"] for row in csv.DictReader(analyzer.to_csv().splitlines())],
                         ["-", "-"])

    def test_http_status_range_and_positive_exfiltration_threshold(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=101), log_line(status=599),
            log_line(status="099"), log_line(status=600), log_line(status=999),
        ]))
        self.assertEqual(analyzer.df["status"].tolist(), [101, 599])
        self.assertEqual(analyzer.malformed_lines, 3)
        with self.assertRaisesRegex(ValueError, "exfiltration_threshold must be positive"):
            NetworkLogAnalyzer(exfiltration_threshold=0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(log_line(), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exfil-threshold", "0",
            ], capture_output=True, text=True, cwd=directory)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exfiltration_threshold must be positive", result.stdout)
        self.assertNotIn("Traceback", result.stderr)

    def test_status_family_counts_include_zero_families(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=101), log_line(status=201), log_line(status=302),
            log_line(status=404), log_line(status=503), log_line(status=500),
        ]))
        expected = {"1xx": 1, "2xx": 1, "3xx": 1, "4xx": 1, "5xx": 2}
        self.assertEqual(analyzer.generate_traffic_report()["status_family_distribution"], expected)
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            json_path = Path(directory) / "report.json"
            analyzer.export_report(html_path)
            analyzer.export_json(json_path)
            html = html_path.read_text(encoding="utf-8")
            data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertIn("Status Families", html)
        self.assertIn("<td>5xx</td><td>2</td>", html)
        self.assertEqual(data["summary"]["status_family_distribution"], expected)
        analyzer.load_log_text("")
        self.assertEqual(analyzer.generate_traffic_report()["status_family_distribution"],
                         dict.fromkeys(expected, 0))

    def test_overall_client_and_server_error_rates(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=200), log_line(status=302),
            log_line(status=404), log_line(status=429), log_line(status=503),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual((report["client_errors"], report["client_error_rate"]), (2, 0.4))
        self.assertEqual((report["server_errors"], report["server_error_rate"]), (1, 0.2))
        self.assertEqual(report["error_rate"], 0.6)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["server_errors"], 1)
        self.assertIn("4xx client errors: 2 (40.00%", analyzer.to_html())
        analyzer.load_log_text("")
        empty = analyzer.generate_traffic_report()
        self.assertEqual((empty["client_errors"], empty["client_error_rate"],
                          empty["server_errors"], empty["server_error_rate"]),
                         (0, 0.0, 0, 0.0))

    def test_combined_fields_accept_escaped_quotes_and_backslashes(self):
        referer = r'https://example.test/a\"b'
        agent = r'Agent\\Tool \"Quoted\"'
        line = f'192.0.2.1 - - [{STAMP}] "GET / HTTP/1.1" 200 123 "{referer}" "{agent}"'
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(line + "\n" + line[:-1])
        self.assertEqual(analyzer.generate_traffic_report()["total_requests"], 1)
        self.assertEqual(analyzer.malformed_lines, 1)
        self.assertEqual(analyzer.df.iloc[0]["referer"], 'https://example.test/a"b')
        self.assertEqual(analyzer.df.iloc[0]["user_agent"], 'Agent\\Tool "Quoted"')

    def test_empty_and_reused_analyzer(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("not a log")
        self.assertEqual(analyzer.generate_traffic_report()["malformed_lines"], 1)
        analyzer.load_log_text("")
        self.assertEqual(analyzer.generate_traffic_report()["total_requests"], 0)
        self.assertEqual(analyzer.generate_traffic_report()["malformed_lines"], 0)
        self.assertEqual(analyzer.detect_anomalies(), [])
        self.assertEqual(analyzer.create_visualizations(), {})
        self.assertEqual(analyzer.generate_traffic_report()["hourly_traffic"], [])
        self.assertIsNone(analyzer.generate_traffic_report()["peak_hour"])
        self.assertEqual(analyzer.generate_traffic_report()["daily_traffic"], [])
        self.assertIsNone(analyzer.generate_traffic_report()["peak_day"])
        self.assertEqual(analyzer.generate_traffic_report()["response_size_coverage"], 0.0)
        self.assertEqual(analyzer.generate_traffic_report()["malformed_rate"], 0.0)
        self.assertIsNone(analyzer.generate_traffic_report()["p50_response_bytes"])
        self.assertIsNone(analyzer.generate_traffic_report()["p95_response_bytes"])

    def test_unknown_response_size_is_distinct_from_known_zero(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(size="-"), log_line(size="0"), log_line(size="100"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(analyzer.df["size"].tolist(), [0, 0, 100])
        self.assertEqual(analyzer.df["size_known"].tolist(), [False, True, True])
        self.assertEqual(report["known_size_responses"], 2)
        self.assertEqual(report["unknown_size_responses"], 1)
        self.assertAlmostEqual(report["response_size_coverage"], 2 / 3)
        self.assertEqual(report["total_bytes"], 100)
        self.assertEqual(report["avg_bytes_per_request"], 50)
        self.assertEqual(report["avg_bytes_per_known_request"], 50)
        self.assertEqual(analyzer.filter_logs(size_known=True).df["size"].tolist(), [0, 100])
        self.assertEqual(analyzer.filter_logs(size_known=False).df["size_known"].tolist(), [False])
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            csv_path = Path(directory) / "rows.csv"
            analyzer.export_report(html_path)
            analyzer.export_csv(csv_path)
            html = html_path.read_text(encoding="utf-8")
            with csv_path.open(newline="", encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream))
        self.assertIn("Unknown-size responses: 1", html)
        self.assertEqual([row["size_known"] for row in rows], ["False", "True", "True"])

    def test_known_response_size_percentiles_use_nearest_rank(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join(
            [log_line(size="-")] + [log_line(size=str(size)) for size in range(20)]
        ))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["p50_response_bytes"], 9)
        self.assertEqual(report["p95_response_bytes"], 18)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["p95_response_bytes"], 18)
        self.assertEqual(analyzer.filter_logs(min_response_bytes=10)
                         .generate_traffic_report()["p50_response_bytes"], 14)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("Known response size P50 / P95: 9 B / 18 B",
                          path.read_text(encoding="utf-8"))

    def test_query_parameter_traffic_is_summarized_without_values(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/search?q=private-one"),
            log_line(url="/search?q=private-two"),
            log_line(url="/home"),
        ]))
        summary = analyzer.generate_traffic_report()
        self.assertEqual(summary["query_requests"], 2)
        self.assertAlmostEqual(summary["query_request_rate"], 2 / 3)
        self.assertEqual(summary["top_paths"]["/search"]["requests"], 2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("Requests with query parameters: 2 (66.67%)", html)
        analyzer.load_log_text("")
        self.assertEqual(analyzer.generate_traffic_report()["query_request_rate"], 0.0)

    def test_filter_requests_by_query_presence(self):
        lines = "\n".join([
            log_line(url="/search?q=one"),
            log_line(url="/home"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(has_query=True).generate_traffic_report()
                         ["total_requests"], 1)
        self.assertEqual(analyzer.filter_logs(has_query=False).generate_traffic_report()
                         ["top_urls"], {"/home": 1})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            base = [sys.executable, str(REPO_ROOT / "main.py"), str(path),
                    "--no-html", "--json", "-"]
            with_query = subprocess.run(base + ["--with-query"],
                                        capture_output=True, text=True, cwd=directory)
            without_query = subprocess.run(base + ["--without-query"],
                                           capture_output=True, text=True, cwd=directory)
            self.assertEqual(with_query.returncode, 0, with_query.stderr)
            self.assertEqual(without_query.returncode, 0, without_query.stderr)
            self.assertEqual(json.loads(with_query.stdout)["summary"]["query_requests"], 1)
            self.assertEqual(json.loads(without_query.stdout)["summary"]["query_requests"], 0)
            conflict = subprocess.run(base + ["--with-query", "--without-query"],
                                      capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(conflict.returncode, 0)

    def test_request_protocol_distribution_in_reports(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(),
            log_line().replace("HTTP/1.1", "HTTP/2"),
            log_line().replace("HTTP/1.1", "HTTP/2"),
        ]))
        expected = {"HTTP/2": 2, "HTTP/1.1": 1}
        self.assertEqual(analyzer.generate_traffic_report()["protocol_distribution"], expected)
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            analyzer.export_report(html_path)
            self.assertIn("<td>HTTP/2</td><td>2</td>", html_path.read_text(encoding="utf-8"))
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["protocol_distribution"], expected)
        analyzer.load_log_text("")
        self.assertEqual(analyzer.generate_traffic_report()["protocol_distribution"], {})

    def test_protocol_error_rates_show_request_denominators(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=200),
            log_line(status=500, size="-").replace("HTTP/1.1", "HTTP/2"),
            log_line(ip="198.51.100.2", status=200).replace("HTTP/1.1", "HTTP/2"),
            log_line(status=404).replace("HTTP/1.1", "HTTP/2"),
        ]))
        rates = analyzer.generate_traffic_report()["protocol_error_rates"]
        self.assertEqual(rates["HTTP/2"],
                         {"requests": 3, "errors": 2, "error_rate": 2 / 3,
                          "client_errors": 1, "server_errors": 1,
                          "auth_failures": 0, "rate_limited": 0, "redirects": 0,
                          "unique_ips": 2,
                          "response_bytes": 246, "known_size_responses": 2,
                          "size_coverage": 2 / 3})
        self.assertEqual(rates["HTTP/1.1"],
                         {"requests": 1, "errors": 0, "error_rate": 0.0,
                          "client_errors": 0, "server_errors": 0,
                          "auth_failures": 0, "rate_limited": 0, "redirects": 0,
                          "unique_ips": 1,
                          "response_bytes": 123, "known_size_responses": 1,
                          "size_coverage": 1.0})
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["protocol_error_rates"],
                         rates)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("<td>HTTP/2</td><td>3</td><td>2</td><td>2</td><td>1</td><td>1</td><td>0</td><td>0</td><td>0</td><td>66.67%</td><td>246 B</td><td>66.67%</td>",
                          path.read_text(encoding="utf-8"))

    def test_protocol_redirects_count_only_3xx(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=301),
            log_line(status=302).replace("HTTP/1.1", "HTTP/2"),
            log_line(status=404).replace("HTTP/1.1", "HTTP/2"),
        ]))
        protocols = analyzer.generate_traffic_report()["protocol_error_rates"]
        self.assertEqual(protocols["HTTP/1.1"]["redirects"], 1)
        self.assertEqual(protocols["HTTP/2"]["redirects"], 1)
        self.assertEqual(protocols["HTTP/2"]["errors"], 1)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["protocol_error_rates"], protocols)
        self.assertIn("<th>429</th><th>3xx</th>", analyzer.to_html())

    def test_protocol_rate_limited_counts_only_429(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=429),
            log_line(status=429).replace("HTTP/1.1", "HTTP/2"),
            log_line(status=404).replace("HTTP/1.1", "HTTP/2"),
        ]))
        protocols = analyzer.generate_traffic_report()["protocol_error_rates"]
        self.assertEqual(protocols["HTTP/1.1"]["rate_limited"], 1)
        self.assertEqual(protocols["HTTP/2"]["rate_limited"], 1)
        self.assertEqual(protocols["HTTP/2"]["client_errors"], 2)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["protocol_error_rates"], protocols)
        self.assertIn("<th>429</th>", analyzer.to_html())

    def test_protocol_auth_failures_count_only_401_and_403(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=401),
            log_line(status=403).replace("HTTP/1.1", "HTTP/2"),
            log_line(status=404).replace("HTTP/1.1", "HTTP/2"),
        ]))
        protocols = analyzer.generate_traffic_report()["protocol_error_rates"]
        self.assertEqual(protocols["HTTP/1.1"]["auth_failures"], 1)
        self.assertEqual(protocols["HTTP/2"]["auth_failures"], 1)
        self.assertEqual(protocols["HTTP/2"]["client_errors"], 2)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["protocol_error_rates"], protocols)
        self.assertIn("<th>401/403</th>", analyzer.to_html())

    def test_method_error_rates_show_request_denominators(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=200),
            log_line(ip="198.51.100.2", status=500),
            log_line(status=404).replace('"GET ', '"POST '),
        ]))
        expected = {
            "GET": {"requests": 2, "errors": 1, "error_rate": 0.5,
                    "client_errors": 0, "server_errors": 1, "auth_failures": 0,
                    "rate_limited": 0, "redirects": 0,
                    "unique_ips": 2,
                    "response_bytes": 246, "known_size_responses": 2,
                    "size_coverage": 1.0},
            "POST": {"requests": 1, "errors": 1, "error_rate": 1.0,
                     "client_errors": 1, "server_errors": 0, "auth_failures": 0,
                     "rate_limited": 0, "redirects": 0,
                     "unique_ips": 1,
                     "response_bytes": 123, "known_size_responses": 1,
                     "size_coverage": 1.0},
        }
        self.assertEqual(analyzer.generate_traffic_report()["method_error_rates"], expected)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("<td>GET</td><td>2</td><td>2</td><td>1</td><td>0</td><td>1</td><td>0</td><td>0</td><td>0</td><td>50.00%</td>",
                          path.read_text(encoding="utf-8"))

    def test_method_redirects_count_only_3xx(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=301),
            log_line(status=302).replace('"GET ', '"POST '),
            log_line(status=404).replace('"GET ', '"POST '),
        ]))
        methods = analyzer.generate_traffic_report()["method_error_rates"]
        self.assertEqual(methods["GET"]["redirects"], 1)
        self.assertEqual(methods["POST"]["redirects"], 1)
        self.assertEqual(methods["POST"]["errors"], 1)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["method_error_rates"], methods)
        self.assertIn("<th>429</th><th>3xx</th>", analyzer.to_html())

    def test_method_rate_limited_counts_only_429(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=429),
            log_line(status=429).replace('"GET ', '"POST '),
            log_line(status=404).replace('"GET ', '"POST '),
        ]))
        methods = analyzer.generate_traffic_report()["method_error_rates"]
        self.assertEqual(methods["GET"]["rate_limited"], 1)
        self.assertEqual(methods["POST"]["rate_limited"], 1)
        self.assertEqual(methods["POST"]["client_errors"], 2)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["method_error_rates"], methods)
        self.assertIn("<th>429</th>", analyzer.to_html())

    def test_method_auth_failures_count_only_401_and_403(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=401),
            log_line(status=403).replace('"GET ', '"POST '),
            log_line(status=404).replace('"GET ', '"POST '),
        ]))
        methods = analyzer.generate_traffic_report()["method_error_rates"]
        self.assertEqual(methods["GET"]["auth_failures"], 1)
        self.assertEqual(methods["POST"]["auth_failures"], 1)
        self.assertEqual(methods["POST"]["client_errors"], 2)
        self.assertIn("<th>401/403</th>", analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["method_error_rates"], methods)

    def test_method_summaries_track_bytes_and_size_coverage(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(size="100"),
            log_line(size="-"),
            log_line(size="200").replace('"GET ', '"POST '),
        ]))
        methods = analyzer.generate_traffic_report()["method_error_rates"]
        self.assertEqual(methods["GET"]["response_bytes"], 100)
        self.assertEqual(methods["GET"]["known_size_responses"], 1)
        self.assertEqual(methods["GET"]["size_coverage"], 0.5)
        self.assertEqual(methods["POST"]["response_bytes"], 200)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["method_error_rates"],
                         methods)

    def test_protocol_filter_is_exact_and_case_insensitive(self):
        lines = "\n".join([
            log_line(),
            log_line().replace("HTTP/1.1", "HTTP/2"),
            log_line().replace("HTTP/1.1", "HTTP/2"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(protocol="http/2").generate_traffic_report()
                         ["total_requests"], 2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--filter-protocol", "HTTP/2", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 2)

    def test_exclude_protocol_is_exact_and_case_insensitive(self):
        lines = "\n".join([
            log_line(status=200),
            log_line(status=404).replace("HTTP/1.1", "HTTP/2"),
            log_line(status=503).replace("HTTP/1.1", "HTTP/2"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(exclude_protocol="http/2")
                         .df["status"].tolist(), [200])
        self.assertEqual(analyzer.filter_logs(exclude_protocol="HTTP/2", status=404)
                         .generate_traffic_report()["total_requests"], 0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-protocol", "http/2", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["status_distribution"],
                             {"200": 1})

    def test_hourly_traffic_counts_requests_errors_and_bytes(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(size="100"),
            log_line(status=404, size="200"),
            log_line(status=500, size="300").replace("13:55:36", "14:00:00"),
        ]))
        expected = [
            {"hour_start_utc": "2000-10-10T20:00:00Z", "requests": 2,
             "unique_ips": 1, "unique_paths": 1, "bot_requests": 0,
             "bot_request_rate": 0.0,
             "errors": 1, "error_rate": 0.5, "bytes": 300,
             "rate_limited": 0, "redirects": 0, "client_errors": 1,
             "client_error_rate": 0.5,
             "server_errors": 0, "server_error_rate": 0.0,
             "auth_failures": 0},
            {"hour_start_utc": "2000-10-10T21:00:00Z", "requests": 1,
             "unique_ips": 1, "unique_paths": 1, "bot_requests": 0,
             "bot_request_rate": 0.0,
             "errors": 1, "error_rate": 1.0, "bytes": 300,
             "rate_limited": 0, "redirects": 0, "client_errors": 0,
             "client_error_rate": 0.0,
             "server_errors": 1, "server_error_rate": 1.0,
             "auth_failures": 0},
        ]
        self.assertEqual(analyzer.generate_traffic_report()["hourly_traffic"], expected)
        self.assertEqual(analyzer.generate_traffic_report()["peak_hour"], expected[0])
        fig = analyzer.create_visualizations()["error_rate_timeline"]
        self.assertEqual(list(fig.data[0].y), [0.5, 1.0])
        self.assertEqual([trace.name for trace in fig.data], ["All errors", "4xx", "5xx"])
        self.assertEqual(list(fig.data[1].y), [0.5, 0.0])
        self.assertEqual(list(fig.data[2].y), [0.0, 1.0])
        self.assertEqual(fig.layout.yaxis.tickformat, ".0%")
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            json_path = Path(directory) / "report.json"
            analyzer.export_report(html_path)
            analyzer.export_json(json_path)
            html = html_path.read_text(encoding="utf-8")
            data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertIn("Hourly Traffic (UTC)", html)
        self.assertIn("Busiest observed hour (UTC): 2000-10-10T20:00:00Z · 2 requests", html)
        self.assertIn("2000-10-10T21:00:00Z", html)
        self.assertIn("<td>50.00%</td><td>300 B</td>", html)
        self.assertEqual(data["summary"]["hourly_traffic"], expected)
        self.assertEqual(data["summary"]["peak_hour"], expected[0])

    def test_hourly_and_daily_traffic_separate_429_and_5xx(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=429),
            log_line(status=503),
            log_line(status=429).replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        hourly = analyzer.generate_traffic_report()["hourly_traffic"]
        daily = analyzer.generate_traffic_report()["daily_traffic"]
        self.assertEqual([(row["rate_limited"], row["server_errors"])
                          for row in hourly], [(1, 1), (1, 0)])
        self.assertEqual([(row["rate_limited"], row["server_errors"])
                          for row in daily], [(1, 1), (1, 0)])
        self.assertEqual([row["client_errors"] for row in hourly], [1, 1])
        self.assertEqual([row["client_errors"] for row in daily], [1, 1])
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["hourly_traffic"][0]["client_errors"], 1)
        self.assertIn("<th>4xx</th><th>5xx</th>", analyzer.to_html())

    def test_hourly_and_daily_traffic_count_redirects(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=301),
            log_line(status=302).replace("13:55:36", "14:55:36"),
            log_line(status=404).replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual([row["redirects"] for row in report["hourly_traffic"]], [1, 1, 0])
        self.assertEqual([row["redirects"] for row in report["daily_traffic"]], [2, 0])
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["peak_day"]["redirects"], 2)
        self.assertIn("<th>429</th><th>3xx</th><th>4xx</th>", analyzer.to_html())

    def test_hourly_and_daily_traffic_count_authentication_failures(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=401),
            log_line(status=403).replace("13:55:36", "14:55:36"),
            log_line(status=404).replace("13:55:36", "14:55:36"),
            log_line(status=401).replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual([row["auth_failures"] for row in report["hourly_traffic"]],
                         [1, 1, 1])
        self.assertEqual([row["auth_failures"] for row in report["daily_traffic"]],
                         [2, 1])
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["peak_day"]["auth_failures"], 2)
        self.assertIn("<th>401/403</th>", analyzer.to_html())

    def test_hourly_and_daily_traffic_count_distinct_clients(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1"),
            log_line(ip="192.0.2.1"),
            log_line(ip="198.51.100.2"),
            log_line(ip="192.0.2.1").replace("13:55:36", "14:55:36"),
            log_line(ip="203.0.113.3").replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual([row["unique_ips"] for row in report["hourly_traffic"]],
                         [2, 1, 1])
        self.assertEqual([row["unique_ips"] for row in report["daily_traffic"]],
                         [2, 1])
        traffic = analyzer.create_visualizations()["traffic_timeline"]
        self.assertEqual(list(traffic.data[1].y), [2, 1, 1])
        self.assertIn("Unique client IPs", analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["peak_hour"]["unique_ips"], 2)

    def test_hourly_and_daily_traffic_count_distinct_paths(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/api?token=one"),
            log_line(url="/api?token=two"),
            log_line(url="/other").replace("13:55:36", "14:55:36"),
            log_line(url="/api?token=three").replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual([row["unique_paths"] for row in report["hourly_traffic"]],
                         [1, 1, 1])
        self.assertEqual([row["unique_paths"] for row in report["daily_traffic"]],
                         [2, 1])
        self.assertNotIn("token=one", analyzer.to_json())
        self.assertIn("<th>Unique paths</th>", analyzer.to_html())

    def test_hourly_and_daily_traffic_count_likely_bots(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line().replace(AGENT, "ExampleBot/1.0"),
            log_line(),
            log_line().replace(AGENT, "ExampleCrawler/1.0").replace("13:55:36", "14:55:36"),
            log_line().replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual([row["bot_requests"] for row in report["hourly_traffic"]],
                         [1, 1, 0])
        self.assertEqual([row["bot_request_rate"] for row in report["hourly_traffic"]],
                         [0.5, 1.0, 0.0])
        self.assertEqual([row["bot_requests"] for row in report["daily_traffic"]],
                         [2, 0])
        self.assertEqual([row["bot_request_rate"] for row in report["daily_traffic"]],
                         [2 / 3, 0.0])
        traffic = analyzer.create_visualizations()["traffic_timeline"]
        self.assertEqual(list(traffic.data[2].y), [1, 1, 0])
        self.assertEqual(traffic.data[2].name, "Likely bot requests")
        self.assertIn("<th>Likely bot requests</th>", analyzer.to_html())
        self.assertIn("<th>Likely bot rate</th>", analyzer.to_html())
        self.assertIn("<td>66.67%</td>", analyzer.to_html())

    def test_hourly_and_daily_traffic_show_client_error_rates(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=404),
            log_line(status=429),
            log_line(status=503),
            log_line(status=200).replace("13:55:36", "14:55:36"),
            log_line(status=500).replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual([row["client_error_rate"] for row in report["hourly_traffic"]],
                         [2 / 3, 0.0, 0.0])
        self.assertEqual([row["client_error_rate"] for row in report["daily_traffic"]],
                         [0.5, 0.0])
        self.assertIn("<th>4xx rate</th>", analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["daily_traffic"][0]["client_error_rate"], 0.5)

    def test_hourly_and_daily_traffic_show_server_error_rates(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=500),
            log_line(status=503),
            log_line(status=404),
            log_line(status=200).replace("13:55:36", "14:55:36"),
            log_line(status=429).replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual([row["server_error_rate"] for row in report["hourly_traffic"]],
                         [2 / 3, 0.0, 0.0])
        self.assertEqual([row["server_error_rate"] for row in report["daily_traffic"]],
                         [0.5, 0.0])
        self.assertIn("<th>5xx rate</th>", analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["daily_traffic"][0]["server_error_rate"], 0.5)

    def test_peak_hour_tie_uses_earliest_observed_hour(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line().replace("13:55:36", "14:55:36"),
            log_line(),
        ]))
        self.assertEqual(analyzer.generate_traffic_report()["peak_hour"]["hour_start_utc"],
                         "2000-10-10T20:00:00Z")

    def test_peak_error_hour_and_day_use_earliest_ties(self):
        analyzer = NetworkLogAnalyzer()
        lines = [
            log_line(status=500),
            log_line(status=404).replace("13:55:36", "13:56:36"),
            log_line(status=503).replace("13:55:36", "14:55:36"),
            log_line(status=429).replace("13:55:36", "14:56:36"),
        ]
        analyzer.load_log_text("\n".join(
            lines + [line.replace("10/Oct/2000", "11/Oct/2000") for line in lines]
            + [log_line().replace("10/Oct/2000", "12/Oct/2000")]
        ))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["peak_error_hour"]["hour_start_utc"],
                         "2000-10-10T20:00:00Z")
        self.assertEqual(report["peak_error_hour"]["errors"], 2)
        self.assertEqual(report["peak_error_day"]["date_utc"], "2000-10-10")
        self.assertEqual(report["peak_error_day"]["errors"], 4)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["peak_error_day"]["date_utc"], "2000-10-10")
        self.assertIn("Peak error day (UTC): 2000-10-10 · 4 errors", analyzer.to_html())
        analyzer.load_log_text(log_line())
        self.assertIsNone(analyzer.generate_traffic_report()["peak_error_hour"])
        self.assertIsNone(analyzer.generate_traffic_report()["peak_error_day"])

    def test_peak_response_byte_hour_and_day_use_earliest_ties(self):
        analyzer = NetworkLogAnalyzer()
        lines = [
            log_line(size="1000"),
            log_line(size="1000").replace("13:55:36", "14:55:36"),
        ]
        analyzer.load_log_text("\n".join(
            lines + [line.replace("10/Oct/2000", "11/Oct/2000") for line in lines]
        ))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["peak_bandwidth_hour"]["hour_start_utc"],
                         "2000-10-10T20:00:00Z")
        self.assertEqual(report["peak_bandwidth_hour"]["bytes"], 1000)
        self.assertEqual(report["peak_bandwidth_day"]["date_utc"], "2000-10-10")
        self.assertEqual(report["peak_bandwidth_day"]["bytes"], 2000)
        self.assertIn("Peak response bytes day (UTC): 2000-10-10 · 1.95 KiB",
                      analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["peak_bandwidth_day"]["bytes"], 2000)
        analyzer.load_log_text("\n".join([log_line(size="-"), log_line(size="0")]))
        self.assertIsNone(analyzer.generate_traffic_report()["peak_bandwidth_hour"])
        self.assertIsNone(analyzer.generate_traffic_report()["peak_bandwidth_day"])

    def test_daily_traffic_summarizes_observed_utc_dates(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(size="100"),
            log_line(status=404, size="200").replace("13:55:36", "13:56:36"),
            log_line(status=500, size="300").replace("10/Oct/2000", "11/Oct/2000"),
        ]))
        expected = [
            {"date_utc": "2000-10-10", "requests": 2, "unique_ips": 1,
             "unique_paths": 1, "bot_requests": 0, "bot_request_rate": 0.0,
             "errors": 1,
             "error_rate": 0.5, "bytes": 300,
             "rate_limited": 0, "redirects": 0, "client_errors": 1,
             "client_error_rate": 0.5,
             "server_errors": 0, "server_error_rate": 0.0,
             "auth_failures": 0},
            {"date_utc": "2000-10-11", "requests": 1, "unique_ips": 1,
             "unique_paths": 1, "bot_requests": 0, "bot_request_rate": 0.0,
             "errors": 1,
             "error_rate": 1.0, "bytes": 300,
             "rate_limited": 0, "redirects": 0, "client_errors": 0,
             "client_error_rate": 0.0,
             "server_errors": 1, "server_error_rate": 1.0,
             "auth_failures": 0},
        ]
        self.assertEqual(analyzer.generate_traffic_report()["daily_traffic"], expected)
        self.assertEqual(analyzer.generate_traffic_report()["peak_day"], expected[0])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("Busiest observed day (UTC): 2000-10-10 · 2 requests",
                          path.read_text(encoding="utf-8"))

    def test_encoded_attacks_and_frequency(self):
        analyzer = NetworkLogAnalyzer(high_frequency_threshold=2)
        analyzer.load_log_text("\n".join([
            log_line(url="/file?path=%252e%252e%252fetc/passwd", status=403),
            log_line(url="/search?q=%3Cscript%3E", status=403),
            log_line(url="/search?q=UNION%20SELECT%20password", status=403),
        ]))
        types = {item["type"] for item in analyzer.detect_anomalies()}
        self.assertTrue({
            "High Frequency IP", "High Error Rate", "Directory traversal",
            "Cross-site scripting", "SQL injection",
        }.issubset(types))

    def test_high_frequency_finding_includes_utc_span(self):
        analyzer = NetworkLogAnalyzer(high_frequency_threshold=2)
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.9").replace("13:55:36", "14:55:36"),
            log_line(ip="192.0.2.9"),
            log_line(ip="198.51.100.2"),
        ]))
        finding = next(item for item in analyzer.detect_anomalies()
                       if item["type"] == "High Frequency IP")
        self.assertEqual(finding["ip"], "192.0.2.9")
        self.assertEqual(finding["start_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(finding["end_utc"], "2000-10-10T21:55:36Z")

    def test_request_burst_uses_rolling_window_and_cli_settings(self):
        lines = "\n".join([
            log_line(ip="192.0.2.1"),
            log_line(ip="192.0.2.1").replace("13:55:36", "13:56:00"),
            log_line(ip="192.0.2.1").replace("13:55:36", "13:56:36"),
            log_line(ip="192.0.2.1").replace("13:55:36", "14:55:36"),
            log_line(ip="198.51.100.2"),
            log_line(ip="198.51.100.2").replace("13:55:36", "13:56:00"),
        ])
        analyzer = NetworkLogAnalyzer(burst_threshold=3, burst_window_seconds=60)
        analyzer.load_log_text(lines)
        bursts = [item for item in analyzer.detect_anomalies()
                  if item["type"] == "Request Burst IP"]
        self.assertEqual(len(bursts), 1)
        self.assertEqual(bursts[0]["ip"], "192.0.2.1")
        self.assertEqual(bursts[0]["count"], 3)
        self.assertEqual(bursts[0]["start_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(bursts[0]["end_utc"], "2000-10-10T20:56:36Z")
        self.assertEqual(len([item for item in analyzer.filter_logs(ip="192.0.2.1").detect_anomalies()
                              if item["type"] == "Request Burst IP"]), 1)
        with self.assertRaisesRegex(ValueError, "burst threshold and window must be positive"):
            NetworkLogAnalyzer(burst_window_seconds=0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            json_path = Path(directory) / "report.json"
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path), "--no-html",
                "--burst-threshold", "3", "--burst-window", "60", "--json", str(json_path),
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(data["metadata"]["burst_threshold"], 3)
        self.assertEqual(len([item for item in data["anomalies"]
                              if item["type"] == "Request Burst IP"]), 1)

    def test_404_burst_uses_rolling_window_and_counts_distinct_paths(self):
        lines = "\n".join([
            log_line(ip="192.0.2.1", url="/a?x=one", status=404),
            log_line(ip="192.0.2.1", url="/a?x=two", status=404)
                .replace("13:55:36", "13:56:00"),
            log_line(ip="192.0.2.1", url="/b", status=404)
                .replace("13:55:36", "13:56:36"),
            log_line(ip="192.0.2.1", url="/c", status=404)
                .replace("13:55:36", "14:55:36"),
            log_line(ip="192.0.2.1", url="/ok", status=200),
            log_line(ip="198.51.100.2", url="/a", status=404),
        ])
        analyzer = NetworkLogAnalyzer(not_found_threshold=3, not_found_window_seconds=60)
        analyzer.load_log_text(lines)
        findings = [item for item in analyzer.detect_anomalies()
                    if item["type"] == "404 Burst IP"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["ip"], "192.0.2.1")
        self.assertEqual(findings[0]["count"], 3)
        self.assertEqual(findings[0]["unique_paths"], 2)
        self.assertEqual(findings[0]["start_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(findings[0]["end_utc"], "2000-10-10T20:56:36Z")
        filtered = analyzer.filter_logs(ip="192.0.2.1")
        self.assertEqual(filtered.not_found_threshold, 3)
        with self.assertRaisesRegex(ValueError, "404 burst threshold and window"):
            NetworkLogAnalyzer(not_found_window_seconds=0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--not-found-threshold", "3", "--not-found-window", "60",
                "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["metadata"]["not_found_threshold"], 3)
            self.assertEqual(payload["metadata"]["not_found_window_seconds"], 60)
            self.assertEqual(len([item for item in payload["anomalies"]
                                  if item["type"] == "404 Burst IP"]), 1)

    def test_redirect_paths_group_queries_and_count_clients(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", url="/login?token=one", status=301),
            log_line(ip="198.51.100.2", url="/login?token=two", status=302),
            log_line(ip="192.0.2.1", url="/other", status=307),
        ]))
        paths = analyzer.generate_traffic_report()["top_redirect_paths"]
        self.assertEqual(paths["/login"], {"requests": 2, "unique_ips": 2})
        self.assertNotIn("token=one", analyzer.to_json())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("Top 3xx Paths", html)
        self.assertNotIn("token=one", html)

    def test_rate_limited_paths_group_queries_and_count_clients(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", url="/api?token=one", status=429),
            log_line(ip="198.51.100.2", url="/api?token=two", status=429),
            log_line(ip="192.0.2.1", url="/other", status=429),
        ]))
        paths = analyzer.generate_traffic_report()["top_rate_limited_paths"]
        self.assertEqual(paths["/api"], {"requests": 2, "unique_ips": 2})
        self.assertNotIn("token=one", analyzer.to_json())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("Top 429 Paths", html)
        self.assertNotIn("token=one", html)

    def test_429_burst_uses_rolling_window_and_counts_distinct_paths(self):
        lines = "\n".join([
            log_line(ip="192.0.2.1", url="/api?x=one", status=429),
            log_line(ip="192.0.2.1", url="/api?x=two", status=429)
                .replace("13:55:36", "13:56:00"),
            log_line(ip="192.0.2.1", url="/other", status=429)
                .replace("13:55:36", "13:56:36"),
            log_line(ip="192.0.2.1", url="/late", status=429)
                .replace("13:55:36", "14:55:36"),
            log_line(ip="198.51.100.2", status=429),
        ])
        analyzer = NetworkLogAnalyzer(rate_limit_threshold=3,
                                      rate_limit_window_seconds=60)
        analyzer.load_log_text(lines)
        findings = [item for item in analyzer.detect_anomalies()
                    if item["type"] == "429 Burst IP"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["ip"], "192.0.2.1")
        self.assertEqual(findings[0]["count"], 3)
        self.assertEqual(findings[0]["unique_paths"], 2)
        self.assertEqual(findings[0]["start_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(findings[0]["end_utc"], "2000-10-10T20:56:36Z")
        self.assertEqual(analyzer.filter_logs(ip="192.0.2.1").rate_limit_threshold, 3)
        with self.assertRaisesRegex(ValueError, "429 burst threshold and window"):
            NetworkLogAnalyzer(rate_limit_window_seconds=0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--rate-limit-threshold", "3", "--rate-limit-window", "60",
                "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["metadata"]["rate_limit_threshold"], 3)
            self.assertEqual(payload["metadata"]["rate_limit_window_seconds"], 60)
            self.assertEqual(len([item for item in payload["anomalies"]
                                  if item["type"] == "429 Burst IP"]), 1)

    def test_5xx_burst_uses_rolling_window_and_counts_distinct_paths(self):
        lines = "\n".join([
            log_line(ip="192.0.2.1", url="/api?x=one", status=500),
            log_line(ip="192.0.2.1", url="/api?x=two", status=503)
                .replace("13:55:36", "13:56:00"),
            log_line(ip="192.0.2.1", url="/other", status=502)
                .replace("13:55:36", "13:56:36"),
            log_line(ip="192.0.2.1", url="/late", status=500)
                .replace("13:55:36", "14:55:36"),
            log_line(ip="192.0.2.1", url="/missing", status=404),
            log_line(ip="198.51.100.2", url="/api", status=500),
        ])
        analyzer = NetworkLogAnalyzer(server_error_threshold=3,
                                      server_error_window_seconds=60)
        analyzer.load_log_text(lines)
        findings = [item for item in analyzer.detect_anomalies()
                    if item["type"] == "5xx Burst IP"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["ip"], "192.0.2.1")
        self.assertEqual(findings[0]["count"], 3)
        self.assertEqual(findings[0]["unique_paths"], 2)
        self.assertEqual(findings[0]["start_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(findings[0]["end_utc"], "2000-10-10T20:56:36Z")
        self.assertEqual(analyzer.filter_logs(ip="192.0.2.1").server_error_threshold, 3)
        with self.assertRaisesRegex(ValueError, "5xx burst threshold and window"):
            NetworkLogAnalyzer(server_error_window_seconds=0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--server-error-threshold", "3", "--server-error-window", "60",
                "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["metadata"]["server_error_threshold"], 3)
            self.assertEqual(payload["metadata"]["server_error_window_seconds"], 60)
            self.assertEqual(len([item for item in payload["anomalies"]
                                  if item["type"] == "5xx Burst IP"]), 1)

    def test_high_error_rate_ip_requires_enough_requests(self):
        lines = "\n".join([
            *[log_line(ip="192.0.2.1", status=500) for _ in range(3)],
            log_line(ip="192.0.2.1", status=200),
            log_line(ip="198.51.100.2", status=500),
        ])
        analyzer = NetworkLogAnalyzer(ip_error_rate_threshold=0.5,
                                      ip_error_min_requests=4)
        analyzer.load_log_text(lines)
        findings = [item for item in analyzer.detect_anomalies()
                    if item["type"] == "High Error Rate IP"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["ip"], "192.0.2.1")
        self.assertEqual(findings[0]["requests"], 4)
        self.assertEqual(findings[0]["errors"], 3)
        self.assertEqual(findings[0]["error_rate"], 0.75)
        self.assertEqual(findings[0]["start_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(analyzer.filter_logs(ip="192.0.2.1").ip_error_min_requests, 4)
        with self.assertRaisesRegex(ValueError, "ip_error_rate_threshold"):
            NetworkLogAnalyzer(ip_error_rate_threshold=1.5)
        with self.assertRaisesRegex(ValueError, "ip_error_min_requests"):
            NetworkLogAnalyzer(ip_error_min_requests=0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--ip-error-rate-threshold", "0.5", "--ip-error-min-requests", "4",
                "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["metadata"]["ip_error_min_requests"], 4)
            self.assertEqual(len([item for item in payload["anomalies"]
                                  if item["type"] == "High Error Rate IP"]), 1)

    def test_html_report_can_render_without_writing_a_file(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(log_line(url="/api?token=secret"))
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "report.html"
            rendered = analyzer.to_html()
            self.assertFalse(target.exists())
            analyzer.export_report(target)
            self.assertEqual(target.read_text(encoding="utf-8"), rendered)
        self.assertIn("<h1>Network Log Analysis</h1>", rendered)
        self.assertNotIn("token=secret", rendered)

    def test_report_escapes_log_values(self):
        analyzer = NetworkLogAnalyzer(high_frequency_threshold=1)
        analyzer.load_log_text(log_line(ip="<script>alert(1)</script>"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            NetworkLogAnalyzer().load_log_file("missing-access.log")

    def test_gzip_log_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log.gz"
            with gzip.open(path, "wt", encoding="utf-8") as stream:
                stream.write(log_line() + "\nmalformed\n")
            analyzer = NetworkLogAnalyzer(path)
            analyzer.load_log_file()
            report = analyzer.generate_traffic_report()
        self.assertEqual(report["total_requests"], 1)
        self.assertEqual(report["malformed_lines"], 1)
        self.assertEqual(report["total_bytes"], 123)

    def test_utf8_bom_does_not_spoil_first_request(self):
        with tempfile.TemporaryDirectory() as directory:
            plain = Path(directory) / "access.log"
            compressed = Path(directory) / "access.log.gz"
            plain.write_text("\ufeff" + log_line(), encoding="utf-8")
            with gzip.open(compressed, "wt", encoding="utf-8") as stream:
                stream.write("\ufeff" + log_line())
            analyzer = NetworkLogAnalyzer()
            analyzer.load_log_files([plain, compressed])
            self.assertEqual(analyzer.generate_traffic_report()["total_requests"], 2)
            self.assertEqual(analyzer.malformed_lines, 0)
            analyzer.load_log_stream(["\ufeff" + log_line()])
            self.assertEqual(analyzer.generate_traffic_report()["total_requests"], 1)

    def test_invalid_utf8_lines_are_skipped_in_plain_and_gzip_logs(self):
        raw = (log_line(url="/bad").encode("utf-8").replace(b"/bad", b"/bad\xff")
               + b"\n" + log_line(url="/good").encode("utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            plain = Path(directory) / "access.log"
            compressed = Path(directory) / "access.log.gz"
            plain.write_bytes(raw)
            with gzip.open(compressed, "wb") as stream:
                stream.write(raw)
            analyzer = NetworkLogAnalyzer()
            analyzer.load_log_files([plain, compressed])
            report = analyzer.generate_traffic_report()
        self.assertEqual(report["total_requests"], 2)
        self.assertEqual(report["top_urls"], {"/good": 2})
        self.assertEqual(report["malformed_lines"], 2)
        self.assertEqual(report["malformed_reason_distribution"], {"Invalid UTF-8": 2})
        self.assertEqual([item["line_number"] for item in report["malformed_samples"]],
                         [1, 1])

    def test_bz2_and_xz_log_files(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for suffix, module, status in [("bz2", bz2, 200), ("xz", lzma, 503)]:
                path = Path(directory) / f"access.log.{suffix}"
                with module.open(path, "wt", encoding="utf-8") as stream:
                    stream.write(log_line(status=status) + "\n")
                paths.append(path)
            analyzer = NetworkLogAnalyzer()
            analyzer.load_log_files(paths)
            self.assertEqual(analyzer.generate_traffic_report()["status_distribution"],
                             {200: 1, 503: 1})
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), *(str(path) for path in paths),
                "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 2)

    def test_api_deduplicates_repeated_file_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(log_line() + "\nbad line\n", encoding="utf-8")
            analyzer = NetworkLogAnalyzer()
            analyzer.load_log_files([path, path, path])
            report = analyzer.generate_traffic_report()
            self.assertEqual(report["total_requests"], 1)
            self.assertEqual(report["malformed_lines"], 1)
            self.assertEqual(report["malformed_rate"], 0.5)
            self.assertEqual(analyzer.source_files, [str(path)])

    def test_api_and_cli_deduplicate_hardlinked_log_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / "access.log"
            alias = root / "access-copy.log"
            original.write_text(log_line() + "\nbad line\n", encoding="utf-8")
            os.link(original, alias)
            analyzer = NetworkLogAnalyzer()
            analyzer.load_log_files([alias, original])
            self.assertEqual(analyzer.generate_traffic_report()["total_requests"], 1)
            self.assertEqual(analyzer.malformed_lines, 1)
            self.assertEqual(analyzer.source_files, [str(alias)])

            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(alias), str(original),
                "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            report = json.loads(result.stdout)
            self.assertEqual(report["summary"]["total_requests"], 1)
            self.assertEqual(report["metadata"]["source_files"], [str(alias)])

    def test_combined_plain_and_gzip_files_with_source_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            plain = Path(directory) / "access.log"
            compressed = Path(directory) / "access.log.1.gz"
            plain.write_text(log_line(ip="192.0.2.1") + "\nbad\n", encoding="utf-8")
            with gzip.open(compressed, "wt", encoding="utf-8") as stream:
                stream.write(log_line(ip="192.0.2.2", status=500, size="456")
                             .replace("13:55:36", "14:55:36") + "\n")
            analyzer = NetworkLogAnalyzer()
            analyzer.load_log_files([plain, compressed])
            report = analyzer.generate_traffic_report()
            self.assertEqual(report["total_requests"], 2)
            self.assertEqual(report["malformed_lines"], 1)
            self.assertAlmostEqual(report["malformed_rate"], 1 / 3)
            self.assertEqual(report["malformed_samples"], [
                {"source_file": str(plain), "line_number": 2, "reason": "Invalid log format"},
            ])
            self.assertEqual(report["total_bytes"], 579)
            self.assertEqual(report["source_summaries"], [
                {"source_file": str(plain), "valid_requests": 1, "malformed_lines": 1,
                 "unique_ips": 1, "unique_paths": 1, "bot_requests": 0,
                 "bot_request_rate": 0.0,
                 "malformed_rate": 0.5, "total_bytes": 123,
                 "byte_share": 123 / 579, "errors": 0, "error_share": 0.0,
                 "client_errors": 0, "server_errors": 0, "auth_failures": 0,
                 "rate_limited": 0,
                 "redirects": 0,
                 "error_rate": 0.0,
                 "known_size_responses": 1, "unknown_size_responses": 0,
                 "response_size_coverage": 1.0,
                 "first_request_utc": "2000-10-10T20:55:36Z",
                 "last_request_utc": "2000-10-10T20:55:36Z",
                 "first_error_utc": None, "last_error_utc": None},
                {"source_file": str(compressed), "valid_requests": 1, "malformed_lines": 0,
                 "unique_ips": 1, "unique_paths": 1, "bot_requests": 0,
                 "bot_request_rate": 0.0,
                 "malformed_rate": 0.0, "total_bytes": 456,
                 "byte_share": 456 / 579, "errors": 1, "error_share": 1.0,
                 "client_errors": 0, "server_errors": 1, "auth_failures": 0,
                 "rate_limited": 0,
                 "redirects": 0,
                 "error_rate": 1.0,
                 "known_size_responses": 1, "unknown_size_responses": 0,
                 "response_size_coverage": 1.0,
                 "first_request_utc": "2000-10-10T21:55:36Z",
                 "last_request_utc": "2000-10-10T21:55:36Z",
                 "first_error_utc": "2000-10-10T21:55:36Z",
                 "last_error_utc": "2000-10-10T21:55:36Z"},
            ])
            self.assertEqual(analyzer.df["line_number"].tolist(), [1, 1])
            self.assertEqual(analyzer.df["source_file"].tolist(), [str(plain), str(compressed)])
            filtered = analyzer.filter_logs(ip="192.0.2.2")
            self.assertEqual(filtered.source_files, [str(plain), str(compressed)])

            json_path = Path(directory) / "report.json"
            csv_path = Path(directory) / "rows.csv"
            html_path = Path(directory) / "report.html"
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(plain), str(compressed),
                "--json", str(json_path), "--csv", str(csv_path), "--output", str(html_path),
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertEqual(json.loads(json_path.read_text(encoding="utf-8"))["metadata"]["source_files"],
                             [str(plain), str(compressed)])
            self.assertIn("source_file", csv_path.read_text(encoding="utf-8"))
            self.assertTrue(html_path.exists())
            html = html_path.read_text(encoding="utf-8")
            self.assertIn("Input Sources", html)
            self.assertIn("100.00%", html)

    def test_malformed_locations_are_bounded_without_raw_content(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join(f"bad-secret-{index}" for index in range(25)))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["malformed_lines"], 25)
        self.assertEqual(len(report["malformed_samples"]), 20)
        self.assertEqual(report["malformed_samples"][-1]["line_number"], 20)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("Malformed Line Locations", html)
        self.assertNotIn("bad-secret", html)

    def test_malformed_reason_counts_include_lines_beyond_samples(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join(["bad"] * 25)),
            ("second.log", "\n".join([
                log_line().replace(STAMP, "invalid"),
                log_line(status=600),
            ])),
        ])
        expected = {"Invalid log format": 25, "Invalid timestamp": 1,
                    "Invalid HTTP status": 1}
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["malformed_reason_distribution"], expected)
        self.assertEqual(report["source_malformed_reason_distribution"], {
            "first.log": {"Invalid log format": 25},
            "second.log": {"Invalid timestamp": 1, "Invalid HTTP status": 1},
        })
        self.assertEqual(report["malformed_lines"], 27)
        self.assertEqual(len(report["malformed_samples"]), 20)
        self.assertEqual(analyzer.filter_logs(status=200).generate_traffic_report()
                         ["malformed_reason_distribution"], {})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("<td>Invalid log format</td><td>25</td>",
                          path.read_text(encoding="utf-8"))
            self.assertIn("<td>first.log</td><td>Invalid log format</td><td>25</td>",
                          path.read_text(encoding="utf-8"))

    def test_oversized_response_sizes_are_malformed_without_stopping_analysis(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/too-large", size=str(1 << 63)),
            log_line(url="/enormous", size="9" * 5000),
            log_line(url="/valid", size="100"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["total_requests"], 1)
        self.assertEqual(report["top_urls"], {"/valid": 1})
        self.assertEqual(report["total_bytes"], 100)
        self.assertEqual(report["malformed_reason_distribution"],
                         {"Invalid response size": 2})
        self.assertEqual([item["line_number"] for item in report["malformed_samples"]],
                         [1, 2])

    def test_combined_in_memory_sources_preserve_names(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", log_line() + "\nbad"),
            ("second.log", log_line(ip="198.51.100.2")),
        ])

        self.assertEqual(analyzer.source_files, ["first.log", "second.log"])
        self.assertEqual(analyzer.df["source_file"].tolist(), ["first.log", "second.log"])
        self.assertEqual(analyzer.df["line_number"].tolist(), [1, 1])
        self.assertEqual(analyzer.malformed_lines, 1)
        filtered = analyzer.filter_logs(ip="198.51.100.2")
        self.assertEqual(filtered.generate_traffic_report()["source_summaries"], [
            {"source_file": "first.log", "valid_requests": 0, "malformed_lines": 0,
             "unique_ips": 0, "unique_paths": 0, "bot_requests": 0,
             "bot_request_rate": 0.0,
             "malformed_rate": 0.0, "total_bytes": 0,
             "byte_share": 0.0, "errors": 0, "error_share": 0.0,
             "client_errors": 0, "server_errors": 0, "auth_failures": 0,
             "rate_limited": 0,
             "redirects": 0,
             "error_rate": 0.0,
             "known_size_responses": 0, "unknown_size_responses": 0,
             "response_size_coverage": 0.0,
             "first_request_utc": None, "last_request_utc": None,
             "first_error_utc": None, "last_error_utc": None},
            {"source_file": "second.log", "valid_requests": 1, "malformed_lines": 0,
             "unique_ips": 1, "unique_paths": 1, "bot_requests": 0,
             "bot_request_rate": 0.0,
             "malformed_rate": 0.0, "total_bytes": 123,
             "byte_share": 1.0, "errors": 0, "error_share": 0.0,
             "client_errors": 0, "server_errors": 0, "auth_failures": 0,
             "rate_limited": 0,
             "redirects": 0,
             "error_rate": 0.0,
             "known_size_responses": 1, "unknown_size_responses": 0,
             "response_size_coverage": 1.0,
             "first_request_utc": "2000-10-10T20:55:36Z",
             "last_request_utc": "2000-10-10T20:55:36Z",
             "first_error_utc": None, "last_error_utc": None},
        ])

    def test_source_error_times_exclude_successful_requests(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("errors.log", "\n".join([
                log_line(status=200).replace("13:55:36", "12:55:36"),
                log_line(status=404),
                log_line(status=503).replace("13:55:36", "14:55:36"),
                log_line(status=200).replace("13:55:36", "15:55:36"),
            ])),
            ("success.log", log_line(status=200)),
        ])
        sources = analyzer.generate_traffic_report()["source_summaries"]
        self.assertEqual(sources[0]["first_error_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(sources[0]["last_error_utc"], "2000-10-10T21:55:36Z")
        self.assertIsNone(sources[1]["first_error_utc"])
        self.assertIsNone(sources[1]["last_error_utc"])
        html = analyzer.to_html()
        self.assertIn("First error UTC</th><th>Last error UTC", html)
        self.assertIn("N/A", html)

    def test_source_summaries_count_authentication_failures(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(status=401), log_line(status=403), log_line(status=404),
            ])),
            ("second.log", log_line(status=401)),
            ("empty.log", "bad line"),
        ])
        sources = analyzer.generate_traffic_report()["source_summaries"]
        self.assertEqual([source["auth_failures"] for source in sources], [2, 1, 0])
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["source_summaries"][0]["auth_failures"], 2)
        self.assertIn("<th>401/403</th>", analyzer.to_html())

    def test_source_summaries_count_distinct_paths_without_queries(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(url="/api?token=one"),
                log_line(url="/api?token=two"),
                log_line(url="/other"),
            ])),
            ("second.log", log_line(url="/api?token=three")),
            ("empty.log", "bad line"),
        ])
        summaries = analyzer.generate_traffic_report()["source_summaries"]
        self.assertEqual([row["unique_paths"] for row in summaries], [2, 1, 0])
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["source_summaries"][0]["unique_paths"], 2)
        self.assertNotIn("token=one", analyzer.to_html())

    def test_status_code_distribution_by_input_source(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([log_line(status=200), log_line(status=404)])),
            ("second.log", log_line(status=503)),
        ])
        expected = {"first.log": {200: 1, 404: 1}, "second.log": {503: 1}}
        self.assertEqual(analyzer.generate_traffic_report()
                         ["source_status_distributions"], expected)
        filtered = analyzer.filter_logs(source_file="first.log")
        self.assertEqual(filtered.generate_traffic_report()
                         ["source_status_distributions"],
                         {"first.log": {200: 1, 404: 1}, "second.log": {}})
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["source_status_distributions"],
                         {"first.log": {"200": 1, "404": 1},
                          "second.log": {"503": 1}})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("Status Codes by Source", html)
        self.assertIn("<td>first.log</td><td>404</td><td>1</td>", html)

    def test_protocol_distribution_by_input_source(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(), log_line().replace("HTTP/1.1", "HTTP/2"),
            ])),
            ("second.log", log_line().replace("HTTP/1.1", "HTTP/2")),
            ("empty.log", "bad line"),
        ])
        expected = {"first.log": {"HTTP/1.1": 1, "HTTP/2": 1},
                    "second.log": {"HTTP/2": 1}, "empty.log": {}}
        self.assertEqual(analyzer.generate_traffic_report()
                         ["source_protocol_distributions"], expected)
        self.assertEqual(analyzer.filter_logs(source_file="first.log")
                         .generate_traffic_report()["source_protocol_distributions"],
                         {"first.log": expected["first.log"],
                          "second.log": {}, "empty.log": {}})
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["source_protocol_distributions"], expected)
        self.assertIn("<td>first.log</td><td>HTTP/2</td><td>1</td>",
                      analyzer.to_html())

    def test_method_distribution_by_input_source(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([
                log_line(), log_line().replace('"GET ', '"POST '),
            ])),
            ("second.log", log_line().replace('"GET ', '"POST ')),
            ("empty.log", "bad line"),
        ])
        expected = {"first.log": {"GET": 1, "POST": 1},
                    "second.log": {"POST": 1}, "empty.log": {}}
        self.assertEqual(analyzer.generate_traffic_report()["source_method_distributions"],
                         expected)
        self.assertEqual(analyzer.filter_logs(source_file="first.log")
                         .generate_traffic_report()["source_method_distributions"],
                         {"first.log": expected["first.log"],
                          "second.log": {}, "empty.log": {}})
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["source_method_distributions"], expected)
        self.assertIn("<td>first.log</td><td>POST</td><td>1</td>", analyzer.to_html())

    def test_source_summaries_count_redirect_responses(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([log_line(status=301), log_line(status=302),
                                       log_line(status=200)])),
            ("second.log", log_line(status=503)),
        ])
        sources = analyzer.generate_traffic_report()["source_summaries"]
        self.assertEqual([item["redirects"] for item in sources], [2, 0])
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["source_summaries"],
                         sources)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("<th>3xx</th>", path.read_text(encoding="utf-8"))

    def test_source_summaries_count_rate_limited_requests(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([log_line(status=429), log_line(status=429),
                                       log_line(status=200)])),
            ("second.log", log_line(status=503)),
        ])
        sources = analyzer.generate_traffic_report()["source_summaries"]
        self.assertEqual([item["rate_limited"] for item in sources], [2, 0])
        self.assertEqual([item["client_errors"] for item in sources], [2, 0])
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["source_summaries"], sources)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("<th>429</th>", path.read_text(encoding="utf-8"))

    def test_source_summaries_count_distinct_clients_and_bots(self):
        bot = log_line(ip="192.0.2.1").replace(AGENT, "ExampleBot/1.0")
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([bot, bot, log_line(ip="198.51.100.2")])),
            ("second.log", log_line(ip="192.0.2.1")),
        ])
        sources = analyzer.generate_traffic_report()["source_summaries"]
        self.assertEqual([(item["unique_ips"], item["bot_requests"])
                          for item in sources], [(2, 2), (1, 0)])
        self.assertEqual([item["bot_request_rate"] for item in sources], [2 / 3, 0.0])
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["source_summaries"], sources)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("Unique client IPs", html)
        self.assertIn("Likely bot requests", html)
        self.assertIn("Likely bot rate", html)
        self.assertIn("66.67%", html)

    def test_source_summaries_show_share_of_measured_bytes(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", log_line(size="3000")),
            ("second.log", log_line(size="1000")),
            ("unknown.log", log_line(size="-")),
        ])
        self.assertEqual([item["byte_share"] for item in
                          analyzer.generate_traffic_report()["source_summaries"]],
                         [0.75, 0.25, 0.0])
        self.assertIn("<th>Share of measured bytes</th>", analyzer.to_html())
        analyzer.load_log_texts([("unknown.log", log_line(size="-"))])
        self.assertEqual(analyzer.generate_traffic_report()["source_summaries"][0]
                         ["byte_share"], 0.0)

    def test_source_summaries_show_share_of_all_errors(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([log_line(status=500), log_line(status=404)])),
            ("second.log", log_line(status=503)),
            ("third.log", log_line(status=200)),
        ])
        report = analyzer.generate_traffic_report()
        self.assertEqual([item["error_share"] for item in report["source_summaries"]],
                         [2 / 3, 1 / 3, 0.0])
        self.assertIn("<th>Share of all errors</th>", analyzer.to_html())
        self.assertEqual([item["error_share"] for item in
                          analyzer.filter_logs(status=200).generate_traffic_report()
                          ["source_summaries"]], [0.0, 0.0, 0.0])

    def test_in_memory_sources_require_distinct_names(self):
        analyzer = NetworkLogAnalyzer()
        with self.assertRaisesRegex(ValueError, "source names must be unique"):
            analyzer.load_log_texts([
                ("same.log", log_line(status=200)),
                ("same.log", log_line(status=500)),
            ])
        self.assertIsNone(analyzer.df)

    def test_source_filter_selects_one_input_in_api_and_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first.log"
            second = Path(directory) / "second.log"
            first.write_text(log_line(status=200), encoding="utf-8")
            second.write_text(log_line(status=503), encoding="utf-8")
            analyzer = NetworkLogAnalyzer()
            analyzer.load_log_files([first, second])
            selected = analyzer.filter_logs(source_file=second)
            self.assertEqual(selected.generate_traffic_report()["status_distribution"], {503: 1})
            self.assertEqual(len(analyzer.df), 2)
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(first), str(second),
                "--filter-source", str(second), "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)["summary"]
            self.assertEqual(report["total_requests"], 1)
            self.assertEqual(report["source_summaries"][1]["valid_requests"], 1)
            self.assertEqual(report["source_summaries"][0]["valid_requests"], 0)

    def test_source_size_coverage_distinguishes_unknown_responses(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("mixed.log", "\n".join([log_line(size="-"), log_line(size="0")])),
            ("known.log", log_line(size="100")),
        ])
        sources = analyzer.generate_traffic_report()["source_summaries"]
        self.assertEqual(sources[0]["known_size_responses"], 1)
        self.assertEqual(sources[0]["unknown_size_responses"], 1)
        self.assertEqual(sources[0]["response_size_coverage"], 0.5)
        self.assertEqual(sources[1]["response_size_coverage"], 1.0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("Size coverage", path.read_text(encoding="utf-8"))

    def test_source_breakdown_separates_client_and_server_errors(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "\n".join([log_line(status=200), log_line(status=404),
                                       log_line(status=503)])),
            ("second.log", log_line(status=429)),
        ])
        sources = analyzer.generate_traffic_report()["source_summaries"]
        self.assertEqual([(item["client_errors"], item["server_errors"])
                          for item in sources], [(1, 1), (1, 0)])
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["source_summaries"][0]
                         ["server_errors"], 1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("<th>4xx</th><th>5xx</th>", html)

    def test_exact_path_filter_ignores_query_values(self):
        lines = "\n".join([
            log_line(url="/search?q=one", size="100"),
            log_line(url="/search?q=two", size="200"),
            log_line(url="/searching", size="300"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(path="/search").generate_traffic_report()["total_bytes"], 300)
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "access.log"
            log_path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(log_path),
                "--filter-path", "/search", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 2)

    def test_exact_path_exclusion_ignores_query_values(self):
        lines = "\n".join([
            log_line(url="/health?probe=one"),
            log_line(url="/health?probe=two"),
            log_line(url="/real", status=500),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        excluded = analyzer.filter_logs(exclude_path="/health")
        self.assertEqual(excluded.df["url"].tolist(), ["/real"])
        self.assertEqual(analyzer.generate_traffic_report()["total_requests"], 3)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-path", "/health", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["top_urls"],
                             {"/real": 1})

    def test_literal_url_filter_keeps_regex_option_distinct(self):
        lines = "\n".join([
            log_line(url="/items?token=x.y"),
            log_line(url="/items?token=xzy"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(url_text="x.y").generate_traffic_report()
                         ["total_requests"], 1)
        self.assertEqual(analyzer.filter_logs(url_pattern="x.y").generate_traffic_report()
                         ["total_requests"], 2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            command = [sys.executable, str(REPO_ROOT / "main.py"), str(path),
                       "--no-html", "--json", "-"]
            literal = subprocess.run(command + ["--filter-url-text", "x.y"],
                                     capture_output=True, text=True, cwd=directory)
            self.assertEqual(literal.returncode, 0, literal.stderr)
            self.assertEqual(json.loads(literal.stdout)["summary"]["total_requests"], 1)
            conflict = subprocess.run(command + ["--filter-url-text", "x.y",
                                                 "--filter-url", "x.y"],
                                      capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(conflict.returncode, 0)

    def test_exclude_url_text_is_literal_and_case_sensitive(self):
        lines = "\n".join([
            log_line(url="/items?token=x.y"),
            log_line(url="/items?token=X.Y"),
            log_line(url="/items?token=xzy"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(exclude_url_text="x.y")
                         .df["url"].tolist(),
                         ["/items?token=X.Y", "/items?token=xzy"])
        self.assertEqual(analyzer.filter_logs(exclude_url_text="x.y", url_text="token=")
                         .generate_traffic_report()["total_requests"], 2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-url-text", "x.y", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 2)

    def test_suspicious_user_agent(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(combined=False),
            log_line(combined=True),
        ]))
        anomalies = analyzer.detect_anomalies()
        self.assertNotIn("Suspicious User Agent", {a["type"] for a in anomalies})

        short_agent_line = f'192.0.2.1 - - [{STAMP}] "GET / HTTP/1.1" 200 123 "-" "curl/7.68.0"'
        analyzer.load_log_text(short_agent_line)
        anomalies = analyzer.detect_anomalies()
        self.assertIn("Suspicious User Agent", {a["type"] for a in anomalies})

    def test_auth_failure_paths_split_401_and_403_and_group_queries(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", url="/login?token=one", status=401),
            log_line(ip="192.0.2.1", url="/login?token=two", status=403),
            log_line(ip="198.51.100.2", url="/login?token=three", status=401),
            log_line(url="/login", status=200),
        ]))
        paths = analyzer.generate_traffic_report()["top_auth_failure_paths"]
        self.assertEqual(paths, {"/login": {
            "requests": 3, "unauthorized": 2, "forbidden": 1, "unique_ips": 2,
        }})
        exported = json.loads(analyzer.to_json())["summary"]["top_auth_failure_paths"]
        self.assertEqual(exported, paths)
        html_report = analyzer.to_html()
        self.assertIn("Top Authentication Failure Paths", html_report)
        self.assertNotIn("token=one", html_report)

    def test_authentication_failure_total_and_rate(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=401), log_line(status=403),
            log_line(status=404), log_line(status=200),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["auth_failures"], 2)
        self.assertEqual(report["auth_failure_rate"], 0.5)
        self.assertIn("Authentication failures (401/403): 2 (50.00%",
                      analyzer.to_html())
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["auth_failure_rate"], 0.5)
        empty = NetworkLogAnalyzer()
        empty.load_log_text("")
        self.assertEqual(empty.generate_traffic_report()["auth_failure_rate"], 0.0)

    def test_filter_authentication_failures_only(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=401), log_line(status=403),
            log_line(status=404), log_line(status=200),
        ]))
        filtered = analyzer.filter_logs(auth_failures_only=True)
        self.assertEqual(filtered.df["status"].tolist(), [401, 403])
        self.assertEqual(filtered.generate_traffic_report()["auth_failures"], 2)
        self.assertEqual(analyzer.filter_logs(status=403, auth_failures_only=True)
                         .df["status"].tolist(), [403])
        self.assertEqual(len(analyzer.df), 4)

    def test_cli_authentication_failures_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text("\n".join([
                log_line(status=401), log_line(status=403),
                log_line(status=404), log_line(status=200),
            ]), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--no-html", "--json", "-", "--auth-failures-only",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(result.stdout)["summary"]
            self.assertEqual(summary["total_requests"], 2)
            self.assertEqual(summary["status_distribution"], {"401": 1, "403": 1})

    def test_suspicious_user_agent_length_setting_survives_filtering(self):
        line = log_line().replace(AGENT, "a" * 25)
        default = NetworkLogAnalyzer()
        default.load_log_text(line)
        self.assertNotIn("Suspicious User Agent",
                         {item["type"] for item in default.detect_anomalies()})
        analyzer = NetworkLogAnalyzer(suspicious_user_agent_max_length=26)
        analyzer.load_log_text(line)
        filtered = analyzer.filter_logs(ip="192.0.2.1")
        self.assertEqual(filtered.suspicious_user_agent_max_length, 26)
        self.assertIn("Suspicious User Agent",
                      {item["type"] for item in filtered.detect_anomalies()})
        self.assertEqual(json.loads(filtered.to_json())["metadata"]
                         ["suspicious_user_agent_max_length"], 26)
        with self.assertRaisesRegex(ValueError, "positive integer"):
            NetworkLogAnalyzer(suspicious_user_agent_max_length=0)

    def test_cli_suspicious_user_agent_length_setting(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(log_line().replace(AGENT, "a" * 25), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--no-html", "--json", "-", "--suspicious-agent-max-length", "26",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["metadata"]["suspicious_user_agent_max_length"], 26)
            self.assertIn("Suspicious User Agent",
                          {item["type"] for item in payload["anomalies"]})

    def test_suspicious_user_agent_finding_has_span_and_source_location(self):
        later = log_line().replace(AGENT, "curl/8.0").replace("13:55:36", "13:56:36")
        earlier = log_line().replace(AGENT, "curl/8.0")
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", log_line() + "\n" + later),
            ("second.log", earlier),
        ])
        finding = next(item for item in analyzer.detect_anomalies()
                       if item["type"] == "Suspicious User Agent")
        self.assertEqual(finding["count"], 2)
        self.assertEqual(finding["start_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(finding["end_utc"], "2000-10-10T20:56:36Z")
        self.assertEqual(finding["source_file"], "first.log")
        self.assertEqual(finding["line_number"], 2)
        self.assertEqual(finding["timestamp_utc"], "2000-10-10T20:56:36Z")
        rows = list(csv.DictReader(analyzer.to_csv(only_anomalies=True).splitlines()))
        exported = next(row for row in rows if row["type"] == "Suspicious User Agent")
        self.assertEqual(exported["source_file"], "first.log")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("source_file: first.log", path.read_text(encoding="utf-8"))

    def test_top_user_agents_appear_in_json_and_escaped_html(self):
        agent = "Example <crawler> & scanner"
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line().replace(AGENT, agent),
            log_line().replace(AGENT, agent),
            log_line(combined=False),
        ]))
        self.assertEqual(analyzer.generate_traffic_report()["top_user_agents"],
                         {agent: 2, "-": 1})
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["top_user_agents"],
                         {agent: 2, "-": 1})
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "report.html"
            analyzer.export_report(report_path)
            html = report_path.read_text(encoding="utf-8")
        self.assertIn("Top User Agents", html)
        self.assertIn("Example &lt;crawler&gt; &amp; scanner", html)
        self.assertNotIn(agent, html)

    def test_top_user_agent_details_include_error_rates(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=200).replace(AGENT, "ExampleBot/1.0"),
            log_line(ip="198.51.100.2", status=503, size="-").replace(
                AGENT, "ExampleBot/1.0"),
            log_line(status=404).replace(AGENT, "Other/1.0"),
        ]))
        details = analyzer.generate_traffic_report()["top_user_agent_details"]
        self.assertEqual(details["ExampleBot/1.0"],
                         {"requests": 2, "errors": 1, "error_rate": 0.5,
                          "client_errors": 0, "server_errors": 1,
                          "auth_failures": 0,
                          "unique_ips": 2, "response_bytes": 123,
                          "known_size_responses": 1, "size_coverage": 0.5})
        self.assertEqual(details["Other/1.0"]["error_rate"], 1.0)
        self.assertEqual(details["Other/1.0"]["client_errors"], 1)
        self.assertEqual(details["Other/1.0"]["server_errors"], 0)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["top_user_agent_details"],
                         details)
        self.assertIn("<th>Unique client IPs</th>", analyzer.to_html())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("<td>ExampleBot/1.0</td><td>2</td><td>1</td><td>0</td><td>1</td><td>0</td><td>50.00%</td><td>2</td><td>123 B</td><td>50.00%</td>",
                      html)

    def test_top_user_agents_count_authentication_failures(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=401).replace(AGENT, "Client/1.0"),
            log_line(status=403).replace(AGENT, "Client/1.0"),
            log_line(status=404).replace(AGENT, "Client/1.0"),
        ]))
        details = analyzer.generate_traffic_report()["top_user_agent_details"]["Client/1.0"]
        self.assertEqual(details["auth_failures"], 2)
        self.assertEqual(details["client_errors"], 3)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["top_user_agent_details"]["Client/1.0"]["auth_failures"], 2)
        self.assertIn("<th>401/403</th>", analyzer.to_html())

    def test_top_referrer_hosts_hide_paths_and_query_values(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line().replace('"-" "', '"https://EXAMPLE.com/first?token=secret" "'),
            log_line().replace('"-" "', '"https://example.com/second?token=private" "'),
            log_line().replace('"-" "', '"https://evil<host>/path?token=hidden" "'),
            log_line().replace('"-" "', '"not-a-url" "'),
            log_line(),
        ]))
        expected = {"example.com": 2, "evil<host>": 1,
                    "(no host)": 1, "(none)": 1}
        self.assertEqual(analyzer.generate_traffic_report()["top_referrer_hosts"], expected)
        payload = analyzer.to_json()
        self.assertEqual(json.loads(payload)["summary"]["top_referrer_hosts"], expected)
        self.assertNotIn("token=secret", payload)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("Top Referrer Hosts", html)
        self.assertIn("evil&lt;host&gt;", html)
        self.assertNotIn("token=secret", html)

    def test_referrer_host_details_include_error_rates_without_url_values(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=200).replace('"-" "', '"https://example.com/a?token=one" "'),
            log_line(ip="198.51.100.2", status=503, size="-").replace(
                '"-" "', '"https://example.com/b?token=two" "'),
            log_line(status=404),
        ]))
        details = analyzer.generate_traffic_report()["top_referrer_host_details"]
        self.assertEqual(details["example.com"],
                         {"requests": 2, "errors": 1, "error_rate": 0.5,
                          "client_errors": 0, "server_errors": 1,
                          "auth_failures": 0,
                          "unique_ips": 2, "response_bytes": 123,
                          "known_size_responses": 1, "size_coverage": 0.5})
        self.assertEqual(details["(none)"]["error_rate"], 1.0)
        self.assertEqual(details["(none)"]["client_errors"], 1)
        self.assertEqual(details["(none)"]["server_errors"], 0)
        payload = analyzer.to_json()
        self.assertNotIn("token=one", payload)
        self.assertEqual(json.loads(payload)["summary"]["top_referrer_host_details"],
                         details)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("<td>example.com</td><td>2</td><td>1</td><td>0</td><td>1</td><td>0</td><td>50.00%</td><td>2</td><td>123 B</td><td>50.00%</td>",
                      html)
        self.assertNotIn("token=one", html)

    def test_referrer_hosts_count_authentication_failures_without_url_values(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=401).replace('"-" "', '"https://example.com/a?token=one" "'),
            log_line(status=403).replace('"-" "', '"https://example.com/b?token=two" "'),
            log_line(status=404).replace('"-" "', '"https://example.com/c?token=three" "'),
        ]))
        details = analyzer.generate_traffic_report()["top_referrer_host_details"]["example.com"]
        self.assertEqual(details["auth_failures"], 2)
        self.assertEqual(details["client_errors"], 3)
        self.assertNotIn("token=one", analyzer.to_json())
        self.assertIn("<th>401/403</th>", analyzer.to_html())

    def test_user_agent_text_filter_is_literal_and_case_insensitive(self):
        lines = "\n".join([
            log_line(url="/match").replace(AGENT, "Scanner.X/1.0"),
            log_line(url="/other").replace(AGENT, "Scanner-X/1.0"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(user_agent_text="scanner.x").df["url"].tolist(),
                         ["/match"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--filter-user-agent-text", "scanner.x", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["top_urls"],
                             {"/match": 1})

    def test_exclude_user_agent_text_is_literal_and_case_insensitive(self):
        lines = "\n".join([
            log_line(url="/excluded").replace(AGENT, "Scanner.X/1.0"),
            log_line(url="/kept").replace(AGENT, "Scanner-X/1.0"),
            log_line(url="/plain"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(exclude_user_agent_text="scanner.x")
                         .df["url"].tolist(), ["/kept", "/plain"])
        self.assertEqual(analyzer.filter_logs(exclude_user_agent_text="SCANNER.X",
                                              user_agent_text="scanner")
                         .df["url"].tolist(), ["/kept"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-user-agent-text", "scanner.x", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 2)

    def test_bot_traffic_report_and_cli_filter(self):
        lines = "\n".join([
            log_line(size="100").replace(AGENT, "Googlebot/2.1"),
            log_line(size="200").replace(AGENT, "ExampleCrawler/1.0"),
            log_line(size="300"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["bot_requests"], 2)
        self.assertEqual(report["bot_bytes"], 300)
        self.assertAlmostEqual(report["bot_request_rate"], 2 / 3)
        self.assertEqual(analyzer.filter_logs(is_bot=False).generate_traffic_report()["total_requests"], 1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            json_path = Path(directory) / "bots.json"
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--bots-only", "--no-html", "--json", str(json_path),
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            summary = json.loads(json_path.read_text(encoding="utf-8"))["summary"]
            self.assertEqual(summary["total_requests"], 2)
            self.assertEqual(summary["total_bytes"], 300)
            excluded = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-bots", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(excluded.returncode, 0, excluded.stderr)
            self.assertEqual(json.loads(excluded.stdout)["summary"]["total_bytes"], 300)
            self.assertEqual(json.loads(excluded.stdout)["summary"]["bot_requests"], 0)
            conflict = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--bots-only", "--exclude-bots", "--no-html",
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(conflict.returncode, 0)

    def test_format_bytes(self):
        self.assertEqual(format_bytes(0), "0 B")
        self.assertEqual(format_bytes(-10), "0 B")
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(1024), "1.00 KiB")
        self.assertEqual(format_bytes(1048576 * 5), "5.00 MiB")
        self.assertEqual(format_bytes(1073741824 * 2.5), "2.50 GiB")

    def test_csv_escapes_single_character_formula_prefixes(self):
        for prefix in "=+@":
            self.assertEqual(safe_csv_cell(prefix), "'" + prefix)
            self.assertEqual(safe_csv_cell(" \t" + prefix), "' \t" + prefix)
        self.assertEqual(safe_csv_cell("-"), "-")
        self.assertEqual(safe_csv_cell("-1+2"), "'-1+2")
        self.assertEqual(safe_csv_cell("ordinary"), "ordinary")
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(log_line(ip="="))
        rows = list(csv.DictReader(analyzer.to_csv().splitlines()))
        self.assertEqual(rows[0]["ip"], "'=")

    def test_bandwidth_metrics_and_report(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="10.0.0.1", url="/api/data", size="1000"),
            log_line(ip="10.0.0.1", url="/index.html", size="2000"),
            log_line(ip="10.0.0.2", url="/api/data", size="500"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["total_bytes"], 3500)
        self.assertEqual(report["total_bytes_formatted"], "3.42 KiB")
        self.assertAlmostEqual(report["avg_bytes_per_request"], 3500 / 3)
        self.assertEqual(report["top_bandwidth_ips"]["10.0.0.1"], 3000)
        self.assertEqual(report["top_bandwidth_ips"]["10.0.0.2"], 500)
        self.assertEqual(report["top_bandwidth_urls"]["/api/data"], 1500)
        self.assertEqual(report["top_bandwidth_urls"]["/index.html"], 2000)

        figs = analyzer.create_visualizations()
        self.assertIn("bandwidth_timeline", figs)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            content = path.read_text(encoding="utf-8")
        self.assertIn("Top Bandwidth Consumers", content)
        self.assertIn("3.42 KiB", content)

    def test_top_bandwidth_clients_show_requests_and_size_coverage(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", size="2048"),
            log_line(ip="192.0.2.1", status=503, size="-"),
            log_line(ip="198.51.100.2", size="-"),
        ]))
        details = analyzer.generate_traffic_report()["top_bandwidth_ip_details"]
        self.assertEqual(details["192.0.2.1"], {
            "bytes": 2048, "byte_share": 1.0,
            "requests": 2, "known_size_responses": 1,
            "size_coverage": 0.5, "errors": 1, "error_rate": 0.5,
            "unique_paths": 1, "bot_requests": 0,
        })
        self.assertEqual(details["198.51.100.2"]["size_coverage"], 0.0)
        self.assertEqual(details["198.51.100.2"]["error_rate"], 0.0)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["top_bandwidth_ip_details"], details)
        self.assertIn("<th>Size coverage</th>", analyzer.to_html())

    def test_top_bandwidth_clients_show_share_of_measured_bytes(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", size="3000"),
            log_line(ip="198.51.100.2", size="1000"),
            log_line(ip="203.0.113.3", size="-"),
        ]))
        details = analyzer.generate_traffic_report()["top_bandwidth_ip_details"]
        self.assertEqual([details[ip]["byte_share"] for ip in details], [0.75, 0.25, 0.0])
        self.assertIn("<th>Share of measured bytes</th>", analyzer.to_html())
        analyzer.load_log_text(log_line(size="-"))
        self.assertEqual(analyzer.generate_traffic_report()
                         ["top_bandwidth_ip_details"]["192.0.2.1"]["byte_share"], 0.0)

    def test_top_bandwidth_clients_count_distinct_paths(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", url="/api?token=one", size="1000"),
            log_line(ip="192.0.2.1", url="/api?token=two", size="2000"),
            log_line(ip="192.0.2.1", url="/other", size="3000"),
        ]))
        self.assertEqual(analyzer.generate_traffic_report()
                         ["top_bandwidth_ip_details"]["192.0.2.1"]["unique_paths"], 2)
        self.assertIn("<th>Unique paths</th>", analyzer.to_html())
        self.assertNotIn("token=one", analyzer.to_json())

    def test_top_bandwidth_clients_count_likely_bot_requests(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", size="2000").replace(AGENT, "ExampleBot/1.0"),
            log_line(ip="192.0.2.1", size="1000"),
            log_line(ip="198.51.100.2", size="500").replace(AGENT, "ExampleBot/1.0"),
        ]))
        details = analyzer.generate_traffic_report()["top_bandwidth_ip_details"]
        self.assertEqual(details["192.0.2.1"]["bot_requests"], 1)
        self.assertEqual(details["198.51.100.2"]["bot_requests"], 1)
        self.assertIn("<th>Likely bot requests</th>", analyzer.to_html())

    def test_aggregate_byte_counts_do_not_overflow_int64(self):
        large = 1 << 62
        total = (1 << 63) + 1
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([("large.log", "\n".join([
            log_line(ip="192.0.2.1", url="/large", size=str(large))
                .replace(AGENT, "Googlebot/2.1"),
            log_line(ip="192.0.2.1", url="/large", size=str(large))
                .replace(AGENT, "Googlebot/2.1"),
            log_line(ip="198.51.100.2", url="/small", size="1"),
        ]))])
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["total_bytes"], total)
        self.assertEqual(report["bot_bytes"], 1 << 63)
        self.assertEqual(report["top_bandwidth_ips"]["192.0.2.1"], 1 << 63)
        self.assertEqual(report["top_bandwidth_urls"]["/large"], 1 << 63)
        self.assertEqual(report["top_bandwidth_paths"]["/large"]["bytes"], 1 << 63)
        self.assertEqual(report["source_summaries"][0]["total_bytes"], total)
        self.assertEqual(report["hourly_traffic"][0]["bytes"], total)
        self.assertEqual(report["daily_traffic"][0]["bytes"], total)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["total_bytes"], total)
        figure = analyzer.create_visualizations()["bandwidth_timeline"]
        self.assertEqual(int(figure.data[0].y[0]), total)

    def test_bandwidth_paths_combine_query_variants(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/api?token=one", size="1000"),
            log_line(url="/api?token=two", size="2000"),
            log_line(url="/other", size="2500"),
        ]))
        paths = analyzer.generate_traffic_report()["top_bandwidth_paths"]
        self.assertEqual(list(paths)[:2], ["/api", "/other"])
        self.assertEqual(paths["/api"], {
            "bytes": 3000, "requests": 2, "known_size_responses": 2,
            "errors": 0, "error_rate": 0.0,
            "size_coverage": 1.0, "avg_known_response_bytes": 1500.0,
            "unique_ips": 1, "bot_requests": 0, "byte_share": 3000 / 5500,
        })
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            json_path = Path(directory) / "report.json"
            analyzer.export_report(html_path)
            analyzer.export_json(json_path)
            html = html_path.read_text(encoding="utf-8")
            data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertIn("Top Bandwidth Paths", html)
        self.assertIn("<td>/api</td><td>2.93 KiB</td><td>54.55%</td><td>2</td>", html)
        self.assertNotIn("token=one", html)
        self.assertEqual(data["summary"]["top_bandwidth_paths"]["/api"]["bytes"], 3000)

    def test_bandwidth_paths_exclude_unknown_sizes_from_average(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/mixed?token=one", size="2048"),
            log_line(url="/mixed?token=two", status=503, size="-"),
            log_line(url="/unknown", size="-"),
        ]))
        paths = analyzer.generate_traffic_report()["top_bandwidth_paths"]
        self.assertEqual(paths["/mixed"]["known_size_responses"], 1)
        self.assertEqual(paths["/mixed"]["size_coverage"], 0.5)
        self.assertEqual(paths["/mixed"]["avg_known_response_bytes"], 2048.0)
        self.assertEqual(paths["/mixed"]["errors"], 1)
        self.assertEqual(paths["/mixed"]["error_rate"], 0.5)
        self.assertIsNone(paths["/unknown"]["avg_known_response_bytes"])
        self.assertEqual(paths["/unknown"]["size_coverage"], 0.0)
        self.assertNotIn("token=one", analyzer.to_json())
        self.assertIn("<td>/unknown</td><td>0 B</td><td>0.00%</td><td>1</td><td>1</td><td>0</td><td>0</td><td>0.00%</td><td>0.00%</td><td>N/A</td>",
                      analyzer.to_html())

    def test_top_bandwidth_paths_show_share_of_measured_bytes(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/large", size="3000"),
            log_line(url="/small", size="1000"),
            log_line(url="/unknown", size="-"),
        ]))
        details = analyzer.generate_traffic_report()["top_bandwidth_paths"]
        self.assertEqual([details[path]["byte_share"] for path in details],
                         [0.75, 0.25, 0.0])
        self.assertIn("<th>Share of measured bytes</th>", analyzer.to_html())
        analyzer.load_log_text(log_line(url="/unknown", size="-"))
        self.assertEqual(analyzer.generate_traffic_report()
                         ["top_bandwidth_paths"]["/unknown"]["byte_share"], 0.0)

    def test_top_bandwidth_paths_count_distinct_clients(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", url="/api?token=one", size="1000"),
            log_line(ip="192.0.2.1", url="/api?token=two", size="2000"),
            log_line(ip="198.51.100.2", url="/api", size="3000"),
        ]))
        self.assertEqual(analyzer.generate_traffic_report()
                         ["top_bandwidth_paths"]["/api"]["unique_ips"], 2)
        self.assertNotIn("token=one", analyzer.to_json())

    def test_top_bandwidth_paths_count_likely_bot_requests(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/api?token=one", size="2000").replace(AGENT, "ExampleBot/1.0"),
            log_line(url="/api?token=two", size="1000"),
            log_line(url="/other", size="500").replace(AGENT, "ExampleBot/1.0"),
        ]))
        paths = analyzer.generate_traffic_report()["top_bandwidth_paths"]
        self.assertEqual(paths["/api"]["bot_requests"], 1)
        self.assertEqual(paths["/other"]["bot_requests"], 1)
        self.assertIn("<th>Likely bot requests</th>", analyzer.to_html())

    def test_reports_redact_query_text_but_rows_keep_original_url(self):
        analyzer = NetworkLogAnalyzer(exfiltration_threshold=100)
        analyzer.load_log_text("\n".join([
            log_line(url="/download?token=secret-one", size="200"),
            log_line(url="/download?token=secret-two", size="300"),
        ]))
        summary = analyzer.generate_traffic_report()
        self.assertEqual(summary["top_urls"], {"/download?[redacted]": 2})
        self.assertEqual(summary["top_bandwidth_urls"], {"/download?[redacted]": 500})
        self.assertEqual(analyzer.detect_anomalies()[-1]["url"], "/download?[redacted]")
        report_json = analyzer.to_json()
        self.assertNotIn("secret-one", report_json)
        self.assertNotIn("secret-two", report_json)
        self.assertIn("secret-one", analyzer.to_csv())
        self.assertNotIn("secret-one", analyzer.to_csv(only_anomalies=True))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertNotIn("secret-one", path.read_text(encoding="utf-8"))

    def test_reports_redact_absolute_url_credentials_and_fragments(self):
        target = "https://alice:password@example.com/download?token=secret#session-key"
        analyzer = NetworkLogAnalyzer(exfiltration_threshold=100)
        analyzer.load_log_text(log_line(url=target, size="200"))
        expected = "https://example.com/download?[redacted]#[redacted]"
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["top_urls"], {expected: 1})
        self.assertEqual(report["top_bandwidth_urls"], {expected: 200})
        self.assertEqual([item["url"] for item in analyzer.detect_anomalies()
                          if item["type"] == "Potential Data Exfiltration"], [expected])
        payload = analyzer.to_json()
        for secret in ("alice", "password", "token=secret", "session-key"):
            self.assertNotIn(secret, payload)
        self.assertIn(target, analyzer.to_csv())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertNotIn("password", html)
        self.assertNotIn("session-key", html)

    def test_top_error_ips_include_denominators_and_escaped_html(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", status=200),
            log_line(ip="192.0.2.1", status=404),
            log_line(ip="198.51.100.2", status=500),
            log_line(ip="198.51.100.2", status=502),
            log_line(ip="<client>", status=403),
        ]))
        errors = analyzer.generate_traffic_report()["top_error_ips"]
        self.assertEqual(list(errors), ["198.51.100.2", "192.0.2.1", "<client>"])
        self.assertEqual(errors["198.51.100.2"], {"errors": 2, "error_share": 0.5,
                                                   "client_errors": 0,
                                                   "server_errors": 2, "auth_failures": 0,
                                                   "requests": 2,
                                                   "unique_error_paths": 1,
                                                   "error_rate": 1.0,
                                                   "first_error_utc": "2000-10-10T20:55:36Z",
                                                   "last_error_utc": "2000-10-10T20:55:36Z"})
        self.assertEqual(errors["192.0.2.1"], {"errors": 1, "error_share": 0.25,
                                                "client_errors": 1,
                                                "server_errors": 0, "auth_failures": 0,
                                                "requests": 2,
                                                "unique_error_paths": 1,
                                                "error_rate": 0.5,
                                                "first_error_utc": "2000-10-10T20:55:36Z",
                                                "last_error_utc": "2000-10-10T20:55:36Z"})
        self.assertEqual(errors["<client>"]["client_errors"], 1)
        self.assertEqual(errors["<client>"]["auth_failures"], 1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            content = path.read_text(encoding="utf-8")
        self.assertIn("Top Error IPs", content)
        self.assertIn("<th>Errors</th><th>Share of all errors</th><th>4xx</th><th>5xx</th>", content)
        self.assertIn("Distinct error paths", content)
        self.assertIn("First error UTC</th><th>Last error UTC", content)
        self.assertIn("50.00%", content)
        self.assertIn("&lt;client&gt;", content)

    def test_top_error_ip_times_exclude_successful_requests(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=200).replace("13:55:36", "12:55:36"),
            log_line(status=404),
            log_line(status=503).replace("13:55:36", "14:55:36"),
            log_line(status=200).replace("13:55:36", "15:55:36"),
        ]))
        times = analyzer.generate_traffic_report()["top_error_ips"]["192.0.2.1"]
        self.assertEqual(times["first_error_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(times["last_error_utc"], "2000-10-10T21:55:36Z")
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["top_error_ips"]
                         ["192.0.2.1"]["last_error_utc"], "2000-10-10T21:55:36Z")

    def test_top_error_ips_count_authentication_failures(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", status=401),
            log_line(ip="192.0.2.1", status=403),
            log_line(ip="192.0.2.1", status=404),
            log_line(ip="192.0.2.1", status=503),
            log_line(ip="198.51.100.2", status=500),
        ]))
        stats = analyzer.generate_traffic_report()["top_error_ips"]["192.0.2.1"]
        self.assertEqual((stats["auth_failures"], stats["client_errors"], stats["errors"]),
                         (2, 3, 4))
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["top_error_ips"]["192.0.2.1"]["auth_failures"], 2)
        self.assertIn("<th>401/403</th>", analyzer.to_html())

    def test_top_error_ips_show_share_of_all_errors(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", status=500),
            log_line(ip="192.0.2.1", status=404),
            log_line(ip="198.51.100.2", status=503),
            log_line(ip="203.0.113.3", status=200),
        ]))
        stats = analyzer.generate_traffic_report()["top_error_ips"]
        self.assertEqual(stats["192.0.2.1"]["error_share"], 2 / 3)
        self.assertEqual(stats["198.51.100.2"]["error_share"], 1 / 3)
        self.assertEqual(analyzer.filter_logs(status=200).generate_traffic_report()
                         ["top_error_ips"], {})

    def test_top_error_ips_count_distinct_failing_paths_only(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/api?token=one", status=404),
            log_line(url="/api?token=two", status=500),
            log_line(url="/login", status=403),
            log_line(url="/success", status=200),
        ]))
        stats = analyzer.generate_traffic_report()["top_error_ips"]["192.0.2.1"]
        self.assertEqual(stats["unique_error_paths"], 2)
        self.assertEqual(stats["errors"], 3)
        self.assertNotIn("token=one", analyzer.to_json())

    def test_top_client_details_combine_errors_bytes_bots_and_times(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", size="100", status=200),
            log_line(ip="192.0.2.1", size="200", status=500)
                .replace(AGENT, "Googlebot/2.1")
                .replace("13:55:36", "13:56:36"),
            log_line(ip="198.51.100.2", size="50", status=404),
        ]))
        stats = analyzer.generate_traffic_report()["top_ip_summaries"]
        self.assertEqual(stats["192.0.2.1"], {
            "requests": 2, "errors": 1, "error_rate": 0.5,
            "client_errors": 0, "server_errors": 1, "auth_failures": 0,
            "bytes": 300, "bot_requests": 1, "unique_paths": 1,
            "first_request_utc": "2000-10-10T20:55:36Z",
            "last_request_utc": "2000-10-10T20:56:36Z",
        })
        self.assertEqual(list(stats), ["192.0.2.1", "198.51.100.2"])
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["top_ip_summaries"], stats)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("<td>192.0.2.1</td><td>2</td><td>1</td><td>0</td><td>1</td><td>0</td><td>50.00%</td>", html)

    def test_top_clients_count_authentication_failures(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", status=401),
            log_line(ip="192.0.2.1", status=403),
            log_line(ip="192.0.2.1", status=404),
            log_line(ip="198.51.100.2", status=401),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["top_ip_summaries"]["192.0.2.1"]["auth_failures"], 2)
        self.assertEqual(report["top_ip_summaries"]["198.51.100.2"]["auth_failures"], 1)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["top_ip_summaries"]["192.0.2.1"]["auth_failures"], 2)
        self.assertIn("<th>401/403</th>", analyzer.to_html())

    def test_top_client_details_split_4xx_and_5xx(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", status=404),
            log_line(ip="192.0.2.1", status=503),
            log_line(ip="192.0.2.1", status=200),
        ]))
        stats = analyzer.generate_traffic_report()["top_ip_summaries"]["192.0.2.1"]
        self.assertEqual(stats["client_errors"], 1)
        self.assertEqual(stats["server_errors"], 1)
        self.assertEqual(stats["errors"], 2)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["top_ip_summaries"]["192.0.2.1"]["server_errors"], 1)

    def test_top_clients_count_distinct_paths_without_query_values(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", url="/api?token=one"),
            log_line(ip="192.0.2.1", url="/api?token=two"),
            log_line(ip="192.0.2.1", url="/other"),
        ]))
        stats = analyzer.generate_traffic_report()["top_ip_summaries"]["192.0.2.1"]
        self.assertEqual(stats["unique_paths"], 2)
        self.assertNotIn("token=one", analyzer.to_json())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("Unique paths", path.read_text(encoding="utf-8"))

    def test_error_paths_group_query_variants_without_exposing_values(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/api/items?token=secret-one", status=500),
            log_line(url="/api/items?token=secret-two", status=404),
            log_line(url="/api/items?token=secret-three", status=200),
            log_line(url="/<script>?token=private", status=403),
        ]))
        paths = analyzer.generate_traffic_report()["top_error_paths"]
        self.assertEqual(paths["/api/items"], {"errors": 2, "error_share": 2 / 3,
                                               "requests": 3,
                                               "client_errors": 1, "server_errors": 1,
                                               "auth_failures": 0,
                                               "error_rate": 2 / 3,
                                               "unique_error_ips": 1,
                                               "first_error_utc": "2000-10-10T20:55:36Z",
                                               "last_error_utc": "2000-10-10T20:55:36Z"})
        self.assertNotIn("secret-one", str(paths))
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            json_path = Path(directory) / "report.json"
            analyzer.export_report(html_path)
            analyzer.export_json(json_path)
            html = html_path.read_text(encoding="utf-8")
            data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertIn("Top Error Paths", html)
        self.assertIn("Affected client IPs</th><th>First error UTC</th><th>Last error UTC", html)
        self.assertIn("<th>Errors</th><th>Share of all errors</th><th>4xx</th><th>5xx</th>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("token=private", html)
        self.assertEqual(data["summary"]["top_error_paths"]["/api/items"]["errors"], 2)

    def test_top_error_path_times_exclude_successful_requests(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/api?x=one", status=200).replace("13:55:36", "12:55:36"),
            log_line(url="/api?x=two", status=404),
            log_line(url="/api?x=three", status=503).replace("13:55:36", "14:55:36"),
            log_line(url="/api?x=four", status=200).replace("13:55:36", "15:55:36"),
        ]))
        times = analyzer.generate_traffic_report()["top_error_paths"]["/api"]
        self.assertEqual(times["first_error_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(times["last_error_utc"], "2000-10-10T21:55:36Z")
        self.assertNotIn("x=", analyzer.to_json())

    def test_top_error_paths_count_authentication_failures(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/login?token=one", status=401),
            log_line(url="/login?token=two", status=403),
            log_line(url="/login", status=404),
            log_line(url="/login", status=500),
            log_line(url="/other", status=403),
        ]))
        paths = analyzer.generate_traffic_report()["top_error_paths"]
        self.assertEqual((paths["/login"]["auth_failures"],
                          paths["/login"]["client_errors"], paths["/login"]["errors"]),
                         (2, 3, 4))
        self.assertEqual(json.loads(analyzer.to_json())["summary"]
                         ["top_error_paths"]["/login"]["auth_failures"], 2)
        self.assertNotIn("token=one", analyzer.to_html())

    def test_top_error_paths_show_share_of_all_errors(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/api?token=one", status=500),
            log_line(url="/api?token=two", status=404),
            log_line(url="/other", status=503),
            log_line(url="/ok", status=200),
        ]))
        paths = analyzer.generate_traffic_report()["top_error_paths"]
        self.assertEqual(paths["/api"]["error_share"], 2 / 3)
        self.assertEqual(paths["/other"]["error_share"], 1 / 3)
        self.assertNotIn("token=one", analyzer.to_json())
        self.assertEqual(analyzer.filter_logs(status=200).generate_traffic_report()
                         ["top_error_paths"], {})

    def test_top_error_paths_count_affected_clients_only(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", url="/api", status=500),
            log_line(ip="198.51.100.2", url="/api", status=404),
            log_line(ip="203.0.113.3", url="/api", status=200),
        ]))
        stats = analyzer.generate_traffic_report()["top_error_paths"]["/api"]
        self.assertEqual(stats["unique_error_ips"], 2)
        self.assertEqual(stats["requests"], 3)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("Affected client IPs", path.read_text(encoding="utf-8"))

    def test_top_404_paths_count_distinct_clients_and_hide_queries(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", url="/missing?token=one", status=404),
            log_line(ip="198.51.100.2", url="/missing?token=two", status=404),
            log_line(ip="192.0.2.1", url="/other", status=404),
            log_line(ip="192.0.2.1", url="/missing", status=500),
        ]))
        expected = {"/missing": {"requests": 2, "unique_ips": 2},
                    "/other": {"requests": 1, "unique_ips": 1}}
        self.assertEqual(analyzer.generate_traffic_report()["top_not_found_paths"], expected)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["top_not_found_paths"],
                         expected)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("Top 404 Paths", html)
        self.assertIn("<td>/missing</td><td>2</td><td>2</td>", html)
        self.assertNotIn("token=one", html)

    def test_top_5xx_paths_count_distinct_clients_and_hide_queries(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", url="/api?token=one", status=500),
            log_line(ip="198.51.100.2", url="/api?token=two", status=503),
            log_line(ip="192.0.2.1", url="/other", status=502),
            log_line(ip="192.0.2.1", url="/api", status=404),
        ]))
        expected = {"/api": {"requests": 2, "unique_ips": 2},
                    "/other": {"requests": 1, "unique_ips": 1}}
        self.assertEqual(analyzer.generate_traffic_report()["top_server_error_paths"], expected)
        self.assertEqual(json.loads(analyzer.to_json())["summary"]["top_server_error_paths"],
                         expected)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("Top 5xx Paths", html)
        self.assertIn("<td>/api</td><td>2</td><td>2</td>", html)
        self.assertNotIn("token=one", html)

    def test_html_traffic_breakdown_groups_paths_and_escapes_values(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/api/items?token=first", status=200, size="100"),
            log_line(url="/api/items?token=second", status=500, size="200")
                .replace('"GET ', '"POST '),
            log_line(url="/<script>?secret=yes", status=404, size="50"),
        ]))
        report = analyzer.generate_traffic_report()
        self.assertEqual(report["top_paths"]["/api/items"],
                         {"requests": 2, "bytes": 300, "errors": 1,
                          "client_errors": 0, "server_errors": 1,
                          "auth_failures": 0, "rate_limited": 0, "redirects": 0,
                          "unique_ips": 1,
                          "known_size_responses": 2, "size_coverage": 1.0,
                          "error_rate": 0.5})
        self.assertEqual(report["top_paths"]["/<script>"]["client_errors"], 1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("Status Codes", html)
        self.assertIn("HTTP Methods", html)
        self.assertIn("<td>POST</td>", html)
        self.assertIn("Busiest URL Paths", html)
        self.assertIn("<td>/api/items</td><td>2</td><td>300 B</td>", html)
        self.assertIn("<td>/api/items</td><td>2</td><td>300 B</td><td>1</td><td>1</td><td>0</td><td>1</td><td>0</td><td>0</td><td>0</td><td>50.00%</td><td>100.00%</td>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("token=first", html)
        self.assertNotIn("secret=yes", html)

    def test_busiest_paths_count_distinct_clients(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", url="/api?token=one"),
            log_line(ip="198.51.100.2", url="/api?token=two"),
            log_line(ip="192.0.2.1", url="/api?token=three"),
        ]))
        paths = analyzer.generate_traffic_report()["top_paths"]
        self.assertEqual(paths["/api"]["unique_ips"], 2)
        self.assertEqual(paths["/api"]["requests"], 3)
        self.assertNotIn("token=one", analyzer.to_json())

    def test_busiest_paths_show_known_response_size_coverage(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/api?token=one", size="-"),
            log_line(url="/api?token=two", size="0"),
            log_line(url="/other", size="-"),
        ]))
        paths = analyzer.generate_traffic_report()["top_paths"]
        self.assertEqual(paths["/api"]["known_size_responses"], 1)
        self.assertEqual(paths["/api"]["size_coverage"], 0.5)
        self.assertEqual(paths["/other"]["size_coverage"], 0.0)
        self.assertNotIn("token=one", analyzer.to_json())

    def test_busiest_paths_count_auth_failures_without_query_values(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/login?token=one", status=401),
            log_line(url="/login?token=two", status=403),
            log_line(url="/login?token=three", status=404),
        ]))
        paths = analyzer.generate_traffic_report()["top_paths"]
        self.assertEqual(paths["/login"]["auth_failures"], 2)
        self.assertEqual(paths["/login"]["client_errors"], 3)
        self.assertNotIn("token=one", analyzer.to_json())
        self.assertIn("<th>401/403</th>", analyzer.to_html())

    def test_busiest_paths_count_rate_limited_responses(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/api?token=one", status=429),
            log_line(url="/api?token=two", status=404),
        ]))
        stats = analyzer.generate_traffic_report()["top_paths"]["/api"]
        self.assertEqual(stats["rate_limited"], 1)
        self.assertEqual(stats["client_errors"], 2)
        self.assertNotIn("token=one", analyzer.to_json())
        self.assertIn("<th>429</th>", analyzer.to_html())

    def test_busiest_paths_count_redirects(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/login?token=one", status=301),
            log_line(url="/login?token=two", status=302),
            log_line(url="/login?token=three", status=404),
        ]))
        stats = analyzer.generate_traffic_report()["top_paths"]["/login"]
        self.assertEqual(stats["redirects"], 2)
        self.assertEqual(stats["errors"], 1)
        self.assertNotIn("token=one", analyzer.to_json())
        self.assertIn("<th>429</th><th>3xx</th>", analyzer.to_html())

    def test_export_json_and_csv(self):
        analyzer = NetworkLogAnalyzer(high_frequency_threshold=2)
        # Test calling before load raises ValueError
        with tempfile.TemporaryDirectory() as directory:
            json_path = Path(directory) / "report.json"
            csv_path = Path(directory) / "logs.csv"
            with self.assertRaises(ValueError):
                NetworkLogAnalyzer().export_json(json_path)
            with self.assertRaises(ValueError):
                NetworkLogAnalyzer().export_csv(csv_path)

            analyzer.load_log_text("\n".join([
                log_line(ip="10.0.0.1", url="/login", status=401, size="500"),
                log_line(ip="10.0.0.1", url="/api/data", status=200, size="1500"),
                log_line(ip="10.0.0.2", url="/index.html", status=200, size="2500"),
            ]))

            analyzer.export_json(json_path)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(analyzer.to_json())["summary"], data["summary"])
            self.assertIn("metadata", data)
            self.assertIn("summary", data)
            self.assertIn("anomalies", data)
            self.assertEqual(data["metadata"]["high_frequency_threshold"], 2)
            self.assertEqual(data["summary"]["total_requests"], 3)
            self.assertEqual(data["summary"]["total_bytes"], 4500)

            analyzer.export_csv(csv_path)
            csv_text = csv_path.read_text(encoding="utf-8")
            self.assertIn("line_number,ip,timestamp,datetime", csv_text)
            self.assertIn("10.0.0.1", csv_text)
            self.assertIn("10.0.0.2", csv_text)

            anom_csv = Path(directory) / "anom.csv"
            analyzer.export_csv(anom_csv, only_anomalies=True)
            self.assertTrue(anom_csv.exists())

    def test_csv_exports_escape_formula_like_log_text(self):
        analyzer = NetworkLogAnalyzer(high_frequency_threshold=1)
        line = log_line(ip="=1+1").replace(AGENT, "@SUM(1,2)")
        analyzer.load_log_texts([("+unsafe.log", line)])
        with tempfile.TemporaryDirectory() as directory:
            rows_path = Path(directory) / "rows.csv"
            anomalies_path = Path(directory) / "anomalies.csv"
            analyzer.export_csv(rows_path)
            analyzer.export_csv(anomalies_path, only_anomalies=True)
            self.assertEqual(rows_path.read_bytes().decode("utf-8"), analyzer.to_csv())
            with rows_path.open(newline="", encoding="utf-8") as stream:
                row = next(csv.DictReader(stream))
            with anomalies_path.open(newline="", encoding="utf-8") as stream:
                anomalies = list(csv.DictReader(stream))
        self.assertEqual(row["ip"], "'=1+1")
        self.assertEqual(row["user_agent"], "'@SUM(1,2)")
        self.assertEqual(row["source_file"], "'+unsafe.log")
        self.assertEqual(row["referer"], "-")
        self.assertEqual(row["size"], "123")
        self.assertEqual(analyzer.df.iloc[0]["ip"], "=1+1")
        self.assertEqual(next(item for item in anomalies if item["type"] == "High Frequency IP")["ip"], "'=1+1")

    def test_high_error_rate_finding_includes_count_and_utc_span(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(status=500).replace("13:55:36", "13:56:36"),
            log_line(status=200),
        ]))
        finding = next(item for item in analyzer.detect_anomalies()
                       if item["type"] == "High Error Rate")
        self.assertEqual(finding["errors"], 1)
        self.assertEqual(finding["requests"], 2)
        self.assertEqual(finding["error_rate"], 0.5)
        self.assertEqual(finding["start_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(finding["end_utc"], "2000-10-10T20:56:36Z")
        exported = json.loads(analyzer.to_json())["anomalies"]
        self.assertEqual(next(item for item in exported if item["type"] == "High Error Rate")
                         ["requests"], 2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            self.assertIn("errors: 1, requests: 2", path.read_text(encoding="utf-8"))

    def test_high_error_rate_threshold_is_configurable_in_api_and_cli(self):
        lines = log_line(status=200) + "\n" + log_line(status=500)
        for invalid in (-0.1, 1.1, float("nan"), True):
            with self.assertRaisesRegex(ValueError, "high_error_rate_threshold"):
                NetworkLogAnalyzer(high_error_rate_threshold=invalid)
        analyzer = NetworkLogAnalyzer(high_error_rate_threshold=0.5)
        analyzer.load_log_text(lines)
        self.assertNotIn("High Error Rate", {item["type"] for item in analyzer.detect_anomalies()})
        self.assertEqual(analyzer.filter_logs(status=(200, 599)).high_error_rate_threshold, 0.5)
        analyzer = NetworkLogAnalyzer(high_error_rate_threshold=0.4)
        analyzer.load_log_text(lines)
        self.assertIn("High Error Rate", {item["type"] for item in analyzer.detect_anomalies()})
        self.assertEqual(json.loads(analyzer.to_json())["metadata"]["high_error_rate_threshold"],
                         0.4)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            for threshold, expected in (("0.4", True), ("0.5", False)):
                result = subprocess.run([
                    sys.executable, str(REPO_ROOT / "main.py"), str(path),
                    "--error-rate-threshold", threshold, "--no-html", "--json", "-",
                ], capture_output=True, text=True, cwd=directory)
                self.assertEqual(result.returncode, 0, result.stderr)
                payload = json.loads(result.stdout)
                self.assertEqual(payload["metadata"]["high_error_rate_threshold"],
                                 float(threshold))
                self.assertEqual("High Error Rate" in {item["type"] for item in
                                                       payload["anomalies"]}, expected)

    def test_advanced_security_anomalies(self):
        # 1. Test Sensitive file probing
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(url="/.env", status=404),
            log_line(url="/wp-config.php", status=403),
            log_line(url="/backup.sql", status=200),
            log_line(url="/.git/config", status=404),
        ]))
        anomalies = analyzer.detect_anomalies()
        types = {a["type"] for a in anomalies}
        self.assertIn("Sensitive file probing", types)

        # 2. Test Auth Brute Force
        analyzer_auth = NetworkLogAnalyzer(auth_failure_threshold=3)
        analyzer_auth.load_log_text("\n".join([
            log_line(ip="192.168.1.100", url="/login", status=401),
            log_line(ip="192.168.1.100", url="/login", status=401),
            log_line(ip="192.168.1.100", url="/admin", status=403),
            log_line(ip="192.168.1.200", url="/index.html", status=200),
        ]))
        anomalies_auth = analyzer_auth.detect_anomalies()
        auth_types = [a for a in anomalies_auth if a["type"] == "Potential Auth Brute Force"]
        self.assertEqual(len(auth_types), 1)
        self.assertEqual(auth_types[0]["ip"], "192.168.1.100")
        self.assertEqual(auth_types[0]["count"], 3)

        # 3. Test Data Exfiltration
        analyzer_exfil = NetworkLogAnalyzer(exfiltration_threshold=1000000)
        analyzer_exfil.load_log_text("\n".join([
            log_line(ip="10.0.0.99", url="/export/database.dump", size="1500000"),
            log_line(ip="10.0.0.99", url="/normal", size="500"),
        ]))
        anomalies_exfil = analyzer_exfil.detect_anomalies()
        exfil_types = [a for a in anomalies_exfil if a["type"] == "Potential Data Exfiltration"]
        self.assertEqual(len(exfil_types), 1)
        self.assertEqual(exfil_types[0]["bytes"], 1500000)
        self.assertEqual(exfil_types[0]["ip"], "10.0.0.99")

        # 4. Test invalid threshold raises
        with self.assertRaises(ValueError):
            NetworkLogAnalyzer(high_frequency_threshold=0)
        with self.assertRaises(ValueError):
            NetworkLogAnalyzer(auth_failure_threshold=0)

    def test_auth_failures_require_a_concentrated_window(self):
        analyzer = NetworkLogAnalyzer(auth_failure_threshold=3, auth_window_seconds=60)
        spaced = "\n".join([
            log_line(ip="192.0.2.9", status=401),
            log_line(ip="192.0.2.9", status=401).replace("13:55:36", "14:55:36"),
            log_line(ip="192.0.2.9", status=403).replace("13:55:36", "15:55:36"),
        ])
        analyzer.load_log_text(spaced)
        self.assertFalse(any(item["type"] == "Potential Auth Brute Force"
                             for item in analyzer.detect_anomalies()))
        concentrated = "\n".join([
            log_line(ip="192.0.2.9", status=401),
            log_line(ip="192.0.2.9", status=401).replace("13:55:36", "13:56:00"),
            log_line(ip="192.0.2.9", status=403).replace("13:55:36", "13:56:36"),
        ])
        analyzer.load_log_text(concentrated)
        findings = [item for item in analyzer.detect_anomalies()
                    if item["type"] == "Potential Auth Brute Force"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["count"], 3)
        self.assertEqual(findings[0]["window_seconds"], 60)
        self.assertEqual(findings[0]["start_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(findings[0]["end_utc"], "2000-10-10T20:56:36Z")
        with self.assertRaisesRegex(ValueError, "auth_window_seconds must be positive"):
            NetworkLogAnalyzer(auth_window_seconds=0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(concentrated, encoding="utf-8")
            json_path = Path(directory) / "report.json"
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path), "--no-html",
                "--auth-threshold", "3", "--auth-window", "60", "--json", str(json_path),
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(data["metadata"]["auth_window_seconds"], 60)
        self.assertTrue(any(item["type"] == "Potential Auth Brute Force"
                            for item in data["anomalies"]))

    def test_large_response_findings_rank_largest_ten(self):
        analyzer = NetworkLogAnalyzer(exfiltration_threshold=100)
        analyzer.load_log_text("\n".join(
            log_line(url=f"/download/{number}", size=str(number * 100))
            for number in range(1, 13)
        ))
        findings = [item for item in analyzer.detect_anomalies()
                    if item["type"] == "Potential Data Exfiltration"]
        self.assertEqual(len(findings), 10)
        self.assertEqual([item["bytes"] for item in findings],
                         [number * 100 for number in range(12, 2, -1)])
        self.assertEqual(findings[0]["url"], "/download/12")

    def test_large_response_findings_include_source_location(self):
        analyzer = NetworkLogAnalyzer(exfiltration_threshold=100)
        analyzer.load_log_texts([
            ("first.log", log_line(size="10")),
            ("second.log", log_line(size="10") + "\n" + log_line(size="200")),
        ])
        finding = next(item for item in analyzer.detect_anomalies()
                       if item["type"] == "Potential Data Exfiltration")
        self.assertEqual(finding["source_file"], "second.log")
        self.assertEqual(finding["line_number"], 2)
        self.assertEqual(finding["timestamp_utc"], "2000-10-10T20:55:36Z")
        with tempfile.TemporaryDirectory() as directory:
            csv_path = Path(directory) / "findings.csv"
            analyzer.export_csv(csv_path, only_anomalies=True)
            with csv_path.open(newline="", encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream))
        exported = next(row for row in rows if row["type"] == "Potential Data Exfiltration")
        self.assertEqual(exported["source_file"], "second.log")
        self.assertEqual(exported["line_number"], "2")

    def test_suspicious_request_findings_identify_client_ips(self):
        analyzer = NetworkLogAnalyzer()
        lines = [
            log_line(ip="192.0.2.1", url="/.env", status=404),
            log_line(ip="192.0.2.1", url="/.env", status=404),
            log_line(ip="198.51.100.2", url="/.git/config", status=404)
                .replace(AGENT, "curl/8.0"),
        ]
        analyzer.load_log_text("\n".join(lines))
        anomalies = analyzer.detect_anomalies()
        probes = [item for item in anomalies if item["type"] == "Sensitive file probing"]
        self.assertEqual([(item["ip"], item["count"]) for item in probes], [
            ("192.0.2.1", 2), ("198.51.100.2", 1),
        ])
        agents = [item for item in anomalies if item["type"] == "Suspicious User Agent"]
        self.assertEqual([(item["ip"], item["count"]) for item in agents], [
            ("198.51.100.2", 1),
        ])
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            json_path = Path(directory) / "report.json"
            csv_path = Path(directory) / "anomalies.csv"
            analyzer.export_report(html_path)
            analyzer.export_json(json_path)
            analyzer.export_csv(csv_path, only_anomalies=True)
            html = html_path.read_text(encoding="utf-8")
            json_anomalies = json.loads(json_path.read_text(encoding="utf-8"))["anomalies"]
            with csv_path.open(newline="", encoding="utf-8") as stream:
                csv_anomalies = list(csv.DictReader(stream))
        self.assertIn("ip: 198.51.100.2", html)
        self.assertEqual(len([item for item in json_anomalies if item["type"] == "Sensitive file probing"]), 2)
        self.assertEqual(len([item for item in csv_anomalies if item["type"] == "Sensitive file probing"]), 2)

    def test_sensitive_file_probes_match_decoded_path_with_query(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="192.0.2.1", url="/backup.sql?download=1", status=404),
            log_line(ip="192.0.2.1", url="/archive%2Etar.gz?x=1", status=404),
            log_line(ip="198.51.100.2", url="/search?q=/backup.sql", status=200),
        ]))
        probes = [item for item in analyzer.detect_anomalies()
                  if item["type"] == "Sensitive file probing"]
        self.assertEqual([(item["ip"], item["count"]) for item in probes],
                         [("192.0.2.1", 2)])

    def test_suspicious_url_findings_include_span_and_example_location(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_texts([
            ("first.log", "bad\n" + log_line(url="/.env?token=secret")
             .replace("13:55:36", "13:56:36")),
            ("second.log", log_line(url="/.git/config?token=private")),
        ])
        finding = next(item for item in analyzer.detect_anomalies()
                       if item["type"] == "Sensitive file probing")
        self.assertEqual(finding["count"], 2)
        self.assertEqual(finding["start_utc"], "2000-10-10T20:55:36Z")
        self.assertEqual(finding["end_utc"], "2000-10-10T20:56:36Z")
        self.assertEqual(finding["source_file"], "first.log")
        self.assertEqual(finding["line_number"], 2)
        self.assertEqual(finding["timestamp_utc"], "2000-10-10T20:56:36Z")
        self.assertNotIn("token=secret", analyzer.to_json())
        rows = list(csv.DictReader(analyzer.to_csv(only_anomalies=True).splitlines()))
        exported = next(row for row in rows if row["type"] == "Sensitive file probing")
        self.assertEqual(exported["source_file"], "first.log")
        self.assertEqual(exported["line_number"], "2")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            analyzer.export_report(path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("source_file: first.log", html)
        self.assertNotIn("token=secret", html)

    def test_filter_logs(self):
        with self.assertRaises(ValueError):
            NetworkLogAnalyzer().filter_logs(ip="127.0.0.1")

        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text("\n".join([
            log_line(ip="10.0.0.1", url="/api/v1/users", status=200, size="100"),
            log_line(ip="10.0.0.1", url="/api/v1/posts", status=201, size="200"),
            log_line(ip="10.0.0.2", url="/login", status=401, size="50"),
            log_line(ip="10.0.0.3", url="/admin", status=403, size="60"),
            log_line(ip="10.0.0.4", url="/server-error", status=500, size="300"),
        ]))

        # Filter by IP
        f_ip = analyzer.filter_logs(ip="10.0.0.1")
        self.assertEqual(len(f_ip.df), 2)
        self.assertEqual(f_ip.generate_traffic_report()["total_requests"], 2)

        # Filter by status exact
        f_status = analyzer.filter_logs(status=500)
        self.assertEqual(len(f_status.df), 1)

        # Filter by status list
        f_status_list = analyzer.filter_logs(status=[401, 403])
        self.assertEqual(len(f_status_list.df), 2)

        # Filter by status range tuple (400, 499)
        f_status_range = analyzer.filter_logs(status=(400, 499))
        self.assertEqual(len(f_status_range.df), 2)
        with self.assertRaisesRegex(ValueError, "status range must be"):
            analyzer.filter_logs(status=(599, 500))

        # Filter by URL pattern
        f_url = analyzer.filter_logs(url_pattern=r"^/api/")
        self.assertEqual(len(f_url.df), 2)

        # Filter by error status
        f_err = analyzer.filter_logs(is_error=True)
        self.assertEqual(len(f_err.df), 3)

        # Filter by method
        f_method = analyzer.filter_logs(method="get")
        self.assertEqual(len(f_method.df), 5)
        f_post = analyzer.filter_logs(method="post")
        self.assertEqual(len(f_post.df), 0)

        with self.assertRaisesRegex(ValueError, "start_date must be at or before end_date"):
            analyzer.filter_logs(start_date="2000-10-11", end_date="2000-10-10")

    def test_cli_date_range_and_errors_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text("\n".join([
                log_line(status=200),
                log_line(status=404).replace("13:55:36", "13:55:37"),
                log_line(status=500).replace("13:55:36", "14:55:36"),
            ]), encoding="utf-8")
            report_path = Path(directory) / "filtered.json"
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--start-date", "2000-10-10T20:55:36Z",
                "--end-date", "2000-10-10T20:55:37Z",
                "--errors-only", "--json", str(report_path),
                "--output", str(Path(directory) / "filtered.html"),
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            report = json.loads(report_path.read_text(encoding="utf-8"))["summary"]
            self.assertEqual(report["total_requests"], 1)
            self.assertEqual(report["status_distribution"], {"404": 1})

    def test_cli_expands_rotated_log_glob_in_order(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "access.log").write_text(log_line(status=200), encoding="utf-8")
            with gzip.open(root / "access.log.1.gz", "wt", encoding="utf-8") as stream:
                stream.write(log_line(status=500))
            report_path = root / "report.json"
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(root / "access.log*"),
                "--no-html", "--json", str(report_path),
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            data = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["total_requests"], 2)
            self.assertEqual(data["metadata"]["source_files"],
                             [str(root / "access.log"), str(root / "access.log.1.gz")])
            overlapping = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(root / "access.log"),
                str(root / "access.log*"), "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(overlapping.returncode, 0, overlapping.stderr)
            overlap_data = json.loads(overlapping.stdout)
            self.assertEqual(overlap_data["summary"]["total_requests"], 2)
            self.assertEqual(overlap_data["metadata"]["source_files"],
                             [str(root / "access.log"), str(root / "access.log.1.gz")])
            missing = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(root / "missing*"),
                "--no-html",
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("no log files match pattern", missing.stdout)

    def test_cli_recursive_glob_loads_nested_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / "archive" / "older"
            nested.mkdir(parents=True)
            current = root / "access.log"
            older = nested / "access.log"
            current.write_text(log_line(status=200), encoding="utf-8")
            older.write_text(log_line(status=500), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(root / "**" / "access.log"),
                "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["summary"]["total_requests"], 2)
            self.assertEqual(set(report["metadata"]["source_files"]),
                             {str(current), str(older)})
            broad = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(root / "**"),
                "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(broad.returncode, 0, broad.stderr)
            self.assertEqual(json.loads(broad.stdout)["summary"]["total_requests"], 2)
            directory_input = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(nested), "--no-html",
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(directory_input.returncode, 0)
            self.assertIn("log input is a directory", directory_input.stdout)

    def test_cli_streams_clean_json_to_standard_output(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), "-", "--no-html",
                "--json", "-", "--errors-only",
            ], input=log_line(status=200) + "\n" + log_line(status=503),
                capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual(data["summary"]["total_requests"], 1)
            self.assertEqual(data["summary"]["status_distribution"], {"503": 1})
            self.assertIn("Applied filters", result.stderr)
            self.assertFalse((Path(directory) / "log_analysis_report.html").exists())

    def test_cli_streams_one_csv_report_to_standard_output(self):
        with tempfile.TemporaryDirectory() as directory:
            base = [sys.executable, str(REPO_ROOT / "main.py"), "-", "--no-html"]
            lines = log_line(status=200) + "\n" + log_line(url="/.env", status=404)
            rows_result = subprocess.run(base + ["--errors-only", "--csv", "-"],
                                         input=lines, capture_output=True, text=True,
                                         cwd=directory)
            self.assertEqual(rows_result.returncode, 0, rows_result.stderr)
            rows = list(csv.DictReader(rows_result.stdout.splitlines()))
            self.assertEqual([row["status"] for row in rows], ["404"])
            self.assertIn("Applied filters", rows_result.stderr)
            findings_result = subprocess.run(base + ["--anomalies-csv", "-"],
                                             input=lines, capture_output=True, text=True,
                                             cwd=directory)
            self.assertEqual(findings_result.returncode, 0, findings_result.stderr)
            findings = list(csv.DictReader(findings_result.stdout.splitlines()))
            self.assertTrue(any(row["type"] == "Sensitive file probing" for row in findings))
            conflict = subprocess.run(base + ["--json", "-", "--csv", "-"],
                                      input=lines, capture_output=True, text=True,
                                      cwd=directory)
            self.assertNotEqual(conflict.returncode, 0)
            self.assertIn("only one report can use standard output", conflict.stderr)

    def test_cli_can_signal_anomalies_after_exporting_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "access.log"
            report_path = root / "report.json"
            path.write_text(log_line(status=200), encoding="utf-8")
            command = [sys.executable, str(REPO_ROOT / "main.py"), str(path),
                       "--no-html", "--json", str(report_path), "--fail-on-anomaly"]
            clean = subprocess.run(command, capture_output=True, text=True, cwd=directory)
            self.assertEqual(clean.returncode, 0, clean.stderr + clean.stdout)
            path.write_text(log_line(status=503), encoding="utf-8")
            flagged = subprocess.run(command, capture_output=True, text=True, cwd=directory)
            self.assertEqual(flagged.returncode, 2, flagged.stderr + flagged.stdout)
            self.assertTrue(json.loads(report_path.read_text(encoding="utf-8"))["anomalies"])

    def test_cli_can_signal_malformed_original_input_after_filtering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "access.log"
            report_path = root / "report.json"
            command = [sys.executable, str(REPO_ROOT / "main.py"), str(path),
                       "--filter-status", "200", "--no-html", "--json", str(report_path),
                       "--fail-on-malformed"]
            path.write_text(log_line(status=200), encoding="utf-8")
            clean = subprocess.run(command, capture_output=True, text=True, cwd=directory)
            self.assertEqual(clean.returncode, 0, clean.stderr + clean.stdout)
            path.write_text(log_line(status=200) + "\nbad line\n", encoding="utf-8")
            malformed = subprocess.run(command, capture_output=True, text=True,
                                       cwd=directory)
            self.assertEqual(malformed.returncode, 3, malformed.stderr + malformed.stdout)
            self.assertIn("Malformed lines in original input: 1", malformed.stdout)
            self.assertEqual(json.loads(report_path.read_text(encoding="utf-8"))
                             ["summary"]["total_requests"], 1)

    def test_exclude_status_range_is_inclusive_and_validated(self):
        lines = "\n".join(log_line(status=status)
                          for status in (200, 399, 400, 404, 429, 500, 599))
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(exclude_status_range=(400, 429))
                         .df["status"].tolist(), [200, 399, 500, 599])
        self.assertEqual(analyzer.filter_logs(exclude_status_range=[400, 429],
                                              status=(400, 599))
                         .df["status"].tolist(), [500, 599])
        for bounds in ((429, 400), (99, 400), (500, 600), (True, 429), (400,)):
            with self.subTest(bounds=bounds), self.assertRaisesRegex(ValueError, "exclude_status_range"):
                analyzer.filter_logs(exclude_status_range=bounds)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            base = [sys.executable, str(REPO_ROOT / "main.py"), str(path),
                    "--no-html", "--json", "-"]
            result = subprocess.run(base + ["--exclude-status-range", "400", "429"],
                                    capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 4)
            invalid = subprocess.run(base + ["--exclude-status-range", "429", "400"],
                                     capture_output=True, text=True, cwd=directory)
            self.assertEqual(invalid.returncode, 1)
            self.assertIn("exclude_status_range", invalid.stderr)

    def test_cli_inclusive_status_range(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text("\n".join([
                log_line(status=404), log_line(status=500), log_line(status=503),
            ]), encoding="utf-8")
            report_path = Path(directory) / "errors.json"
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--filter-status-range", "500", "599", "--no-html", "--json", str(report_path),
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            summary = json.loads(report_path.read_text(encoding="utf-8"))["summary"]
            self.assertEqual(summary["total_requests"], 2)
            self.assertEqual(summary["status_distribution"], {"500": 1, "503": 1})
            invalid = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--filter-status-range", "599", "500", "--no-html",
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn("status range must be", invalid.stdout)

    def test_cli_standard_input_labels_exported_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            json_path = Path(directory) / "piped.json"
            csv_path = Path(directory) / "piped.csv"
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), "-",
                "--json", str(json_path), "--csv", str(csv_path),
                "--output", str(Path(directory) / "piped.html"),
            ], input=log_line() + "\nbad line\n", capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["metadata"]["source_files"], ["<stdin>"])
            self.assertEqual(data["summary"]["total_requests"], 1)
            self.assertEqual(data["summary"]["malformed_lines"], 1)
            self.assertIn("<stdin>", csv_path.read_text(encoding="utf-8"))

            mixed = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), "-", "access.log",
            ], input=log_line(), capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(mixed.returncode, 0)
            self.assertIn("must be the only log source", mixed.stdout)

    def test_anomaly_json_exports_findings_without_full_summary(self):
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(log_line(url="/.env", status=404))
        findings = json.loads(analyzer.to_anomalies_json())
        self.assertIn("Sensitive file probing", {item["type"] for item in findings})
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "access.log"
            output = Path(directory) / "findings.json"
            source.write_text(log_line(url="/.env", status=404), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(source),
                "--no-html", "--anomalies-json", str(output),
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            exported = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual({item["type"] for item in exported},
                             {item["type"] for item in findings})
            streamed = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(source),
                "--no-html", "--anomalies-json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(streamed.returncode, 0, streamed.stderr)
            self.assertEqual(json.loads(streamed.stdout), exported)
            conflict = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(source),
                "--no-html", "--json", "-", "--anomalies-json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(conflict.returncode, 0)
            self.assertIn("only one report can use standard output", conflict.stderr)
        analyzer.load_log_text(log_line(status=200))
        self.assertEqual(json.loads(analyzer.to_anomalies_json()), [])

    def test_cli_anomaly_csv_has_readable_rows_and_empty_header(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text("\n".join([
                log_line(ip="192.0.2.8", status=401),
                log_line(ip="192.0.2.8", status=401),
            ]), encoding="utf-8")
            findings = Path(directory) / "findings.csv"
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--auth-threshold", "2", "--anomalies-csv", str(findings),
                "--output", str(Path(directory) / "report.html"),
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            with findings.open(newline="", encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream))
            brute_force = [row for row in rows if row["type"] == "Potential Auth Brute Force"]
            self.assertEqual(len(brute_force), 1)
            self.assertEqual(brute_force[0]["ip"], "192.0.2.8")
            self.assertEqual(brute_force[0]["count"], "2")

            clean = NetworkLogAnalyzer()
            clean.load_log_text(log_line())
            clean.export_csv(findings, only_anomalies=True)
            with findings.open(newline="", encoding="utf-8") as stream:
                reader = csv.DictReader(stream)
                self.assertEqual(list(reader), [])
                self.assertIn("type", reader.fieldnames)
                self.assertIn("severity", reader.fieldnames)

    def test_cli_no_html_keeps_machine_only_runs_file_free(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(log_line(), encoding="utf-8")
            json_path = Path(directory) / "report.json"
            csv_path = Path(directory) / "rows.csv"
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--no-html", "--json", str(json_path), "--csv", str(csv_path),
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertTrue(json_path.exists())
            self.assertTrue(csv_path.exists())
            self.assertFalse((Path(directory) / "log_analysis_report.html").exists())
            self.assertNotIn("HTML report written", result.stdout)

            conflict = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--no-html", "--output", "other.html",
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(conflict.returncode, 0)
            self.assertIn("cannot be used with --output", conflict.stderr)

    def test_cli_refuses_report_paths_that_overwrite_inputs_or_each_other(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "access.log"
            original = log_line()
            path.write_text(original, encoding="utf-8")
            for extra in (("--no-html", "--json", str(path)),
                          ("--output", str(path)),
                          ("--no-html", "--json", "report.json", "--csv", "report.json")):
                result = subprocess.run([
                    sys.executable, str(REPO_ROOT / "main.py"), str(path), *extra,
                ], capture_output=True, text=True, cwd=directory)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Error:", result.stdout)
                self.assertEqual(path.read_text(encoding="utf-8"), original)
            self.assertFalse((root / "report.json").exists())

            default_output = root / "log_analysis_report.html"
            default_output.write_text(original, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(default_output),
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("report output would overwrite an input log file", result.stdout)
            self.assertEqual(default_output.read_text(encoding="utf-8"), original)

    def test_cli_refuses_hardlinked_input_and_output_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "access.log"
            original = log_line()
            source.write_text(original, encoding="utf-8")
            input_alias = root / "report.json"
            os.link(source, input_alias)
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(source),
                "--no-html", "--json", str(input_alias),
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("report output would overwrite an input log file", result.stdout)
            self.assertEqual(source.read_text(encoding="utf-8"), original)

            first = root / "first.json"
            second = root / "second.csv"
            first.write_text("sentinel", encoding="utf-8")
            os.link(first, second)
            conflict = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(source),
                "--no-html", "--json", str(first), "--csv", str(second),
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(conflict.returncode, 0)
            self.assertIn("report output paths must be distinct", conflict.stdout)
            self.assertEqual(first.read_text(encoding="utf-8"), "sentinel")

    def test_cli_filters_known_and_unknown_response_sizes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text("\n".join([
                log_line(url="/unknown", size="-"),
                log_line(url="/zero", size="0"),
                log_line(url="/positive", size="100"),
            ]), encoding="utf-8")
            for option, expected in (("--known-size-only", 2),
                                     ("--unknown-size-only", 1)):
                result = subprocess.run([
                    sys.executable, str(REPO_ROOT / "main.py"), str(path), option,
                    "--no-html", "--json", "-",
                ], capture_output=True, text=True, cwd=directory)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], expected)
            conflict = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--known-size-only", "--unknown-size-only", "--no-html",
            ], capture_output=True, text=True, cwd=directory)
            self.assertNotEqual(conflict.returncode, 0)
            self.assertIn("not allowed with argument", conflict.stderr)

    def test_response_byte_range_filters_only_known_sizes(self):
        lines = "\n".join([
            log_line(url="/unknown", size="-"),
            log_line(url="/zero", size="0"),
            log_line(url="/middle", size="100"),
            log_line(url="/large", size="200"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(min_response_bytes=0,
                                              max_response_bytes=100).df["url"].tolist(),
                         ["/zero", "/middle"])
        self.assertEqual(analyzer.filter_logs(min_response_bytes=100).df["url"].tolist(),
                         ["/middle", "/large"])
        for bounds in ({"min_response_bytes": -1}, {"max_response_bytes": 1.5},
                       {"min_response_bytes": 201, "max_response_bytes": 200}):
            with self.assertRaises(ValueError):
                analyzer.filter_logs(**bounds)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--min-response-bytes", "0", "--max-response-bytes", "100",
                "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["top_urls"],
                             {"/zero": 1, "/middle": 1})

    def test_exact_ip_exclusion_filters_api_and_cli(self):
        lines = "\n".join([
            log_line(ip="192.0.2.1", url="/health"),
            log_line(ip="198.51.100.2", url="/real"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        excluded = analyzer.filter_logs(exclude_ip="192.0.2.1")
        self.assertEqual(excluded.df["url"].tolist(), ["/real"])
        self.assertEqual(analyzer.generate_traffic_report()["total_requests"], 2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-ip", "192.0.2.1", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["top_ips"],
                             {"198.51.100.2": 1})

    def test_cidr_filter_selects_ipv4_and_ipv6_networks(self):
        lines = "\n".join([
            log_line(ip="192.0.2.1"),
            log_line(ip="192.0.2.200"),
            log_line(ip="198.51.100.2"),
            log_line(ip="2001:db8::1"),
            log_line(ip="client.example"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(ip_cidr="192.0.2.42/24")
                         .df["ip"].tolist(), ["192.0.2.1", "192.0.2.200"])
        self.assertEqual(analyzer.filter_logs(ip_cidr="2001:db8::/32")
                         .df["ip"].tolist(), ["2001:db8::1"])
        with self.assertRaisesRegex(ValueError, "invalid IP network"):
            analyzer.filter_logs(ip_cidr="not-a-network")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--filter-cidr", "2001:db8::/32", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["top_ips"],
                             {"2001:db8::1": 1})

    def test_exclude_cidr_keeps_other_clients_and_combines_with_included_network(self):
        lines = "\n".join([
            log_line(ip="192.0.2.1"), log_line(ip="192.0.2.200"),
            log_line(ip="198.51.100.2"), log_line(ip="2001:db8::1"),
            log_line(ip="client.example"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(exclude_cidr="192.0.2.42/24")
                         .df["ip"].tolist(),
                         ["198.51.100.2", "2001:db8::1", "client.example"])
        self.assertEqual(analyzer.filter_logs(exclude_cidr="2001:db8::/32")
                         .df["ip"].tolist(),
                         ["192.0.2.1", "192.0.2.200", "198.51.100.2", "client.example"])
        self.assertEqual(analyzer.filter_logs(ip_cidr="192.0.2.0/24",
                                              exclude_cidr="192.0.2.0/25")
                         .df["ip"].tolist(), ["192.0.2.200"])
        with self.assertRaisesRegex(ValueError, "invalid IP network"):
            analyzer.filter_logs(exclude_cidr="bad-network")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-cidr", "192.0.2.0/24", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 3)

    def test_exclude_source_keeps_other_input_files(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first.log"
            second = Path(directory) / "second.log"
            first.write_text(log_line(status=200), encoding="utf-8")
            second.write_text(log_line(status=503), encoding="utf-8")
            analyzer = NetworkLogAnalyzer()
            analyzer.load_log_files([first, second])
            filtered = analyzer.filter_logs(exclude_source_file=str(first))
            self.assertEqual(filtered.df["status"].tolist(), [503])
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(first), str(second),
                "--exclude-source", str(first), "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["status_distribution"],
                             {"503": 1})

    def test_exclude_status_family_keeps_other_http_classes(self):
        lines = "\n".join(log_line(status=status)
                         for status in (200, 301, 404, 429, 503))
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(exclude_status_family="4xx")
                         .df["status"].tolist(), [200, 301, 503])
        self.assertEqual(analyzer.filter_logs(exclude_status_family="5XX")
                         .df["status"].tolist(), [200, 301, 404, 429])
        with self.assertRaisesRegex(ValueError, "exclude_status_family"):
            analyzer.filter_logs(exclude_status_family="6xx")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-status-family", "4xx", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 3)

    def test_exclude_path_prefix_removes_matching_paths_without_queries(self):
        lines = "\n".join([
            log_line(url="/health/live?token=one"),
            log_line(url="/health/ready"),
            log_line(url="/healthy"),
            log_line(url="/api?next=/health/live"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(exclude_path_prefix="/health/")
                         .df["url"].tolist(),
                         ["/healthy", "/api?next=/health/live"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-path-prefix", "/health/", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 2)

    def test_path_prefix_filter_matches_literal_paths_without_queries(self):
        lines = "\n".join([
            log_line(url="/api/one?token=one"),
            log_line(url="/api/two?token=two"),
            log_line(url="/apian"),
            log_line(url="/other?next=/api/three"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(path_prefix="/api/")
                         .df["url"].tolist(),
                         ["/api/one?token=one", "/api/two?token=two"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--filter-path-prefix", "/api/", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 2)

    def test_exclude_method_keeps_other_http_methods(self):
        lines = "\n".join([
            log_line().replace('"GET ', '"OPTIONS '),
            log_line().replace('"GET ', '"POST '),
            log_line(),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(exclude_method="options")
                         .df["method"].tolist(), ["POST", "GET"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-method", "OPTIONS", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["method_distribution"],
                             {"POST": 1, "GET": 1})

    def test_exclude_exact_status_keeps_other_responses(self):
        lines = "\n".join(log_line(status=status)
                         for status in (200, 404, 429, 503))
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(exclude_status=404)
                         .df["status"].tolist(), [200, 429, 503])
        self.assertEqual(analyzer.filter_logs(status_family="4xx", exclude_status=404)
                         .df["status"].tolist(), [429])
        with self.assertRaisesRegex(ValueError, "exclude_status must be"):
            analyzer.filter_logs(exclude_status=700)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-status", "404", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 3)

    def test_status_family_filter_selects_http_class(self):
        lines = "\n".join(log_line(status=status)
                         for status in (200, 204, 301, 404, 500, 503))
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(status_family="2xx")
                         .df["status"].tolist(), [200, 204])
        self.assertEqual(analyzer.filter_logs(status_family="5XX")
                         .df["status"].tolist(), [500, 503])
        self.assertEqual(analyzer.filter_logs(status_family="5xx", status=503)
                         .df["status"].tolist(), [503])
        with self.assertRaisesRegex(ValueError, "status_family must be"):
            analyzer.filter_logs(status_family="6xx")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--filter-status-family", "5xx", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["status_distribution"],
                             {"500": 1, "503": 1})

    def test_exact_referrer_host_filter_matches_host_only(self):
        lines = "\n".join([
            log_line(url="/one").replace('"-" "', '"https://example.com/a?q=one" "'),
            log_line(url="/two").replace('"-" "', '"https://EXAMPLE.com/b?q=two" "'),
            log_line(url="/other").replace('"-" "', '"https://elsewhere.test/a" "'),
            log_line(url="/none"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(referrer_host_filter="EXAMPLE.COM")
                         .df["url"].tolist(), ["/one", "/two"])
        self.assertEqual(analyzer.filter_logs(referrer_host_filter="(none)")
                         .df["url"].tolist(), ["/none"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--filter-referrer-host", "example.com", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["top_urls"],
                             {"/one": 1, "/two": 1})


    def test_exclude_referrer_host_matches_host_only(self):
        lines = "\n".join([
            log_line(url="/one").replace('"-" "', '"https://example.com/a?q=one" "'),
            log_line(url="/two").replace('"-" "', '"https://EXAMPLE.com/b?q=two" "'),
            log_line(url="/other").replace('"-" "', '"https://elsewhere.test/a" "'),
            log_line(url="/relative").replace('"-" "', '"relative" "'),
            log_line(url="/none"),
        ])
        analyzer = NetworkLogAnalyzer()
        analyzer.load_log_text(lines)
        self.assertEqual(analyzer.filter_logs(exclude_referrer_host="EXAMPLE.COM")
                         .df["url"].tolist(), ["/other", "/relative", "/none"])
        self.assertEqual(analyzer.filter_logs(exclude_referrer_host="(none)")
                         .generate_traffic_report()["total_requests"], 4)
        self.assertEqual(analyzer.filter_logs(exclude_referrer_host="(no host)")
                         .generate_traffic_report()["total_requests"], 4)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            path.write_text(lines, encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(REPO_ROOT / "main.py"), str(path),
                "--exclude-referrer-host", "example.com", "--no-html", "--json", "-",
            ], capture_output=True, text=True, cwd=directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["summary"]["total_requests"], 3)


if __name__ == "__main__":
    unittest.main()
