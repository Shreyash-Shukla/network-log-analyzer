"""Parse Apache/Nginx access logs and summarize suspicious traffic."""

import bz2
from collections import Counter
import csv
from datetime import datetime, timezone, timedelta
import gzip
from html import escape
import ipaddress
from io import StringIO
import json
import lzma
import os
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

import pandas as pd
import plotly.express as px


# Accept common and combined log formats, including "-" response sizes.
LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^]]+)\] '
    r'"(?:(?P<method>\S+) (?P<url>\S+) (?P<protocol>\S+)|-)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:\\.|[^"\\])*)" "(?P<user_agent>(?:\\.|[^"\\])*)")?$'
)
SUSPICIOUS_PATTERNS = {
    "Directory traversal": re.compile(r'\.\.[/\\]'),
    "Cross-site scripting": re.compile(r'<script\b', re.I),
    "SQL injection": re.compile(r'\bunion\s+select\b|\bor\s+[^&]*=', re.I),
    "Command execution": re.compile(r'\bcmd\.exe\b|[?&]cmd=', re.I),
    "Sensitive file probing": re.compile(
        r'(?:^|/)(?:\.env|\.git|\.aws|\.ssh|wp-config\.php|web\.config|phpinfo\.php|phpmyadmin)(?:/|\?|$)|'
        r'\.(?:sql|bak|backup|old|swp|tar\.gz)$',
        re.I
    ),
}
MAX_MALFORMED_SAMPLES = 20
MAX_RESPONSE_BYTES = (1 << 63) - 1
INVALID_UTF8_PATTERN = re.compile(r"[\udc80-\udcff]")
COMPRESSED_OPENERS = {".gz": gzip.open, ".bz2": bz2.open, ".xz": lzma.open}
TRAFFIC_CSV_METRICS = (
    "requests", "unique_ips", "unique_paths", "bot_requests", "bot_request_rate",
    "errors", "error_rate", "bytes", "rate_limited", "redirects", "client_errors",
    "client_error_rate", "server_errors", "server_error_rate", "auth_failures",
)
SUMMARY_CSV_COLUMNS = {
    "hourly_traffic": ("hour_start_utc",) + TRAFFIC_CSV_METRICS,
    "daily_traffic": ("date_utc",) + TRAFFIC_CSV_METRICS,
    "source_summaries": (
        "source_file", "valid_requests", "unique_ips", "unique_paths", "bot_requests",
        "malformed_lines", "total_bytes", "errors", "client_errors", "server_errors",
        "auth_failures", "rate_limited", "redirects", "error_rate",
        "known_size_responses", "unknown_size_responses", "response_size_coverage",
        "first_request_utc", "last_request_utc", "first_error_utc", "last_error_utc",
        "malformed_rate", "bot_request_rate", "byte_share", "error_share",
    ),
    "top_error_ips": (
        "ip", "errors", "error_share", "client_errors", "server_errors",
        "auth_failures", "unique_error_paths", "requests", "error_rate",
        "first_error_utc", "last_error_utc",
    ),
    "top_error_paths": (
        "path", "errors", "error_share", "client_errors", "server_errors",
        "auth_failures", "requests", "error_rate", "unique_error_ips",
        "first_error_utc", "last_error_utc",
    ),
    "source_status_distributions": ("source_file", "status", "requests"),
    "source_top_ips": ("source_file", "ip", "requests"),
    "source_top_paths": ("source_file", "path", "requests"),
    "source_top_bandwidth_ips": ("source_file", "ip", "response_bytes"),
    "source_top_bandwidth_paths": ("source_file", "path", "response_bytes"),
    "source_top_error_paths": ("source_file", "path", "errors"),
    "source_top_user_agents": ("source_file", "user_agent", "requests"),
    "source_top_referrer_hosts": ("source_file", "referrer_host", "requests"),
    "source_query_summaries": ("source_file", "query_requests", "query_request_rate"),
    "source_size_percentiles": ("source_file", "p50_response_bytes", "p95_response_bytes"),
}
SOURCE_CSV_FIELDS = {
    "source_status_distributions": ("status", "requests"),
    "source_top_ips": ("ip", "requests"),
    "source_top_paths": ("path", "requests"),
    "source_top_bandwidth_ips": ("ip", "response_bytes"),
    "source_top_bandwidth_paths": ("path", "response_bytes"),
    "source_top_error_paths": ("path", "errors"),
    "source_top_user_agents": ("user_agent", "requests"),
    "source_top_referrer_hosts": ("referrer_host", "requests"),
}


def format_bytes(num_bytes):
    """Format byte counts into human-readable binary units (B, KiB, MiB, GiB, TiB)."""
    if num_bytes is None or num_bytes < 0:
        return "0 B"
    units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
    unit_idx = 0
    val = float(num_bytes)
    while val >= 1024.0 and unit_idx < len(units) - 1:
        val /= 1024.0
        unit_idx += 1
    if unit_idx == 0:
        return f"{int(val)} {units[unit_idx]}"
    return f"{val:.2f} {units[unit_idx]}"


def format_peak_count(item, period_key, count_key, label):
    """Describe an observed peak period for text reports and the dashboard."""
    if item is None:
        return "N/A"
    count = item[count_key]
    return f"{item[period_key]} · {count:,} {label if count != 1 else label.removesuffix('s')}"


def top_values_by_source(frame, column, source_names, limit=5):
    """Count the most common values in each source, with stable alphabetical ties."""
    result = {}
    for name in dict.fromkeys(source_names):
        counts = frame.loc[frame["source_file"] == name, column].value_counts()
        ranked = sorted(counts.items(), key=lambda item: (-item[1], str(item[0])))[:limit]
        result[name] = {str(value): int(count) for value, count in ranked}
    return result


def top_bytes_by_source(frame, column, source_names, limit=5):
    """Rank measured response bytes within each source without integer overflow."""
    result = {}
    for name in dict.fromkeys(source_names):
        totals = frame.loc[frame["source_file"] == name].groupby(column)["size_sum"].sum()
        ranked = sorted(((str(value), int(total)) for value, total in totals.items()
                         if total > 0), key=lambda item: (-item[1], item[0]))[:limit]
        result[name] = dict(ranked)
    return result


def request_path(target):
    """Group request targets by path without retaining query parameter values."""
    try:
        return urlsplit(target).path or "/"
    except ValueError:
        return target.partition("?")[0]


def report_url(target):
    """Keep request targets useful without exposing credentials, queries, or fragments."""
    before_fragment, fragment_separator, _ = target.partition("#")
    path, query_separator, _ = before_fragment.partition("?")
    path = re.sub(r"^([A-Za-z][A-Za-z0-9+.-]*://)[^/?#]*@", r"\1", path)
    return (path + ("?[redacted]" if query_separator else "")
            + ("#[redacted]" if fragment_separator else ""))


def referrer_host(referer):
    """Return a referrer host without exposing URL paths or query values."""
    if referer == "-":
        return "(none)"
    try:
        return urlsplit(referer).hostname or "(no host)"
    except ValueError:
        return "(no host)"


def safe_csv_cell(value):
    """Keep untrusted text from being interpreted as a spreadsheet formula."""
    if isinstance(value, str):
        leading = value.lstrip(" \t\r\n")
        if leading and leading[0] in "=+-@" and leading != "-":
            return "'" + value
    return value


def busiest_window(timestamps, window_seconds):
    """Return the largest inclusive rolling window of timestamps."""
    times = sorted(timestamps)
    left = 0
    best_count = 0
    best_start = best_end = None
    window = timedelta(seconds=window_seconds)
    for right, end in enumerate(times):
        while end - times[left] > window:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count = count
            best_start, best_end = times[left], end
    return best_count, best_start, best_end


def unique_file_paths(paths):
    """Keep the first name for each file, including hard-linked aliases."""
    unique = []
    normalized = set()
    for path in paths:
        resolved = os.path.normcase(os.path.realpath(path))
        if resolved in normalized:
            continue
        if any(os.path.exists(path) and os.path.exists(previous)
               and os.path.samefile(path, previous) for previous in unique):
            continue
        normalized.add(resolved)
        unique.append(path)
    return unique


class NetworkLogAnalyzer:
    def __init__(self, log_file_path=None, high_frequency_threshold=100,
                 auth_failure_threshold=None, exfiltration_threshold=10 * 1024 * 1024,
                 burst_threshold=100, burst_window_seconds=60, auth_window_seconds=600,
                 high_error_rate_threshold=0.1, not_found_threshold=20,
                 not_found_window_seconds=300, server_error_threshold=10,
                 server_error_window_seconds=300, ip_error_rate_threshold=0.5,
                 ip_error_min_requests=20, rate_limit_threshold=10,
                 rate_limit_window_seconds=300,
                 suspicious_user_agent_max_length=20):
        if high_frequency_threshold < 1:
            raise ValueError("high_frequency_threshold must be positive")
        self.log_file_path = log_file_path
        self.high_frequency_threshold = high_frequency_threshold
        if (isinstance(suspicious_user_agent_max_length, bool)
                or not isinstance(suspicious_user_agent_max_length, int)
                or suspicious_user_agent_max_length < 1):
            raise ValueError("suspicious_user_agent_max_length must be a positive integer")
        self.suspicious_user_agent_max_length = suspicious_user_agent_max_length
        self.auth_failure_threshold = (
            auth_failure_threshold if auth_failure_threshold is not None
            else max(2, min(10, high_frequency_threshold))
        )
        if self.auth_failure_threshold < 1:
            raise ValueError("auth_failure_threshold must be positive")
        if auth_window_seconds < 1:
            raise ValueError("auth_window_seconds must be positive")
        self.auth_window_seconds = auth_window_seconds
        if exfiltration_threshold < 1:
            raise ValueError("exfiltration_threshold must be positive")
        self.exfiltration_threshold = exfiltration_threshold
        if burst_threshold < 1 or burst_window_seconds < 1:
            raise ValueError("burst threshold and window must be positive")
        self.burst_threshold = burst_threshold
        self.burst_window_seconds = burst_window_seconds
        if (isinstance(high_error_rate_threshold, bool)
                or not isinstance(high_error_rate_threshold, (int, float))
                or not 0 <= high_error_rate_threshold <= 1):
            raise ValueError("high_error_rate_threshold must be between 0 and 1")
        self.high_error_rate_threshold = float(high_error_rate_threshold)
        if not_found_threshold < 1 or not_found_window_seconds < 1:
            raise ValueError("404 burst threshold and window must be positive")
        self.not_found_threshold = not_found_threshold
        self.not_found_window_seconds = not_found_window_seconds
        if server_error_threshold < 1 or server_error_window_seconds < 1:
            raise ValueError("5xx burst threshold and window must be positive")
        self.server_error_threshold = server_error_threshold
        self.server_error_window_seconds = server_error_window_seconds
        if (isinstance(ip_error_rate_threshold, bool)
                or not isinstance(ip_error_rate_threshold, (int, float))
                or not 0 <= ip_error_rate_threshold <= 1):
            raise ValueError("ip_error_rate_threshold must be between 0 and 1")
        if isinstance(ip_error_min_requests, bool) or not isinstance(ip_error_min_requests, int) or ip_error_min_requests < 1:
            raise ValueError("ip_error_min_requests must be a positive integer")
        self.ip_error_rate_threshold = float(ip_error_rate_threshold)
        self.ip_error_min_requests = ip_error_min_requests
        if rate_limit_threshold < 1 or rate_limit_window_seconds < 1:
            raise ValueError("429 burst threshold and window must be positive")
        self.rate_limit_threshold = rate_limit_threshold
        self.rate_limit_window_seconds = rate_limit_window_seconds
        self.df = None
        self.malformed_lines = 0
        self.malformed_samples = []
        self.malformed_reasons = Counter()
        self.anomalies = []
        self.source_files = []
        self.source_malformed = {}
        self.source_malformed_reasons = {}

    def load_log_file(self, file_path=None):
        """Load a UTF-8 access log, including .gz, .bz2, and .xz files."""
        if file_path is not None:
            self.log_file_path = file_path
        if not self.log_file_path:
            raise ValueError("Please provide a log file path")
        path = self.log_file_path
        opener = COMPRESSED_OPENERS.get(Path(path).suffix.lower(), open)
        with opener(path, mode="rt", encoding="utf-8", errors="surrogateescape") as stream:
            result = self._load_lines(stream, source_file=str(path))
        self.source_files = [str(path)]
        self.source_malformed = {str(path): self.malformed_lines}
        self.source_malformed_reasons = {str(path): self.malformed_reasons.copy()}
        return result

    def load_log_files(self, paths):
        """Combine access logs while retaining each row's source and line number."""
        paths = list(paths)
        if not paths:
            raise ValueError("Please provide at least one log file path")
        paths = unique_file_paths(paths)
        records = []
        malformed = 0
        malformed_samples = []
        malformed_reasons = Counter()
        source_malformed = {}
        source_malformed_reasons = {}
        for path in paths:
            opener = COMPRESSED_OPENERS.get(Path(path).suffix.lower(), open)
            with opener(path, mode="rt", encoding="utf-8", errors="surrogateescape") as stream:
                file_records, file_malformed, file_samples, file_reasons = self._parse_lines(stream, str(path))
            records.extend(file_records)
            malformed += file_malformed
            malformed_samples.extend(file_samples[:MAX_MALFORMED_SAMPLES - len(malformed_samples)])
            malformed_reasons.update(file_reasons)
            source_malformed[str(path)] = source_malformed.get(str(path), 0) + file_malformed
            source_malformed_reasons.setdefault(str(path), Counter()).update(file_reasons)
        self.log_file_path = None
        self.source_files = [str(path) for path in paths]
        self.source_malformed = source_malformed
        self.source_malformed_reasons = source_malformed_reasons
        return self._set_records(records, malformed, malformed_samples, malformed_reasons)

    def load_log_text(self, text):
        """Load uploaded log text without creating a temporary file."""
        result = self._load_lines(text.splitlines())
        self.source_files = []
        self.source_malformed = {}
        self.source_malformed_reasons = {}
        return result

    def load_log_stream(self, lines, source_name="<stdin>"):
        """Load an iterable of access-log lines, such as standard input."""
        result = self._load_lines(lines, source_file=source_name)
        self.log_file_path = None
        self.source_files = [source_name]
        self.source_malformed = {source_name: self.malformed_lines}
        self.source_malformed_reasons = {source_name: self.malformed_reasons.copy()}
        return result

    def load_log_texts(self, sources):
        """Combine named in-memory logs while retaining source and line number."""
        sources = list(sources)
        if not sources:
            raise ValueError("Please provide at least one log source")
        names = [str(name) for name, _ in sources]
        if len(names) != len(set(names)):
            raise ValueError("In-memory log source names must be unique")
        records = []
        malformed = 0
        malformed_samples = []
        malformed_reasons = Counter()
        source_malformed = {}
        source_malformed_reasons = {}
        for name, text in sources:
            file_records, file_malformed, file_samples, file_reasons = self._parse_lines(text.splitlines(), str(name))
            records.extend(file_records)
            malformed += file_malformed
            malformed_samples.extend(file_samples[:MAX_MALFORMED_SAMPLES - len(malformed_samples)])
            malformed_reasons.update(file_reasons)
            source_malformed[str(name)] = source_malformed.get(str(name), 0) + file_malformed
            source_malformed_reasons.setdefault(str(name), Counter()).update(file_reasons)
        self.log_file_path = None
        self.source_files = [str(name) for name, _ in sources]
        self.source_malformed = source_malformed
        self.source_malformed_reasons = source_malformed_reasons
        return self._set_records(records, malformed, malformed_samples, malformed_reasons)

    def _load_lines(self, lines, source_file=None):
        records, malformed, samples, reasons = self._parse_lines(lines, source_file)
        return self._set_records(records, malformed, samples, reasons)

    def _parse_lines(self, lines, source_file):
        records = []
        malformed = 0
        samples = []
        reasons = Counter()
        def skip(line_number, reason):
            nonlocal malformed
            malformed += 1
            reasons[reason] += 1
            if len(samples) < MAX_MALFORMED_SAMPLES:
                samples.append({"source_file": source_file, "line_number": line_number,
                                "reason": reason})
        for line_number, line in enumerate(lines, 1):
            line = line.strip().lstrip("\ufeff")
            if not line:
                continue
            if INVALID_UTF8_PATTERN.search(line):
                skip(line_number, "Invalid UTF-8")
                continue
            match = LOG_PATTERN.fullmatch(line)
            if not match:
                skip(line_number, "Invalid log format")
                continue
            record = match.groupdict()
            if record["method"] is None:
                record["method"] = record["url"] = record["protocol"] = "-"
            try:
                record["datetime"] = datetime.strptime(
                    record["timestamp"], "%d/%b/%Y:%H:%M:%S %z"
                ).astimezone(timezone.utc)
            except ValueError:
                skip(line_number, "Invalid timestamp")
                continue
            record["line_number"] = line_number
            record["source_file"] = source_file
            record["status"] = int(record["status"])
            if not 100 <= record["status"] <= 599:
                skip(line_number, "Invalid HTTP status")
                continue
            record["size_known"] = record["size"] != "-"
            if record["size_known"]:
                try:
                    record["size"] = int(record["size"])
                except ValueError:
                    skip(line_number, "Invalid response size")
                    continue
                if record["size"] > MAX_RESPONSE_BYTES:
                    skip(line_number, "Invalid response size")
                    continue
            else:
                record["size"] = 0
            record["referer"] = re.sub(r'\\(["\\])', r'\1', record["referer"] or "-")
            record["user_agent"] = re.sub(r'\\(["\\])', r'\1', record["user_agent"] or "-")
            records.append(record)

        return records, malformed, samples, reasons

    def _set_records(self, records, malformed, samples, reasons):
        self.malformed_lines = malformed
        self.malformed_samples = samples
        self.malformed_reasons = reasons
        self.anomalies = []
        self.df = pd.DataFrame.from_records(records, columns=[
            "line_number", "ip", "timestamp", "datetime", "method", "url",
            "protocol", "status", "size", "referer", "user_agent", "source_file",
            "size_known",
        ])
        self.preprocess_data()
        return self.df

    def preprocess_data(self):
        if self.df is None:
            raise ValueError("No data loaded. Please load a log file first.")
        self.df["datetime"] = pd.to_datetime(self.df["datetime"], utc=True)
        self.df["size_known"] = self.df["size_known"].astype(bool)
        self.df["url_length"] = self.df["url"].str.len()
        self.df["has_query_params"] = self.df["url"].str.contains("?", regex=False)
        self.df["is_bot"] = self.df["user_agent"].str.contains(
            "bot|crawler|spider", case=False, regex=True, na=False
        )
        self.df["is_error"] = self.df["status"] >= 400
        self.df["is_success"] = self.df["status"] < 400

    def detect_anomalies(self):
        if self.df is None:
            raise ValueError("No data loaded. Please load a log file first.")
        self.anomalies = []
        if self.df.empty:
            return self.anomalies
        ip_time_ranges = self.df.groupby("ip")["datetime"].agg(["min", "max"])
        for ip, count in self.df["ip"].value_counts().items():
            if count >= self.high_frequency_threshold:
                ip_times = ip_time_ranges.loc[ip]
                self.anomalies.append({
                    "type": "High Frequency IP", "ip": ip, "count": int(count),
                    "start_utc": ip_times["min"].isoformat().replace("+00:00", "Z"),
                    "end_utc": ip_times["max"].isoformat().replace("+00:00", "Z"),
                    "severity": "High" if count >= 2 * self.high_frequency_threshold else "Medium",
                })
        for ip, group in self.df.groupby("ip"):
            best_count, best_start, best_end = busiest_window(
                group["datetime"], self.burst_window_seconds
            )
            if best_count >= self.burst_threshold:
                self.anomalies.append({
                    "type": "Request Burst IP", "ip": ip, "count": best_count,
                    "window_seconds": self.burst_window_seconds,
                    "start_utc": best_start.isoformat().replace("+00:00", "Z"),
                    "end_utc": best_end.isoformat().replace("+00:00", "Z"),
                    "severity": "High" if best_count >= 2 * self.burst_threshold else "Medium",
                })
        for ip, group in self.df[self.df["status"] == 404].groupby("ip"):
            count, start, end = busiest_window(group["datetime"],
                                                self.not_found_window_seconds)
            if count >= self.not_found_threshold:
                window_rows = group[(group["datetime"] >= start) &
                                    (group["datetime"] <= end)]
                self.anomalies.append({
                    "type": "404 Burst IP", "ip": ip, "count": int(count),
                    "unique_paths": int(window_rows["url"].map(request_path).nunique()),
                    "window_seconds": self.not_found_window_seconds,
                    "start_utc": start.isoformat().replace("+00:00", "Z"),
                    "end_utc": end.isoformat().replace("+00:00", "Z"),
                    "severity": "High" if count >= 2 * self.not_found_threshold else "Medium",
                })
        for ip, group in self.df[self.df["status"] == 429].groupby("ip"):
            count, start, end = busiest_window(group["datetime"],
                                                self.rate_limit_window_seconds)
            if count >= self.rate_limit_threshold:
                window_rows = group[(group["datetime"] >= start) &
                                    (group["datetime"] <= end)]
                self.anomalies.append({
                    "type": "429 Burst IP", "ip": ip, "count": int(count),
                    "unique_paths": int(window_rows["url"].map(request_path).nunique()),
                    "window_seconds": self.rate_limit_window_seconds,
                    "start_utc": start.isoformat().replace("+00:00", "Z"),
                    "end_utc": end.isoformat().replace("+00:00", "Z"),
                    "severity": "High" if count >= 2 * self.rate_limit_threshold else "Medium",
                })
        for ip, group in self.df[self.df["status"].between(500, 599)].groupby("ip"):
            count, start, end = busiest_window(group["datetime"],
                                                self.server_error_window_seconds)
            if count >= self.server_error_threshold:
                window_rows = group[(group["datetime"] >= start) &
                                    (group["datetime"] <= end)]
                self.anomalies.append({
                    "type": "5xx Burst IP", "ip": ip, "count": int(count),
                    "unique_paths": int(window_rows["url"].map(request_path).nunique()),
                    "window_seconds": self.server_error_window_seconds,
                    "start_utc": start.isoformat().replace("+00:00", "Z"),
                    "end_utc": end.isoformat().replace("+00:00", "Z"),
                    "severity": "High" if count >= 2 * self.server_error_threshold else "Medium",
                })
        for ip, group in self.df.groupby("ip"):
            requests = len(group)
            errors = int(group["is_error"].sum())
            rate = errors / requests
            if requests >= self.ip_error_min_requests and rate > self.ip_error_rate_threshold:
                self.anomalies.append({
                    "type": "High Error Rate IP", "ip": ip,
                    "requests": requests, "errors": errors, "error_rate": rate,
                    "start_utc": group["datetime"].min().isoformat().replace("+00:00", "Z"),
                    "end_utc": group["datetime"].max().isoformat().replace("+00:00", "Z"),
                    "severity": "High" if rate > 0.8 else "Medium",
                })
        error_rate = float(self.df["is_error"].mean())
        if error_rate > self.high_error_rate_threshold:
            self.anomalies.append({
                "type": "High Error Rate", "error_rate": error_rate,
                "errors": int(self.df["is_error"].sum()),
                "requests": len(self.df),
                "start_utc": self.df["datetime"].min().isoformat().replace("+00:00", "Z"),
                "end_utc": self.df["datetime"].max().isoformat().replace("+00:00", "Z"),
                "severity": "High" if error_rate > 0.2 else "Medium",
            })
        urls = self.df["url"].map(lambda url: unquote(unquote(url)))
        for name, pattern in SUSPICIOUS_PATTERNS.items():
            targets = urls.map(request_path) if name == "Sensitive file probing" else urls
            matches = self.df[targets.str.contains(pattern)]
            groups = {ip: group for ip, group in matches.groupby("ip")}
            for ip, count in matches["ip"].value_counts().items():
                group = groups[ip]
                example = group.iloc[0]
                self.anomalies.append({
                    "type": name, "ip": ip, "count": int(count), "severity": "High",
                    "start_utc": group["datetime"].min().isoformat().replace("+00:00", "Z"),
                    "end_utc": group["datetime"].max().isoformat().replace("+00:00", "Z"),
                    "source_file": example["source_file"] or "<memory>",
                    "line_number": int(example["line_number"]),
                    "timestamp_utc": example["datetime"].isoformat().replace("+00:00", "Z"),
                })
        short_agent_rows = self.df[
            self.df["user_agent"].ne("-") & self.df["user_agent"].str.len().lt(
                self.suspicious_user_agent_max_length)
        ]
        agent_groups = {ip: group for ip, group in short_agent_rows.groupby("ip")}
        for ip, count in short_agent_rows["ip"].value_counts().items():
            group = agent_groups[ip]
            example = group.iloc[0]
            self.anomalies.append({
                "type": "Suspicious User Agent", "ip": ip,
                "count": int(count), "severity": "Medium",
                "start_utc": group["datetime"].min().isoformat().replace("+00:00", "Z"),
                "end_utc": group["datetime"].max().isoformat().replace("+00:00", "Z"),
                "source_file": example["source_file"] or "<memory>",
                "line_number": int(example["line_number"]),
                "timestamp_utc": example["datetime"].isoformat().replace("+00:00", "Z"),
            })
        auth_failures = self.df[self.df["status"].isin([401, 403])]
        if not auth_failures.empty:
            for ip, group in auth_failures.groupby("ip"):
                count, start, end = busiest_window(group["datetime"], self.auth_window_seconds)
                if count >= self.auth_failure_threshold:
                    self.anomalies.append({
                        "type": "Potential Auth Brute Force", "ip": ip, "count": int(count),
                        "window_seconds": self.auth_window_seconds,
                        "start_utc": start.isoformat().replace("+00:00", "Z"),
                        "end_utc": end.isoformat().replace("+00:00", "Z"),
                        "severity": "High" if count >= 2 * self.auth_failure_threshold else "Medium",
                    })
        large_transfers = self.df[self.df["size"] >= self.exfiltration_threshold]
        if not large_transfers.empty:
            for _, row in large_transfers.nlargest(10, "size").iterrows():
                self.anomalies.append({
                    "type": "Potential Data Exfiltration", "ip": row["ip"],
                    "url": report_url(row["url"]),
                    "bytes": int(row["size"]), "formatted": format_bytes(row["size"]),
                    "source_file": row["source_file"] or "<memory>",
                    "line_number": int(row["line_number"]),
                    "timestamp_utc": row["datetime"].isoformat().replace("+00:00", "Z"),
                    "severity": "High",
                })
        return self.anomalies

    def generate_traffic_report(self):
        if self.df is None:
            raise ValueError("No data loaded. Please load a log file first.")
        dates = self.df["datetime"]
        sized = self.df.assign(size_sum=self.df["size"].astype(object))
        total_bytes = int(sized["size_sum"].sum())
        known_sizes = self.df[self.df["size_known"]]
        known_size_responses = len(known_sizes)
        unknown_size_responses = len(self.df) - known_size_responses
        avg_bytes = float(known_sizes["size"].mean()) if known_size_responses else 0.0
        ordered_sizes = sorted(known_sizes["size"].tolist())
        p50_bytes = ordered_sizes[(known_size_responses * 50 + 99) // 100 - 1] if ordered_sizes else None
        p95_bytes = ordered_sizes[(known_size_responses * 95 + 99) // 100 - 1] if ordered_sizes else None
        bot_rows = sized[sized["is_bot"]]
        bot_requests = len(bot_rows)
        bot_bytes = int(bot_rows["size_sum"].sum())
        query_requests = int(self.df["has_query_params"].sum())
        auth_failure_count = int(self.df["status"].isin([401, 403]).sum())
        client_error_count = int(self.df["status"].between(400, 499).sum())
        server_error_count = int(self.df["status"].between(500, 599).sum())
        method_distribution = self.df["method"].value_counts().to_dict()
        method_errors = self.df.loc[self.df["is_error"], "method"].value_counts()
        method_client_errors = self.df.loc[
            self.df["status"].between(400, 499), "method"].value_counts()
        method_server_errors = self.df.loc[
            self.df["status"].between(500, 599), "method"].value_counts()
        method_auth_failures = self.df.loc[
            self.df["status"].isin([401, 403]), "method"].value_counts()
        method_rate_limited = self.df.loc[
            self.df["status"].eq(429), "method"].value_counts()
        method_redirects = self.df.loc[
            self.df["status"].between(300, 399), "method"].value_counts()
        method_clients = self.df.groupby("method")["ip"].nunique()
        method_sizes = sized.groupby("method").agg(
            response_bytes=("size_sum", "sum"), known_sizes=("size_known", "sum")
        )
        method_error_rates = {
            method: {"requests": int(count), "errors": int(method_errors.get(method, 0)),
                     "client_errors": int(method_client_errors.get(method, 0)),
                     "server_errors": int(method_server_errors.get(method, 0)),
                     "auth_failures": int(method_auth_failures.get(method, 0)),
                     "rate_limited": int(method_rate_limited.get(method, 0)),
                     "redirects": int(method_redirects.get(method, 0)),
                     "unique_ips": int(method_clients[method]),
                     "error_rate": float(method_errors.get(method, 0) / count),
                     "response_bytes": int(method_sizes.loc[method, "response_bytes"]),
                     "known_size_responses": int(method_sizes.loc[method, "known_sizes"]),
                     "size_coverage": float(method_sizes.loc[method, "known_sizes"] / count)}
            for method, count in method_distribution.items()
        }
        top_user_agents = self.df["user_agent"].value_counts().head(10).to_dict()
        agent_errors = self.df.groupby("user_agent")["is_error"].sum()
        agent_client_errors = self.df.loc[
            self.df["status"].between(400, 499), "user_agent"].value_counts()
        agent_server_errors = self.df.loc[
            self.df["status"].between(500, 599), "user_agent"].value_counts()
        agent_auth_failures = self.df.loc[
            self.df["status"].isin([401, 403]), "user_agent"].value_counts()
        agent_clients = self.df.groupby("user_agent")["ip"].nunique()
        agent_sizes = sized.groupby("user_agent").agg(
            response_bytes=("size_sum", "sum"), known_sizes=("size_known", "sum"))
        top_user_agent_details = {
            agent: {"requests": int(count), "errors": int(agent_errors[agent]),
                    "client_errors": int(agent_client_errors.get(agent, 0)),
                    "server_errors": int(agent_server_errors.get(agent, 0)),
                    "auth_failures": int(agent_auth_failures.get(agent, 0)),
                    "error_rate": float(agent_errors[agent] / count),
                    "unique_ips": int(agent_clients[agent]),
                    "response_bytes": int(agent_sizes.loc[agent, "response_bytes"]),
                    "known_size_responses": int(agent_sizes.loc[agent, "known_sizes"]),
                    "size_coverage": float(agent_sizes.loc[agent, "known_sizes"] / count)}
            for agent, count in top_user_agents.items()
        }
        hosts = self.df["referer"].map(referrer_host)
        top_referrer_hosts = hosts.value_counts().head(10).to_dict()
        host_errors = self.df.groupby(hosts)["is_error"].sum()
        host_client_errors = self.df.loc[
            self.df["status"].between(400, 499)].groupby(hosts).size()
        host_server_errors = self.df.loc[
            self.df["status"].between(500, 599)].groupby(hosts).size()
        host_auth_failures = self.df.loc[
            self.df["status"].isin([401, 403])].groupby(hosts).size()
        host_clients = self.df.groupby(hosts)["ip"].nunique()
        host_sizes = sized.groupby(hosts).agg(
            response_bytes=("size_sum", "sum"), known_sizes=("size_known", "sum"))
        top_referrer_host_details = {
            host: {"requests": int(count), "errors": int(host_errors[host]),
                   "client_errors": int(host_client_errors.get(host, 0)),
                   "server_errors": int(host_server_errors.get(host, 0)),
                   "auth_failures": int(host_auth_failures.get(host, 0)),
                   "error_rate": float(host_errors[host] / count),
                   "unique_ips": int(host_clients[host]),
                   "response_bytes": int(host_sizes.loc[host, "response_bytes"]),
                   "known_size_responses": int(host_sizes.loc[host, "known_sizes"]),
                   "size_coverage": float(host_sizes.loc[host, "known_sizes"] / count)}
            for host, count in top_referrer_hosts.items()
        }
        protocol_distribution = self.df["protocol"].value_counts().to_dict()
        protocol_errors = self.df.groupby("protocol")["is_error"].sum()
        protocol_client_errors = self.df.loc[
            self.df["status"].between(400, 499), "protocol"].value_counts()
        protocol_server_errors = self.df.loc[
            self.df["status"].between(500, 599), "protocol"].value_counts()
        protocol_auth_failures = self.df.loc[
            self.df["status"].isin([401, 403]), "protocol"].value_counts()
        protocol_rate_limited = self.df.loc[
            self.df["status"].eq(429), "protocol"].value_counts()
        protocol_redirects = self.df.loc[
            self.df["status"].between(300, 399), "protocol"].value_counts()
        protocol_clients = self.df.groupby("protocol")["ip"].nunique()
        protocol_sizes = sized.groupby("protocol").agg(
            response_bytes=("size_sum", "sum"), known_sizes=("size_known", "sum"))
        protocol_error_rates = {
            protocol: {"requests": int(count), "errors": int(protocol_errors[protocol]),
                       "client_errors": int(protocol_client_errors.get(protocol, 0)),
                       "server_errors": int(protocol_server_errors.get(protocol, 0)),
                       "auth_failures": int(protocol_auth_failures.get(protocol, 0)),
                       "rate_limited": int(protocol_rate_limited.get(protocol, 0)),
                       "redirects": int(protocol_redirects.get(protocol, 0)),
                       "error_rate": float(protocol_errors[protocol] / count),
                       "unique_ips": int(protocol_clients[protocol]),
                       "response_bytes": int(protocol_sizes.loc[protocol, "response_bytes"]),
                       "known_size_responses": int(protocol_sizes.loc[protocol, "known_sizes"]),
                       "size_coverage": float(protocol_sizes.loc[protocol, "known_sizes"] / count)}
            for protocol, count in protocol_distribution.items()
        }
        top_bandwidth_ips = (
            sized.groupby("ip")["size_sum"].sum().sort_values(ascending=False).head(10).to_dict()
            if not self.df.empty else {}
        )
        bandwidth_ip_counts = sized.groupby("ip").agg(
            requests=("status", "count"), known_sizes=("size_known", "sum"),
            errors=("is_error", "sum"), bot_requests=("is_bot", "sum"))
        bandwidth_ip_paths = sized.assign(
            path=sized["url"].map(request_path)).groupby("ip")["path"].nunique()
        top_bandwidth_ip_details = {
            ip: {"bytes": int(total),
                 "byte_share": float(total / total_bytes) if total_bytes else 0.0,
                 "requests": int(bandwidth_ip_counts.loc[ip, "requests"]),
                 "errors": int(bandwidth_ip_counts.loc[ip, "errors"]),
                 "unique_paths": int(bandwidth_ip_paths[ip]),
                 "bot_requests": int(bandwidth_ip_counts.loc[ip, "bot_requests"]),
                 "error_rate": float(bandwidth_ip_counts.loc[ip, "errors"] /
                                     bandwidth_ip_counts.loc[ip, "requests"]),
                 "known_size_responses": int(bandwidth_ip_counts.loc[ip, "known_sizes"]),
                 "size_coverage": float(bandwidth_ip_counts.loc[ip, "known_sizes"] /
                                        bandwidth_ip_counts.loc[ip, "requests"])}
            for ip, total in top_bandwidth_ips.items()
        }
        report_urls = self.df["url"].map(report_url)
        top_bandwidth_urls = (
            sized.groupby(report_urls)["size_sum"].sum().sort_values(ascending=False).head(10).to_dict()
            if not self.df.empty else {}
        )
        request_counts = self.df["ip"].value_counts()
        ip_path_counts = bandwidth_ip_paths
        ip_data = sized.assign(is_client_error=sized["status"].between(400, 499),
                               is_server_error=sized["status"].between(500, 599),
                               is_auth_failure=sized["status"].isin([401, 403]))
        ip_stats = ip_data.groupby("ip").agg(
            requests=("status", "count"), errors=("is_error", "sum"),
            bytes=("size_sum", "sum"), bot_requests=("is_bot", "sum"),
            client_errors=("is_client_error", "sum"),
            server_errors=("is_server_error", "sum"),
            auth_failures=("is_auth_failure", "sum"),
            first_request=("datetime", "min"), last_request=("datetime", "max")
        )
        top_ip_summaries = {
            ip: {
                "requests": int(ip_stats.loc[ip, "requests"]),
                "errors": int(ip_stats.loc[ip, "errors"]),
                "client_errors": int(ip_stats.loc[ip, "client_errors"]),
                "server_errors": int(ip_stats.loc[ip, "server_errors"]),
                "auth_failures": int(ip_stats.loc[ip, "auth_failures"]),
                "error_rate": float(ip_stats.loc[ip, "errors"] / ip_stats.loc[ip, "requests"]),
                "bytes": int(ip_stats.loc[ip, "bytes"]),
                "bot_requests": int(ip_stats.loc[ip, "bot_requests"]),
                "unique_paths": int(ip_path_counts[ip]),
                "first_request_utc": ip_stats.loc[ip, "first_request"].isoformat().replace("+00:00", "Z"),
                "last_request_utc": ip_stats.loc[ip, "last_request"].isoformat().replace("+00:00", "Z"),
            }
            for ip in request_counts.head(10).index
        }
        error_requests = self.df.loc[self.df["is_error"]]
        error_counts = error_requests["ip"].value_counts().head(10)
        total_errors = int(self.df["is_error"].sum())
        error_ip_paths = error_requests.assign(
            path=lambda rows: rows["url"].map(request_path)
        ).groupby("ip")["path"].nunique()
        error_ip_times = error_requests.groupby("ip")["datetime"].agg(["min", "max"])
        top_error_ips = {
            ip: {
                "errors": int(count),
                "error_share": float(count / total_errors),
                "client_errors": int(ip_stats.loc[ip, "client_errors"]),
                "server_errors": int(ip_stats.loc[ip, "server_errors"]),
                "auth_failures": int(ip_stats.loc[ip, "auth_failures"]),
                "unique_error_paths": int(error_ip_paths[ip]),
                "requests": int(request_counts[ip]),
                "error_rate": float(count / request_counts[ip]),
                "first_error_utc": error_ip_times.loc[ip, "min"].isoformat().replace("+00:00", "Z"),
                "last_error_utc": error_ip_times.loc[ip, "max"].isoformat().replace("+00:00", "Z"),
            }
            for ip, count in error_counts.items()
        }
        paths = sized.assign(path=self.df["url"].map(request_path),
                             is_client_error=sized["status"].between(400, 499),
                             is_server_error=sized["status"].between(500, 599),
                             is_auth_failure=sized["status"].isin([401, 403]),
                             is_rate_limited=sized["status"].eq(429),
                             is_redirect=sized["status"].between(300, 399))
        path_totals = paths.groupby("path").agg(
            requests=("status", "count"), bytes=("size_sum", "sum"),
            errors=("is_error", "sum"), unique_ips=("ip", "nunique"),
            bot_requests=("is_bot", "sum"),
            client_errors=("is_client_error", "sum"),
            server_errors=("is_server_error", "sum"),
            auth_failures=("is_auth_failure", "sum"),
            rate_limited=("is_rate_limited", "sum"),
            redirects=("is_redirect", "sum"),
            known_sizes=("size_known", "sum"),
        )
        busiest_paths = path_totals.sort_values(["requests", "bytes"], ascending=False).head(10)
        top_paths = {
            path: {"requests": int(stats["requests"]), "bytes": int(stats["bytes"]),
                   "errors": int(stats["errors"]),
                   "client_errors": int(stats["client_errors"]),
                   "server_errors": int(stats["server_errors"]),
                   "auth_failures": int(stats["auth_failures"]),
                   "rate_limited": int(stats["rate_limited"]),
                   "redirects": int(stats["redirects"]),
                   "unique_ips": int(stats["unique_ips"]),
                   "known_size_responses": int(stats["known_sizes"]),
                   "size_coverage": float(stats["known_sizes"] / stats["requests"]),
                   "error_rate": float(stats["errors"] / stats["requests"])}
            for path, stats in busiest_paths.iterrows()
        }
        bandwidth_paths = path_totals.sort_values(["bytes", "requests"], ascending=False).head(10)
        top_bandwidth_paths = {
            path: {"bytes": int(stats["bytes"]), "requests": int(stats["requests"]),
                   "byte_share": float(stats["bytes"] / total_bytes) if total_bytes else 0.0,
                   "unique_ips": int(stats["unique_ips"]),
                   "bot_requests": int(stats["bot_requests"]),
                   "errors": int(stats["errors"]),
                   "error_rate": float(stats["errors"] / stats["requests"]),
                   "known_size_responses": int(stats["known_sizes"]),
                   "size_coverage": float(stats["known_sizes"] / stats["requests"]),
                   "avg_known_response_bytes": (
                       float(stats["bytes"] / stats["known_sizes"])
                       if stats["known_sizes"] else None)}
            for path, stats in bandwidth_paths.iterrows()
        }
        path_counts = paths.groupby("path")["is_error"].agg(["sum", "count"])
        path_counts = path_counts[path_counts["sum"] > 0].sort_values(
            ["sum", "count"], ascending=False
        ).head(10)
        error_paths = paths[paths["is_error"]]
        error_clients = error_paths.groupby("path")["ip"].nunique()
        error_path_times = error_paths.groupby("path")["datetime"].agg(["min", "max"])
        top_error_paths = {
            path: {
                "errors": int(stats["sum"]),
                "error_share": float(stats["sum"] / total_errors),
                "client_errors": int(path_totals.loc[path, "client_errors"]),
                "server_errors": int(path_totals.loc[path, "server_errors"]),
                "auth_failures": int(path_totals.loc[path, "auth_failures"]),
                "requests": int(stats["count"]),
                "error_rate": float(stats["sum"] / stats["count"]),
                "unique_error_ips": int(error_clients[path]),
                "first_error_utc": error_path_times.loc[path, "min"].isoformat().replace("+00:00", "Z"),
                "last_error_utc": error_path_times.loc[path, "max"].isoformat().replace("+00:00", "Z"),
            }
            for path, stats in path_counts.iterrows()
        }
        not_found = paths[paths["status"] == 404].groupby("path").agg(
            requests=("status", "count"), unique_ips=("ip", "nunique")
        ).sort_values(["requests", "unique_ips"], ascending=False).head(10)
        top_not_found_paths = {
            path: {"requests": int(stats["requests"]),
                   "unique_ips": int(stats["unique_ips"])}
            for path, stats in not_found.iterrows()
        }
        auth_failures = paths[paths["status"].isin([401, 403])].assign(
            is_unauthorized=lambda rows: rows["status"].eq(401))
        auth_paths = auth_failures.groupby("path").agg(
            requests=("status", "count"), unauthorized=("is_unauthorized", "sum"),
            unique_ips=("ip", "nunique")
        ).sort_values(["requests", "unique_ips"], ascending=False).head(10)
        top_auth_failure_paths = {
            path: {"requests": int(stats["requests"]),
                   "unauthorized": int(stats["unauthorized"]),
                   "forbidden": int(stats["requests"] - stats["unauthorized"]),
                   "unique_ips": int(stats["unique_ips"])}
            for path, stats in auth_paths.iterrows()
        }
        redirects = paths[paths["status"].between(300, 399)].groupby("path").agg(
            requests=("status", "count"), unique_ips=("ip", "nunique")
        ).sort_values(["requests", "unique_ips"], ascending=False).head(10)
        top_redirect_paths = {
            path: {"requests": int(stats["requests"]),
                   "unique_ips": int(stats["unique_ips"])}
            for path, stats in redirects.iterrows()
        }
        rate_limited = paths[paths["status"] == 429].groupby("path").agg(
            requests=("status", "count"), unique_ips=("ip", "nunique")
        ).sort_values(["requests", "unique_ips"], ascending=False).head(10)
        top_rate_limited_paths = {
            path: {"requests": int(stats["requests"]),
                   "unique_ips": int(stats["unique_ips"])}
            for path, stats in rate_limited.iterrows()
        }
        server_errors = paths[paths["status"] >= 500].groupby("path").agg(
            requests=("status", "count"), unique_ips=("ip", "nunique")
        ).sort_values(["requests", "unique_ips"], ascending=False).head(10)
        top_server_error_paths = {
            path: {"requests": int(stats["requests"]),
                   "unique_ips": int(stats["unique_ips"])}
            for path, stats in server_errors.iterrows()
        }
        source_data = sized.assign(path=sized["url"].map(request_path),
                                   is_client_error=sized["status"].between(400, 499),
                                   is_server_error=sized["status"].between(500, 599),
                                   is_auth_failure=sized["status"].isin([401, 403]),
                                   is_rate_limited=sized["status"].eq(429),
                                   is_redirect=sized["status"].between(300, 399))
        source_counts = source_data.groupby("source_file").agg(
            requests=("status", "count"), bytes=("size_sum", "sum"),
            errors=("is_error", "sum"), known_sizes=("size_known", "sum"),
            unique_ips=("ip", "nunique"), unique_paths=("path", "nunique"),
            bot_requests=("is_bot", "sum"),
            client_errors=("is_client_error", "sum"),
            server_errors=("is_server_error", "sum"),
            auth_failures=("is_auth_failure", "sum"),
            rate_limited=("is_rate_limited", "sum"),
            redirects=("is_redirect", "sum"),
            first_request=("datetime", "min"), last_request=("datetime", "max")
        )
        source_error_times = source_data[source_data["is_error"]].groupby(
            "source_file")["datetime"].agg(["min", "max"])
        source_status_counts = source_data.groupby(["source_file", "status"]).size()
        source_status_distributions = {
            name: {int(status): int(count)
                   for status, count in (source_status_counts.loc[name].items()
                                         if name in source_counts.index else [])}
            for name in dict.fromkeys(self.source_files)
        }
        source_status_family_distributions = {
            name: {
                f"{family}xx": sum(count for status, count in statuses.items()
                                    if status // 100 == family)
                for family in range(1, 6)
            }
            for name, statuses in source_status_distributions.items()
        }
        source_protocol_counts = source_data.groupby(["source_file", "protocol"]).size()
        source_protocol_distributions = {
            name: {str(protocol): int(count)
                   for protocol, count in (source_protocol_counts.loc[name].items()
                                           if name in source_counts.index else [])}
            for name in dict.fromkeys(self.source_files)
        }
        source_method_counts = source_data.groupby(["source_file", "method"]).size()
        source_method_distributions = {
            name: {str(method): int(count)
                   for method, count in (source_method_counts.loc[name].items()
                                         if name in source_counts.index else [])}
            for name in dict.fromkeys(self.source_files)
        }
        source_top_ips = top_values_by_source(source_data, "ip", self.source_files)
        source_top_paths = top_values_by_source(source_data, "path", self.source_files)
        source_top_error_paths = top_values_by_source(
            source_data[source_data["is_error"]], "path", self.source_files)
        source_top_user_agents = top_values_by_source(
            source_data, "user_agent", self.source_files)
        source_top_referrer_hosts = top_values_by_source(
            source_data.assign(referrer_host=source_data["referer"].map(referrer_host)),
            "referrer_host", self.source_files)
        source_top_bandwidth_ips = top_bytes_by_source(
            source_data, "ip", self.source_files)
        source_top_bandwidth_paths = top_bytes_by_source(
            source_data, "path", self.source_files)
        source_query_counts = source_data.groupby("source_file")["has_query_params"].sum()
        source_query_summaries = {
            name: {
                "query_requests": int(source_query_counts.get(name, 0)),
                "query_request_rate": (
                    float(source_query_counts.get(name, 0) / source_counts.loc[name, "requests"])
                    if name in source_counts.index else 0.0),
            }
            for name in dict.fromkeys(self.source_files)
        }
        source_size_percentiles = {}
        for name in dict.fromkeys(self.source_files):
            known = source_data.loc[
                (source_data["source_file"] == name) & source_data["size_known"], "size"
            ].sort_values().tolist()
            count = len(known)
            source_size_percentiles[name] = {
                "p50_response_bytes": int(known[(count * 50 + 99) // 100 - 1]) if count else None,
                "p95_response_bytes": int(known[(count * 95 + 99) // 100 - 1]) if count else None,
            }
        source_summaries = [
            {
                "source_file": name,
                "valid_requests": int(source_counts.loc[name, "requests"]) if name in source_counts.index else 0,
                "unique_ips": int(source_counts.loc[name, "unique_ips"]) if name in source_counts.index else 0,
                "unique_paths": int(source_counts.loc[name, "unique_paths"])
                if name in source_counts.index else 0,
                "bot_requests": int(source_counts.loc[name, "bot_requests"]) if name in source_counts.index else 0,
                "malformed_lines": self.source_malformed.get(name, 0),
                "total_bytes": int(source_counts.loc[name, "bytes"]) if name in source_counts.index else 0,
                "errors": int(source_counts.loc[name, "errors"]) if name in source_counts.index else 0,
                "client_errors": int(source_counts.loc[name, "client_errors"])
                if name in source_counts.index else 0,
                "server_errors": int(source_counts.loc[name, "server_errors"])
                if name in source_counts.index else 0,
                "auth_failures": int(source_counts.loc[name, "auth_failures"])
                if name in source_counts.index else 0,
                "rate_limited": int(source_counts.loc[name, "rate_limited"])
                if name in source_counts.index else 0,
                "redirects": int(source_counts.loc[name, "redirects"])
                if name in source_counts.index else 0,
                "error_rate": float(source_counts.loc[name, "errors"] / source_counts.loc[name, "requests"])
                if name in source_counts.index else 0.0,
                "known_size_responses": int(source_counts.loc[name, "known_sizes"])
                if name in source_counts.index else 0,
                "unknown_size_responses": int(source_counts.loc[name, "requests"] - source_counts.loc[name, "known_sizes"])
                if name in source_counts.index else 0,
                "response_size_coverage": float(source_counts.loc[name, "known_sizes"] / source_counts.loc[name, "requests"])
                if name in source_counts.index else 0.0,
                "first_request_utc": source_counts.loc[name, "first_request"].isoformat().replace("+00:00", "Z")
                if name in source_counts.index else None,
                "last_request_utc": source_counts.loc[name, "last_request"].isoformat().replace("+00:00", "Z")
                if name in source_counts.index else None,
                "first_error_utc": source_error_times.loc[name, "min"].isoformat().replace("+00:00", "Z")
                if name in source_error_times.index else None,
                "last_error_utc": source_error_times.loc[name, "max"].isoformat().replace("+00:00", "Z")
                if name in source_error_times.index else None,
            }
            for name in dict.fromkeys(self.source_files)
        ]
        for source in source_summaries:
            source_lines = source["valid_requests"] + source["malformed_lines"]
            source["malformed_rate"] = source["malformed_lines"] / source_lines if source_lines else 0.0
            source["bot_request_rate"] = (source["bot_requests"] / source["valid_requests"]
                                          if source["valid_requests"] else 0.0)
            source["byte_share"] = source["total_bytes"] / total_bytes if total_bytes else 0.0
            source["error_share"] = source["errors"] / total_errors if total_errors else 0.0
        timeline_data = sized.assign(path=sized["url"].map(request_path),
                                     is_rate_limited=sized["status"].eq(429),
                                     is_redirect=sized["status"].between(300, 399),
                                     is_client_error=sized["status"].between(400, 499),
                                     is_server_error=sized["status"].between(500, 599),
                                     is_auth_failure=sized["status"].isin([401, 403]))
        hourly = timeline_data.groupby(self.df["datetime"].dt.floor("h")).agg(
            requests=("status", "count"), errors=("is_error", "sum"),
            unique_ips=("ip", "nunique"), unique_paths=("path", "nunique"),
            bot_requests=("is_bot", "sum"),
            bytes=("size_sum", "sum"), rate_limited=("is_rate_limited", "sum"),
            redirects=("is_redirect", "sum"),
            client_errors=("is_client_error", "sum"),
            server_errors=("is_server_error", "sum"),
            auth_failures=("is_auth_failure", "sum"),
        )
        hourly_traffic = [
            {
                "hour_start_utc": hour.isoformat().replace("+00:00", "Z"),
                "requests": int(row["requests"]),
                "unique_ips": int(row["unique_ips"]),
                "unique_paths": int(row["unique_paths"]),
                "bot_requests": int(row["bot_requests"]),
                "bot_request_rate": float(row["bot_requests"] / row["requests"]),
                "errors": int(row["errors"]),
                "error_rate": float(row["errors"] / row["requests"]),
                "bytes": int(row["bytes"]),
                "rate_limited": int(row["rate_limited"]),
                "redirects": int(row["redirects"]),
                "client_errors": int(row["client_errors"]),
                "client_error_rate": float(row["client_errors"] / row["requests"]),
                "server_errors": int(row["server_errors"]),
                "server_error_rate": float(row["server_errors"] / row["requests"]),
                "auth_failures": int(row["auth_failures"]),
            }
            for hour, row in hourly.iterrows()
        ]
        peak_hour = max(hourly_traffic, key=lambda item: item["requests"]) if hourly_traffic else None
        peak_error_hour = max((item for item in hourly_traffic if item["errors"]),
                              key=lambda item: item["errors"], default=None)
        peak_auth_failure_hour = max(
            (item for item in hourly_traffic if item["auth_failures"]),
            key=lambda item: item["auth_failures"], default=None)
        peak_rate_limited_hour = max(
            (item for item in hourly_traffic if item["rate_limited"]),
            key=lambda item: item["rate_limited"], default=None)
        peak_bot_hour = max((item for item in hourly_traffic if item["bot_requests"]),
                            key=lambda item: item["bot_requests"], default=None)
        peak_client_error_hour = max(
            (item for item in hourly_traffic if item["client_errors"]),
            key=lambda item: item["client_errors"], default=None)
        peak_server_error_hour = max(
            (item for item in hourly_traffic if item["server_errors"]),
            key=lambda item: item["server_errors"], default=None)
        peak_bandwidth_hour = max((item for item in hourly_traffic if item["bytes"]),
                                  key=lambda item: item["bytes"], default=None)
        daily = timeline_data.groupby(self.df["datetime"].dt.floor("D")).agg(
            requests=("status", "count"), errors=("is_error", "sum"),
            unique_ips=("ip", "nunique"), unique_paths=("path", "nunique"),
            bot_requests=("is_bot", "sum"),
            bytes=("size_sum", "sum"), rate_limited=("is_rate_limited", "sum"),
            redirects=("is_redirect", "sum"),
            client_errors=("is_client_error", "sum"),
            server_errors=("is_server_error", "sum"),
            auth_failures=("is_auth_failure", "sum"),
        )
        daily_traffic = [
            {"date_utc": day.date().isoformat(), "requests": int(row["requests"]),
             "unique_ips": int(row["unique_ips"]),
             "unique_paths": int(row["unique_paths"]),
             "bot_requests": int(row["bot_requests"]),
             "bot_request_rate": float(row["bot_requests"] / row["requests"]),
             "errors": int(row["errors"]),
             "error_rate": float(row["errors"] / row["requests"]),
             "bytes": int(row["bytes"]), "rate_limited": int(row["rate_limited"]),
             "redirects": int(row["redirects"]),
             "client_errors": int(row["client_errors"]),
             "client_error_rate": float(row["client_errors"] / row["requests"]),
             "server_errors": int(row["server_errors"]),
             "server_error_rate": float(row["server_errors"] / row["requests"]),
             "auth_failures": int(row["auth_failures"])}
            for day, row in daily.iterrows()
        ]
        peak_day = max(daily_traffic, key=lambda item: item["requests"]) if daily_traffic else None
        peak_error_day = max((item for item in daily_traffic if item["errors"]),
                             key=lambda item: item["errors"], default=None)
        peak_auth_failure_day = max(
            (item for item in daily_traffic if item["auth_failures"]),
            key=lambda item: item["auth_failures"], default=None)
        peak_rate_limited_day = max(
            (item for item in daily_traffic if item["rate_limited"]),
            key=lambda item: item["rate_limited"], default=None)
        peak_bot_day = max((item for item in daily_traffic if item["bot_requests"]),
                           key=lambda item: item["bot_requests"], default=None)
        peak_client_error_day = max(
            (item for item in daily_traffic if item["client_errors"]),
            key=lambda item: item["client_errors"], default=None)
        peak_server_error_day = max(
            (item for item in daily_traffic if item["server_errors"]),
            key=lambda item: item["server_errors"], default=None)
        peak_bandwidth_day = max((item for item in daily_traffic if item["bytes"]),
                                 key=lambda item: item["bytes"], default=None)
        return {
            "total_requests": len(self.df),
            "malformed_lines": self.malformed_lines,
            "malformed_rate": (self.malformed_lines / (len(self.df) + self.malformed_lines)
                               if len(self.df) + self.malformed_lines else 0.0),
            "malformed_reason_distribution": dict(self.malformed_reasons),
            "source_malformed_reason_distribution": {
                name: dict(self.source_malformed_reasons.get(name, {}))
                for name in dict.fromkeys(self.source_files)
            },
            "malformed_samples": self.malformed_samples,
            "source_summaries": source_summaries,
            "source_status_distributions": source_status_distributions,
            "source_status_family_distributions": source_status_family_distributions,
            "source_protocol_distributions": source_protocol_distributions,
            "source_method_distributions": source_method_distributions,
            "source_top_ips": source_top_ips,
            "source_top_paths": source_top_paths,
            "source_top_error_paths": source_top_error_paths,
            "source_top_user_agents": source_top_user_agents,
            "source_top_referrer_hosts": source_top_referrer_hosts,
            "source_top_bandwidth_ips": source_top_bandwidth_ips,
            "source_top_bandwidth_paths": source_top_bandwidth_paths,
            "source_query_summaries": source_query_summaries,
            "source_size_percentiles": source_size_percentiles,
            "hourly_traffic": hourly_traffic,
            "peak_hour": peak_hour,
            "peak_error_hour": peak_error_hour,
            "peak_auth_failure_hour": peak_auth_failure_hour,
            "peak_rate_limited_hour": peak_rate_limited_hour,
            "peak_bot_hour": peak_bot_hour,
            "peak_client_error_hour": peak_client_error_hour,
            "peak_server_error_hour": peak_server_error_hour,
            "peak_bandwidth_hour": peak_bandwidth_hour,
            "daily_traffic": daily_traffic,
            "peak_day": peak_day,
            "peak_error_day": peak_error_day,
            "peak_auth_failure_day": peak_auth_failure_day,
            "peak_rate_limited_day": peak_rate_limited_day,
            "peak_bot_day": peak_bot_day,
            "peak_client_error_day": peak_client_error_day,
            "peak_server_error_day": peak_server_error_day,
            "peak_bandwidth_day": peak_bandwidth_day,
            "unique_ips": self.df["ip"].nunique(),
            "total_bytes": total_bytes,
            "total_bytes_formatted": format_bytes(total_bytes),
            "known_size_responses": known_size_responses,
            "unknown_size_responses": unknown_size_responses,
            "response_size_coverage": known_size_responses / len(self.df) if len(self.df) else 0.0,
            "avg_bytes_per_request": avg_bytes,
            "avg_bytes_per_known_request": avg_bytes,
            "avg_bytes_formatted": format_bytes(avg_bytes),
            "p50_response_bytes": int(p50_bytes) if p50_bytes is not None else None,
            "p95_response_bytes": int(p95_bytes) if p95_bytes is not None else None,
            "bot_requests": bot_requests,
            "bot_request_rate": bot_requests / len(self.df) if len(self.df) else 0.0,
            "bot_bytes": bot_bytes,
            "query_requests": query_requests,
            "query_request_rate": query_requests / len(self.df) if len(self.df) else 0.0,
            "auth_failures": auth_failure_count,
            "auth_failure_rate": auth_failure_count / len(self.df) if len(self.df) else 0.0,
            "client_errors": client_error_count,
            "client_error_rate": client_error_count / len(self.df) if len(self.df) else 0.0,
            "server_errors": server_error_count,
            "server_error_rate": server_error_count / len(self.df) if len(self.df) else 0.0,
            "date_range": {
                "start": dates.min().strftime("%Y-%m-%d %H:%M:%S UTC") if not dates.empty else "N/A",
                "end": dates.max().strftime("%Y-%m-%d %H:%M:%S UTC") if not dates.empty else "N/A",
            },
            "status_distribution": self.df["status"].value_counts().to_dict(),
            "status_family_distribution": {
                f"{family}xx": int((self.df["status"] // 100 == family).sum())
                for family in range(1, 6)
            },
            "error_rate": float(self.df["is_error"].mean()) if not self.df.empty else 0.0,
            "top_ips": self.df["ip"].value_counts().head(10).to_dict(),
            "top_ip_summaries": top_ip_summaries,
            "top_error_ips": top_error_ips,
            "top_error_paths": top_error_paths,
            "top_not_found_paths": top_not_found_paths,
            "top_auth_failure_paths": top_auth_failure_paths,
            "top_redirect_paths": top_redirect_paths,
            "top_rate_limited_paths": top_rate_limited_paths,
            "top_server_error_paths": top_server_error_paths,
            "top_paths": top_paths,
            "top_urls": report_urls.value_counts().head(10).to_dict(),
            "top_bandwidth_ips": top_bandwidth_ips,
            "top_bandwidth_ip_details": top_bandwidth_ip_details,
            "top_bandwidth_urls": top_bandwidth_urls,
            "top_bandwidth_paths": top_bandwidth_paths,
            "method_distribution": method_distribution,
            "method_error_rates": method_error_rates,
            "protocol_distribution": protocol_distribution,
            "protocol_error_rates": protocol_error_rates,
            "top_user_agents": top_user_agents,
            "top_user_agent_details": top_user_agent_details,
            "top_referrer_hosts": top_referrer_hosts,
            "top_referrer_host_details": top_referrer_host_details,
        }

    def create_visualizations(self):
        if self.df is None:
            raise ValueError("No data loaded. Please load a log file first.")
        if self.df.empty:
            return {}
        # Keep only observed hours so sparse logs do not allocate every hour
        # between distant timestamps (potentially years apart).
        sized = self.df.assign(size_sum=self.df["size"].astype(object),
                               is_informational=self.df["status"].between(100, 199),
                               is_success=self.df["status"].between(200, 299),
                               is_redirect=self.df["status"].between(300, 399),
                               is_auth_failure=self.df["status"].isin([401, 403]),
                               is_rate_limited=self.df["status"].eq(429),
                               is_client_error=self.df["status"].between(400, 499),
                               is_server_error=self.df["status"].between(500, 599))
        hourly = sized.groupby(self.df["datetime"].dt.floor("h")).agg(
            requests=("status", "count"), errors=("is_error", "sum"),
            informational=("is_informational", "sum"),
            success=("is_success", "sum"), redirects=("is_redirect", "sum"),
            auth_failures=("is_auth_failure", "sum"),
            rate_limited=("is_rate_limited", "sum"),
            client_errors=("is_client_error", "sum"),
            server_errors=("is_server_error", "sum"),
            unique_ips=("ip", "nunique"),
            bot_requests=("is_bot", "sum"),
            bytes=("size_sum", "sum")
        )
        daily = sized.groupby(self.df["datetime"].dt.floor("D")).agg(
            requests=("status", "count"), errors=("is_error", "sum"),
            informational=("is_informational", "sum"),
            success=("is_success", "sum"), redirects=("is_redirect", "sum"),
            auth_failures=("is_auth_failure", "sum"),
            rate_limited=("is_rate_limited", "sum"),
            client_errors=("is_client_error", "sum"),
            server_errors=("is_server_error", "sum"),
            unique_ips=("ip", "nunique"), bot_requests=("is_bot", "sum"),
            bytes=("size_sum", "sum"))
        status = self.df["status"].value_counts()
        ips = self.df["ip"].value_counts().head(15)
        methods = self.df["method"].value_counts()
        traffic_figure = px.scatter(x=hourly.index, y=hourly["requests"],
                                    title="Traffic Over Time (Hourly)",
                                    labels={"x": "Time (UTC)", "y": "Requests"})
        traffic_figure.update_traces(name="Requests", showlegend=True)
        traffic_figure.add_scatter(x=hourly.index, y=hourly["unique_ips"],
                                   mode="lines+markers", name="Unique client IPs")
        traffic_figure.add_scatter(x=hourly.index, y=hourly["bot_requests"],
                                   mode="lines+markers", name="Likely bot requests")
        daily_traffic_figure = px.scatter(
            x=daily.index, y=daily["requests"], title="Traffic Over Time (Daily)",
            labels={"x": "Day (UTC)", "y": "Requests"})
        daily_traffic_figure.update_traces(name="Requests", showlegend=True)
        daily_traffic_figure.add_scatter(
            x=daily.index, y=daily["unique_ips"], mode="lines+markers",
            name="Unique client IPs")
        daily_traffic_figure.add_scatter(
            x=daily.index, y=daily["bot_requests"], mode="lines+markers",
            name="Likely bot requests")
        hourly_bot_rate_figure = px.scatter(
            x=hourly.index, y=hourly["bot_requests"] / hourly["requests"],
            title="Likely Bot Rate Over Time (Hourly)",
            labels={"x": "Time (UTC)", "y": "Likely Bot Rate"})
        hourly_bot_rate_figure.update_yaxes(tickformat=".0%")
        daily_bot_rate_figure = px.scatter(
            x=daily.index, y=daily["bot_requests"] / daily["requests"],
            title="Likely Bot Rate Over Time (Daily)",
            labels={"x": "Day (UTC)", "y": "Likely Bot Rate"})
        daily_bot_rate_figure.update_yaxes(tickformat=".0%")
        status_family_figure = px.scatter(
            x=hourly.index, y=hourly["informational"],
            title="Status Families Over Time (Hourly)",
            labels={"x": "Time (UTC)", "y": "Requests"})
        status_family_figure.update_traces(name="1xx", showlegend=True)
        for name, column in (("2xx", "success"), ("3xx", "redirects"),
                             ("4xx", "client_errors"), ("5xx", "server_errors")):
            status_family_figure.add_scatter(
                x=hourly.index, y=hourly[column], mode="lines+markers", name=name)
        daily_status_family_figure = px.scatter(
            x=daily.index, y=daily["informational"],
            title="Status Families Over Time (Daily)",
            labels={"x": "Day (UTC)", "y": "Requests"})
        daily_status_family_figure.update_traces(name="1xx", showlegend=True)
        for name, column in (("2xx", "success"), ("3xx", "redirects"),
                             ("4xx", "client_errors"), ("5xx", "server_errors")):
            daily_status_family_figure.add_scatter(
                x=daily.index, y=daily[column], mode="lines+markers", name=name)
        hourly_auth_failure_rate_figure = px.scatter(
            x=hourly.index, y=hourly["auth_failures"] / hourly["requests"],
            title="Authentication Failure Rate Over Time (Hourly)",
            labels={"x": "Time (UTC)", "y": "401/403 Rate"})
        hourly_auth_failure_rate_figure.update_yaxes(tickformat=".0%")
        daily_auth_failure_rate_figure = px.scatter(
            x=daily.index, y=daily["auth_failures"] / daily["requests"],
            title="Authentication Failure Rate Over Time (Daily)",
            labels={"x": "Day (UTC)", "y": "401/403 Rate"})
        daily_auth_failure_rate_figure.update_yaxes(tickformat=".0%")
        hourly_rate_limited_figure = px.scatter(
            x=hourly.index, y=hourly["rate_limited"] / hourly["requests"],
            title="429 Rate Over Time (Hourly)",
            labels={"x": "Time (UTC)", "y": "429 Rate"})
        hourly_rate_limited_figure.update_yaxes(tickformat=".0%")
        daily_rate_limited_figure = px.scatter(
            x=daily.index, y=daily["rate_limited"] / daily["requests"],
            title="429 Rate Over Time (Daily)",
            labels={"x": "Day (UTC)", "y": "429 Rate"})
        daily_rate_limited_figure.update_yaxes(tickformat=".0%")
        error_rate_figure = px.scatter(
            x=hourly.index, y=hourly["errors"] / hourly["requests"],
            title="Error Rate Over Time (Hourly)",
            labels={"x": "Time (UTC)", "y": "Error Rate"})
        error_rate_figure.update_traces(name="All errors", showlegend=True)
        error_rate_figure.add_scatter(
            x=hourly.index, y=hourly["client_errors"] / hourly["requests"],
            mode="lines+markers", name="4xx")
        error_rate_figure.add_scatter(
            x=hourly.index, y=hourly["server_errors"] / hourly["requests"],
            mode="lines+markers", name="5xx")
        error_rate_figure.update_yaxes(tickformat=".0%")
        daily_error_rate_figure = px.scatter(
            x=daily.index, y=daily["errors"] / daily["requests"],
            title="Error Rate Over Time (Daily)",
            labels={"x": "Day (UTC)", "y": "Error Rate"})
        daily_error_rate_figure.update_traces(name="All errors", showlegend=True)
        daily_error_rate_figure.add_scatter(
            x=daily.index, y=daily["client_errors"] / daily["requests"],
            mode="lines+markers", name="4xx")
        daily_error_rate_figure.add_scatter(
            x=daily.index, y=daily["server_errors"] / daily["requests"],
            mode="lines+markers", name="5xx")
        daily_error_rate_figure.update_yaxes(tickformat=".0%")
        return {
            "traffic_timeline": traffic_figure,
            "daily_traffic_timeline": daily_traffic_figure,
            "hourly_bot_rate_timeline": hourly_bot_rate_figure,
            "daily_bot_rate_timeline": daily_bot_rate_figure,
            "hourly_status_family_timeline": status_family_figure,
            "daily_status_family_timeline": daily_status_family_figure,
            "hourly_auth_failure_rate_timeline": hourly_auth_failure_rate_figure,
            "daily_auth_failure_rate_timeline": daily_auth_failure_rate_figure,
            "hourly_rate_limited_timeline": hourly_rate_limited_figure,
            "daily_rate_limited_timeline": daily_rate_limited_figure,
            "bandwidth_timeline": px.scatter(x=hourly.index, y=hourly["bytes"],
                                          title="Bandwidth Over Time (Hourly)",
                                          labels={"x": "Time (UTC)", "y": "Bytes Transferred"}),
            "daily_bandwidth_timeline": px.scatter(
                x=daily.index, y=daily["bytes"],
                title="Bandwidth Over Time (Daily)",
                labels={"x": "Day (UTC)", "y": "Known Response Bytes"}),
            "error_rate_timeline": error_rate_figure,
            "daily_error_rate_timeline": daily_error_rate_figure,
            "status_distribution": px.pie(values=status.values, names=status.index,
                                           title="HTTP Status Codes"),
            "top_ips": px.bar(x=ips.values, y=ips.index, orientation="h",
                              title="Top IP Addresses", labels={"x": "Requests", "y": "IP"}),
            "method_distribution": px.bar(x=methods.index, y=methods.values,
                                          title="HTTP Methods"),
        }

    def export_report(self, filename="log_analysis_report.html"):
        Path(filename).write_text(self.to_html(), encoding="utf-8")
        return filename

    def to_html(self):
        """Render the current analysis as HTML without writing a file."""
        report = self.generate_traffic_report()
        anomalies = self.detect_anomalies()
        items = "".join(
            "<li><strong>{}</strong> ({}) — {}</li>".format(
                escape(str(item["type"])), escape(str(item["severity"])),
                escape(", ".join(f"{key}: {value}" for key, value in item.items()
                                 if key not in {"type", "severity"})),
            ) for item in anomalies
        ) or "<li>None detected</li>"
        rows = "".join(
            f"<tr><td>{escape(str(ip))}</td><td>{stats['requests']:,}</td>"
            f"<td>{stats['errors']:,}</td><td>{stats['client_errors']:,}</td>"
            f"<td>{stats['server_errors']:,}</td><td>{stats['auth_failures']:,}</td>"
            f"<td>{stats['error_rate']:.2%}</td>"
            f"<td>{format_bytes(stats['bytes'])}</td><td>{stats['bot_requests']:,}</td>"
            f"<td>{stats['unique_paths']:,}</td>"
            f"<td>{stats['first_request_utc']}</td><td>{stats['last_request_utc']}</td></tr>"
            for ip, stats in report["top_ip_summaries"].items()
        )
        bw_rows = "".join(
            f"<tr><td>{escape(str(ip))}</td><td>{format_bytes(stats['bytes'])}</td>"
            f"<td>{stats['byte_share']:.2%}</td>"
            f"<td>{stats['requests']:,}</td><td>{stats['unique_paths']:,}</td>"
            f"<td>{stats['bot_requests']:,}</td><td>{stats['errors']:,}</td>"
            f"<td>{stats['error_rate']:.2%}</td><td>{stats['size_coverage']:.2%}</td></tr>"
            for ip, stats in report["top_bandwidth_ip_details"].items()
        )
        bw_path_rows = "".join(
            f"<tr><td>{escape(str(path))}</td><td>{format_bytes(stats['bytes'])}</td>"
            f"<td>{stats['byte_share']:.2%}</td>"
            f"<td>{stats['requests']:,}</td><td>{stats['unique_ips']:,}</td>"
            f"<td>{stats['bot_requests']:,}</td><td>{stats['errors']:,}</td>"
            f"<td>{stats['error_rate']:.2%}</td><td>{stats['size_coverage']:.2%}</td>"
            f"<td>{format_bytes(stats['avg_known_response_bytes']) if stats['avg_known_response_bytes'] is not None else 'N/A'}</td></tr>"
            for path, stats in report["top_bandwidth_paths"].items()
        )
        error_rows = "".join(
            f"<tr><td>{escape(str(ip))}</td><td>{stats['errors']:,}</td>"
            f"<td>{stats['error_share']:.2%}</td>"
            f"<td>{stats['client_errors']:,}</td><td>{stats['server_errors']:,}</td>"
            f"<td>{stats['auth_failures']:,}</td>"
            f"<td>{stats['unique_error_paths']:,}</td>"
            f"<td>{stats['requests']:,}</td><td>{stats['error_rate']:.2%}</td>"
            f"<td>{stats['first_error_utc']}</td><td>{stats['last_error_utc']}</td></tr>"
            for ip, stats in report["top_error_ips"].items()
        )
        error_path_rows = "".join(
            f"<tr><td>{escape(str(path))}</td><td>{stats['errors']:,}</td>"
            f"<td>{stats['error_share']:.2%}</td>"
            f"<td>{stats['client_errors']:,}</td><td>{stats['server_errors']:,}</td>"
            f"<td>{stats['auth_failures']:,}</td>"
            f"<td>{stats['requests']:,}</td><td>{stats['error_rate']:.2%}</td>"
            f"<td>{stats['unique_error_ips']:,}</td>"
            f"<td>{stats['first_error_utc']}</td><td>{stats['last_error_utc']}</td></tr>"
            for path, stats in report["top_error_paths"].items()
        )
        not_found_rows = "".join(
            f"<tr><td>{escape(str(path))}</td><td>{stats['requests']:,}</td>"
            f"<td>{stats['unique_ips']:,}</td></tr>"
            for path, stats in report["top_not_found_paths"].items()
        )
        auth_path_rows = "".join(
            f"<tr><td>{escape(str(path))}</td><td>{stats['requests']:,}</td>"
            f"<td>{stats['unauthorized']:,}</td><td>{stats['forbidden']:,}</td>"
            f"<td>{stats['unique_ips']:,}</td></tr>"
            for path, stats in report["top_auth_failure_paths"].items()
        )
        redirect_rows = "".join(
            f"<tr><td>{escape(str(path))}</td><td>{stats['requests']:,}</td>"
            f"<td>{stats['unique_ips']:,}</td></tr>"
            for path, stats in report["top_redirect_paths"].items()
        )
        rate_limited_rows = "".join(
            f"<tr><td>{escape(str(path))}</td><td>{stats['requests']:,}</td>"
            f"<td>{stats['unique_ips']:,}</td></tr>"
            for path, stats in report["top_rate_limited_paths"].items()
        )
        server_error_rows = "".join(
            f"<tr><td>{escape(str(path))}</td><td>{stats['requests']:,}</td>"
            f"<td>{stats['unique_ips']:,}</td></tr>"
            for path, stats in report["top_server_error_paths"].items()
        )
        source_rows = "".join(
            f"<tr><td>{escape(item['source_file'])}</td><td>{item['valid_requests']:,}</td>"
            f"<td>{item['unique_ips']:,}</td><td>{item['unique_paths']:,}</td>"
            f"<td>{item['bot_requests']:,}</td><td>{item['bot_request_rate']:.2%}</td>"
            f"<td>{item['malformed_lines']:,}</td><td>{item['malformed_rate']:.2%}</td>"
            f"<td>{item['errors']:,}</td><td>{item['error_share']:.2%}</td>"
            f"<td>{item['client_errors']:,}</td>"
            f"<td>{item['server_errors']:,}</td><td>{item['auth_failures']:,}</td>"
            f"<td>{item['rate_limited']:,}</td>"
            f"<td>{item['redirects']:,}</td>"
            f"<td>{item['error_rate']:.2%}</td><td>{item['unknown_size_responses']:,}</td>"
            f"<td>{item['response_size_coverage']:.2%}</td>"
            f"<td>{item['first_request_utc'] or 'N/A'}</td>"
            f"<td>{item['last_request_utc'] or 'N/A'}</td>"
            f"<td>{item['first_error_utc'] or 'N/A'}</td>"
            f"<td>{item['last_error_utc'] or 'N/A'}</td>"
            f"<td>{format_bytes(item['total_bytes'])}</td><td>{item['byte_share']:.2%}</td></tr>"
            for item in report["source_summaries"]
        )
        source_status_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{status}</td><td>{count:,}</td></tr>"
            for name, statuses in report["source_status_distributions"].items()
            for status, count in statuses.items()
        )
        source_status_family_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{family}</td><td>{count:,}</td></tr>"
            for name, families in report["source_status_family_distributions"].items()
            for family, count in families.items()
        )
        source_protocol_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{escape(str(protocol))}</td>"
            f"<td>{count:,}</td></tr>"
            for name, protocols in report["source_protocol_distributions"].items()
            for protocol, count in protocols.items()
        )
        source_method_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{escape(str(method))}</td>"
            f"<td>{count:,}</td></tr>"
            for name, methods in report["source_method_distributions"].items()
            for method, count in methods.items()
        )
        source_top_ip_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{escape(ip)}</td><td>{count:,}</td></tr>"
            for name, ips in report["source_top_ips"].items()
            for ip, count in ips.items()
        )
        source_top_path_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{escape(path)}</td><td>{count:,}</td></tr>"
            for name, paths in report["source_top_paths"].items()
            for path, count in paths.items()
        )
        source_top_error_path_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{escape(path)}</td><td>{count:,}</td></tr>"
            for name, paths in report["source_top_error_paths"].items()
            for path, count in paths.items()
        )
        source_top_user_agent_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{escape(agent)}</td><td>{count:,}</td></tr>"
            for name, agents in report["source_top_user_agents"].items()
            for agent, count in agents.items()
        )
        source_top_referrer_host_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{escape(host)}</td><td>{count:,}</td></tr>"
            for name, hosts in report["source_top_referrer_hosts"].items()
            for host, count in hosts.items()
        )
        source_top_bandwidth_ip_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{escape(ip)}</td>"
            f"<td>{format_bytes(total)}</td></tr>"
            for name, ips in report["source_top_bandwidth_ips"].items()
            for ip, total in ips.items()
        )
        source_top_bandwidth_path_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{escape(path)}</td>"
            f"<td>{format_bytes(total)}</td></tr>"
            for name, paths in report["source_top_bandwidth_paths"].items()
            for path, total in paths.items()
        )
        source_query_rows = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{stats['query_requests']:,}</td>"
            f"<td>{stats['query_request_rate']:.2%}</td></tr>"
            for name, stats in report["source_query_summaries"].items()
        )
        source_size_percentile_rows = "".join(
            f"<tr><td>{escape(str(name))}</td>"
            f"<td>{format_bytes(stats['p50_response_bytes']) if stats['p50_response_bytes'] is not None else 'N/A'}</td>"
            f"<td>{format_bytes(stats['p95_response_bytes']) if stats['p95_response_bytes'] is not None else 'N/A'}</td></tr>"
            for name, stats in report["source_size_percentiles"].items()
        )
        hourly_rows = "".join(
            f"<tr><td>{item['hour_start_utc']}</td><td>{item['requests']:,}</td>"
            f"<td>{item['unique_ips']:,}</td><td>{item['unique_paths']:,}</td>"
            f"<td>{item['bot_requests']:,}</td><td>{item['bot_request_rate']:.2%}</td>"
            f"<td>{item['errors']:,}</td><td>{item['error_rate']:.2%}</td>"
            f"<td>{format_bytes(item['bytes'])}</td>"
            f"<td>{item['rate_limited']:,}</td><td>{item['redirects']:,}</td>"
            f"<td>{item['client_errors']:,}</td><td>{item['client_error_rate']:.2%}</td>"
            f"<td>{item['server_errors']:,}</td><td>{item['server_error_rate']:.2%}</td>"
            f"<td>{item['auth_failures']:,}</td></tr>"
            for item in report["hourly_traffic"]
        )
        daily_rows = "".join(
            f"<tr><td>{item['date_utc']}</td><td>{item['requests']:,}</td>"
            f"<td>{item['unique_ips']:,}</td><td>{item['unique_paths']:,}</td>"
            f"<td>{item['bot_requests']:,}</td><td>{item['bot_request_rate']:.2%}</td>"
            f"<td>{item['errors']:,}</td><td>{item['error_rate']:.2%}</td>"
            f"<td>{format_bytes(item['bytes'])}</td>"
            f"<td>{item['rate_limited']:,}</td><td>{item['redirects']:,}</td>"
            f"<td>{item['client_errors']:,}</td><td>{item['client_error_rate']:.2%}</td>"
            f"<td>{item['server_errors']:,}</td><td>{item['server_error_rate']:.2%}</td>"
            f"<td>{item['auth_failures']:,}</td></tr>"
            for item in report["daily_traffic"]
        )
        malformed_rows = "".join(
            f"<tr><td>{escape(item['source_file'] or '<memory>')}</td>"
            f"<td>{item['line_number']:,}</td><td>{escape(item['reason'])}</td></tr>"
            for item in report["malformed_samples"]
        )
        malformed_reason_rows = "".join(
            f"<tr><td>{escape(reason)}</td><td>{count:,}</td></tr>"
            for reason, count in report["malformed_reason_distribution"].items()
        )
        source_reason_rows = "".join(
            f"<tr><td>{escape(name)}</td><td>{escape(reason)}</td><td>{count:,}</td></tr>"
            for name, reasons in report["source_malformed_reason_distribution"].items()
            for reason, count in reasons.items()
        )
        status_rows = "".join(
            f"<tr><td>{status}</td><td>{count:,}</td></tr>"
            for status, count in report["status_distribution"].items()
        )
        family_rows = "".join(
            f"<tr><td>{family}</td><td>{count:,}</td></tr>"
            for family, count in report["status_family_distribution"].items()
        )
        method_rows = "".join(
            f"<tr><td>{escape(str(method))}</td><td>{stats['requests']:,}</td>"
            f"<td>{stats['unique_ips']:,}</td>"
            f"<td>{stats['errors']:,}</td><td>{stats['client_errors']:,}</td>"
            f"<td>{stats['server_errors']:,}</td><td>{stats['auth_failures']:,}</td>"
            f"<td>{stats['rate_limited']:,}</td>"
            f"<td>{stats['redirects']:,}</td>"
            f"<td>{stats['error_rate']:.2%}</td>"
            f"<td>{format_bytes(stats['response_bytes'])}</td>"
            f"<td>{stats['size_coverage']:.2%}</td></tr>"
            for method, stats in report["method_error_rates"].items()
        )
        protocol_rows = "".join(
            f"<tr><td>{escape(str(protocol))}</td><td>{stats['requests']:,}</td>"
            f"<td>{stats['unique_ips']:,}</td>"
            f"<td>{stats['errors']:,}</td><td>{stats['client_errors']:,}</td>"
            f"<td>{stats['server_errors']:,}</td><td>{stats['auth_failures']:,}</td>"
            f"<td>{stats['rate_limited']:,}</td>"
            f"<td>{stats['redirects']:,}</td>"
            f"<td>{stats['error_rate']:.2%}</td>"
            f"<td>{format_bytes(stats['response_bytes'])}</td>"
            f"<td>{stats['size_coverage']:.2%}</td></tr>"
            for protocol, stats in report["protocol_error_rates"].items()
        )
        agent_rows = "".join(
            f"<tr><td>{escape(str(agent))}</td><td>{stats['requests']:,}</td>"
            f"<td>{stats['errors']:,}</td><td>{stats['client_errors']:,}</td>"
            f"<td>{stats['server_errors']:,}</td><td>{stats['auth_failures']:,}</td>"
            f"<td>{stats['error_rate']:.2%}</td>"
            f"<td>{stats['unique_ips']:,}</td>"
            f"<td>{format_bytes(stats['response_bytes'])}</td>"
            f"<td>{stats['size_coverage']:.2%}</td></tr>"
            for agent, stats in report["top_user_agent_details"].items()
        )
        referrer_rows = "".join(
            f"<tr><td>{escape(str(host))}</td><td>{stats['requests']:,}</td>"
            f"<td>{stats['errors']:,}</td><td>{stats['client_errors']:,}</td>"
            f"<td>{stats['server_errors']:,}</td><td>{stats['auth_failures']:,}</td>"
            f"<td>{stats['error_rate']:.2%}</td>"
            f"<td>{stats['unique_ips']:,}</td>"
            f"<td>{format_bytes(stats['response_bytes'])}</td>"
            f"<td>{stats['size_coverage']:.2%}</td></tr>"
            for host, stats in report["top_referrer_host_details"].items()
        )
        path_rows = "".join(
            f"<tr><td>{escape(str(path))}</td><td>{stats['requests']:,}</td>"
            f"<td>{format_bytes(stats['bytes'])}</td>"
            f"<td>{stats['unique_ips']:,}</td><td>{stats['errors']:,}</td>"
            f"<td>{stats['client_errors']:,}</td><td>{stats['server_errors']:,}</td>"
            f"<td>{stats['auth_failures']:,}</td>"
            f"<td>{stats['rate_limited']:,}</td>"
            f"<td>{stats['redirects']:,}</td>"
            f"<td>{stats['error_rate']:.2%}</td>"
            f"<td>{stats['size_coverage']:.2%}</td></tr>"
            for path, stats in report["top_paths"].items()
        )
        peak_hour_text = (
            f"{report['peak_hour']['hour_start_utc']} · {report['peak_hour']['requests']:,} "
            f"{'request' if report['peak_hour']['requests'] == 1 else 'requests'}"
            if report["peak_hour"] else "N/A"
        )
        peak_day_text = (
            f"{report['peak_day']['date_utc']} · {report['peak_day']['requests']:,} "
            f"{'request' if report['peak_day']['requests'] == 1 else 'requests'}"
            if report["peak_day"] else "N/A"
        )
        peak_error_hour_text = (
            f"{report['peak_error_hour']['hour_start_utc']} · "
            f"{report['peak_error_hour']['errors']:,} "
            f"{'error' if report['peak_error_hour']['errors'] == 1 else 'errors'}"
            if report["peak_error_hour"] else "N/A"
        )
        peak_error_day_text = (
            f"{report['peak_error_day']['date_utc']} · "
            f"{report['peak_error_day']['errors']:,} "
            f"{'error' if report['peak_error_day']['errors'] == 1 else 'errors'}"
            if report["peak_error_day"] else "N/A"
        )
        peak_bandwidth_hour_text = (
            f"{report['peak_bandwidth_hour']['hour_start_utc']} · "
            f"{format_bytes(report['peak_bandwidth_hour']['bytes'])}"
            if report["peak_bandwidth_hour"] else "N/A"
        )
        peak_bandwidth_day_text = (
            f"{report['peak_bandwidth_day']['date_utc']} · "
            f"{format_bytes(report['peak_bandwidth_day']['bytes'])}"
            if report["peak_bandwidth_day"] else "N/A"
        )
        content = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Network Log Analysis</title>
<style>body{{font:16px system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem}}
table{{border-collapse:collapse;width:100%;margin-bottom:1.5rem}}td,th{{border:1px solid #ccc;padding:.5rem;text-align:left}}
</style></head><body><h1>Network Log Analysis</h1>
<p>Valid requests: {report['total_requests']:,} · Malformed lines: {report['malformed_lines']:,}
· Unique IPs: {report['unique_ips']:,} · Known response bytes: {report['total_bytes_formatted']} (avg: {report['avg_bytes_formatted']}/known-size req) · Error rate: {report['error_rate']:.2%}</p>
<p>Response-size coverage: {report['response_size_coverage']:.2%} · Unknown-size responses: {report['unknown_size_responses']:,}</p>
<p>4xx client errors: {report['client_errors']:,} ({report['client_error_rate']:.2%} of valid requests) · 5xx server errors: {report['server_errors']:,} ({report['server_error_rate']:.2%} of valid requests)</p>
<p>Malformed-line rate: {report['malformed_rate']:.2%} of valid and malformed nonempty lines</p>
<p>Known response size P50 / P95: {format_bytes(report['p50_response_bytes']) if report['p50_response_bytes'] is not None else 'N/A'} / {format_bytes(report['p95_response_bytes']) if report['p95_response_bytes'] is not None else 'N/A'}</p>
<p>Likely bot requests: {report['bot_requests']:,} ({report['bot_request_rate']:.2%}) · Response bytes: {format_bytes(report['bot_bytes'])}</p>
<p>Requests with query parameters: {report['query_requests']:,} ({report['query_request_rate']:.2%})</p>
<p>Authentication failures (401/403): {report['auth_failures']:,} ({report['auth_failure_rate']:.2%} of valid requests)</p>
<p>Range: {report['date_range']['start']} to {report['date_range']['end']}</p>
<p>Busiest observed hour (UTC): {peak_hour_text}</p>
<p>Busiest observed day (UTC): {peak_day_text}</p>
<p>Peak error hour (UTC): {peak_error_hour_text}</p>
<p>Peak error day (UTC): {peak_error_day_text}</p>
<p>Peak authentication failure hour (UTC): {format_peak_count(report['peak_auth_failure_hour'], 'hour_start_utc', 'auth_failures', 'failures')}</p>
<p>Peak authentication failure day (UTC): {format_peak_count(report['peak_auth_failure_day'], 'date_utc', 'auth_failures', 'failures')}</p>
<p>Peak 429 hour (UTC): {format_peak_count(report['peak_rate_limited_hour'], 'hour_start_utc', 'rate_limited', 'responses')}</p>
<p>Peak 429 day (UTC): {format_peak_count(report['peak_rate_limited_day'], 'date_utc', 'rate_limited', 'responses')}</p>
<p>Peak likely bot hour (UTC): {format_peak_count(report['peak_bot_hour'], 'hour_start_utc', 'bot_requests', 'requests')}</p>
<p>Peak likely bot day (UTC): {format_peak_count(report['peak_bot_day'], 'date_utc', 'bot_requests', 'requests')}</p>
<p>Peak 4xx hour (UTC): {format_peak_count(report['peak_client_error_hour'], 'hour_start_utc', 'client_errors', 'errors')}</p>
<p>Peak 4xx day (UTC): {format_peak_count(report['peak_client_error_day'], 'date_utc', 'client_errors', 'errors')}</p>
<p>Peak 5xx hour (UTC): {format_peak_count(report['peak_server_error_hour'], 'hour_start_utc', 'server_errors', 'errors')}</p>
<p>Peak 5xx day (UTC): {format_peak_count(report['peak_server_error_day'], 'date_utc', 'server_errors', 'errors')}</p>
<p>Peak response bytes hour (UTC): {peak_bandwidth_hour_text}</p>
<p>Peak response bytes day (UTC): {peak_bandwidth_day_text}</p>
<h2>Input Sources</h2><table><tr><th>Source</th><th>Valid requests</th><th>Unique client IPs</th><th>Unique paths</th><th>Likely bot requests</th><th>Likely bot rate</th><th>Malformed lines</th><th>Malformed rate</th><th>Errors</th><th>Share of all errors</th><th>4xx</th><th>5xx</th><th>401/403</th><th>429</th><th>3xx</th><th>Error rate</th><th>Unknown sizes</th><th>Size coverage</th><th>First request UTC</th><th>Last request UTC</th><th>First error UTC</th><th>Last error UTC</th><th>Response bytes</th><th>Share of measured bytes</th></tr>{source_rows}</table>
<h2>Status Codes by Source</h2><table><tr><th>Source</th><th>Status</th><th>Requests</th></tr>{source_status_rows}</table>
<h2>Status Families by Source</h2><table><tr><th>Source</th><th>Family</th><th>Requests</th></tr>{source_status_family_rows}</table>
<h2>Request Protocols by Source</h2><table><tr><th>Source</th><th>Protocol</th><th>Requests</th></tr>{source_protocol_rows}</table>
<h2>HTTP Methods by Source</h2><table><tr><th>Source</th><th>Method</th><th>Requests</th></tr>{source_method_rows}</table>
<h2>Top Client IPs by Source</h2><table><tr><th>Source</th><th>IP address</th><th>Requests</th></tr>{source_top_ip_rows}</table>
<h2>Top Paths by Source</h2><table><tr><th>Source</th><th>URL path</th><th>Requests</th></tr>{source_top_path_rows}</table>
<h2>Top Error Paths by Source</h2><table><tr><th>Source</th><th>URL path</th><th>Errors</th></tr>{source_top_error_path_rows}</table>
<h2>Top User Agents by Source</h2><table><tr><th>Source</th><th>User agent</th><th>Requests</th></tr>{source_top_user_agent_rows}</table>
<h2>Top Referrer Hosts by Source</h2><table><tr><th>Source</th><th>Referrer host</th><th>Requests</th></tr>{source_top_referrer_host_rows}</table>
<h2>Top Response-Byte Client IPs by Source</h2><table><tr><th>Source</th><th>IP address</th><th>Known response bytes</th></tr>{source_top_bandwidth_ip_rows}</table>
<h2>Top Response-Byte Paths by Source</h2><table><tr><th>Source</th><th>URL path</th><th>Known response bytes</th></tr>{source_top_bandwidth_path_rows}</table>
<h2>Query Use by Source</h2><table><tr><th>Source</th><th>Requests with query</th><th>Share of valid requests</th></tr>{source_query_rows}</table>
<h2>Known Response Size Percentiles by Source</h2><table><tr><th>Source</th><th>P50</th><th>P95</th></tr>{source_size_percentile_rows}</table>
<h2>Malformed Line Locations</h2><p>First {MAX_MALFORMED_SAMPLES} skipped nonempty lines, without raw contents.</p><table><tr><th>Source</th><th>Line</th><th>Reason</th></tr>{malformed_rows}</table>
<h2>Malformed Line Reasons</h2><table><tr><th>Reason</th><th>Lines</th></tr>{malformed_reason_rows}</table>
<h2>Malformed Reasons by Source</h2><table><tr><th>Source</th><th>Reason</th><th>Lines</th></tr>{source_reason_rows}</table>
<h2>Hourly Traffic (UTC)</h2><table><tr><th>Hour starting</th><th>Requests</th><th>Unique client IPs</th><th>Unique paths</th><th>Likely bot requests</th><th>Likely bot rate</th><th>Errors</th><th>Error rate</th><th>Response bytes</th><th>429</th><th>3xx</th><th>4xx</th><th>4xx rate</th><th>5xx</th><th>5xx rate</th><th>401/403</th></tr>{hourly_rows}</table>
<h2>Daily Traffic (UTC)</h2><table><tr><th>Date</th><th>Requests</th><th>Unique client IPs</th><th>Unique paths</th><th>Likely bot requests</th><th>Likely bot rate</th><th>Errors</th><th>Error rate</th><th>Response bytes</th><th>429</th><th>3xx</th><th>4xx</th><th>4xx rate</th><th>5xx</th><th>5xx rate</th><th>401/403</th></tr>{daily_rows}</table>
<h2>Status Codes</h2><table><tr><th>Status</th><th>Requests</th></tr>{status_rows}</table>
<h2>Status Families</h2><table><tr><th>Family</th><th>Requests</th></tr>{family_rows}</table>
<h2>HTTP Methods</h2><table><tr><th>Method</th><th>Requests</th><th>Unique client IPs</th><th>Errors</th><th>4xx</th><th>5xx</th><th>401/403</th><th>429</th><th>3xx</th><th>Error rate</th><th>Response bytes</th><th>Size coverage</th></tr>{method_rows}</table>
<h2>Request Protocols</h2><table><tr><th>Protocol</th><th>Requests</th><th>Unique client IPs</th><th>Errors</th><th>4xx</th><th>5xx</th><th>401/403</th><th>429</th><th>3xx</th><th>Error rate</th><th>Response bytes</th><th>Size coverage</th></tr>{protocol_rows}</table>
<h2>Top User Agents</h2><table><tr><th>User agent</th><th>Requests</th><th>Errors</th><th>4xx</th><th>5xx</th><th>401/403</th><th>Error rate</th><th>Unique client IPs</th><th>Response bytes</th><th>Size coverage</th></tr>{agent_rows}</table>
<h2>Top Referrer Hosts</h2><table><tr><th>Host</th><th>Requests</th><th>Errors</th><th>4xx</th><th>5xx</th><th>401/403</th><th>Error rate</th><th>Unique client IPs</th><th>Response bytes</th><th>Size coverage</th></tr>{referrer_rows}</table>
<h2>Busiest URL Paths</h2><table><tr><th>URL path</th><th>Requests</th><th>Response bytes</th><th>Unique client IPs</th><th>Errors</th><th>4xx</th><th>5xx</th><th>401/403</th><th>429</th><th>3xx</th><th>Error rate</th><th>Size coverage</th></tr>{path_rows}</table>
<h2>Anomalies</h2><ul>{items}</ul>
<h2>Top IP addresses</h2><table><tr><th>IP address</th><th>Requests</th><th>Errors</th><th>4xx</th><th>5xx</th><th>401/403</th><th>Error rate</th><th>Response bytes</th><th>Likely bot requests</th><th>Unique paths</th><th>First request UTC</th><th>Last request UTC</th></tr>{rows}</table>
<h2>Top Error IPs</h2><table><tr><th>IP address</th><th>Errors</th><th>Share of all errors</th><th>4xx</th><th>5xx</th><th>401/403</th><th>Distinct error paths</th><th>Requests</th><th>Error rate</th><th>First error UTC</th><th>Last error UTC</th></tr>{error_rows}</table>
<h2>Top Error Paths</h2><table><tr><th>URL path</th><th>Errors</th><th>Share of all errors</th><th>4xx</th><th>5xx</th><th>401/403</th><th>Requests</th><th>Error rate</th><th>Affected client IPs</th><th>First error UTC</th><th>Last error UTC</th></tr>{error_path_rows}</table>
<h2>Top 404 Paths</h2><table><tr><th>URL path</th><th>404 requests</th><th>Unique IPs</th></tr>{not_found_rows}</table>
<h2>Top Authentication Failure Paths</h2><table><tr><th>URL path</th><th>401/403 requests</th><th>401</th><th>403</th><th>Unique IPs</th></tr>{auth_path_rows}</table>
<h2>Top 3xx Paths</h2><table><tr><th>URL path</th><th>3xx requests</th><th>Unique IPs</th></tr>{redirect_rows}</table>
<h2>Top 429 Paths</h2><table><tr><th>URL path</th><th>429 requests</th><th>Unique IPs</th></tr>{rate_limited_rows}</table>
<h2>Top 5xx Paths</h2><table><tr><th>URL path</th><th>5xx requests</th><th>Unique IPs</th></tr>{server_error_rows}</table>
<h2>Top Bandwidth Consumers</h2><table><tr><th>IP address</th><th>Total Data</th><th>Share of measured bytes</th><th>Requests</th><th>Unique paths</th><th>Likely bot requests</th><th>Errors</th><th>Error rate</th><th>Size coverage</th></tr>{bw_rows}</table>
<h2>Top Bandwidth Paths</h2><table><tr><th>URL path</th><th>Response bytes</th><th>Share of measured bytes</th><th>Requests</th><th>Unique client IPs</th><th>Likely bot requests</th><th>Errors</th><th>Error rate</th><th>Size coverage</th><th>Average known response size</th></tr>{bw_path_rows}</table>
</body></html>"""
        return content

    def export_json(self, filename="log_analysis_report.json", indent=2):
        Path(filename).write_text(self.to_json(indent=indent), encoding="utf-8")
        return filename

    def export_anomalies_json(self, filename="anomalies.json", indent=2):
        Path(filename).write_text(self.to_anomalies_json(indent=indent), encoding="utf-8")
        return filename

    def to_anomalies_json(self, indent=2):
        """Serialize only findings, returning an empty list when none are detected."""
        return json.dumps(self.detect_anomalies(), indent=indent, ensure_ascii=False)

    def to_json(self, indent=2):
        """Serialize the current analysis without writing a report file."""
        if self.df is None:
            raise ValueError("No data loaded. Please load a log file first.")
        report = self.generate_traffic_report()
        anomalies = self.detect_anomalies()
        payload = {
            "metadata": {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "log_file": str(self.log_file_path) if self.log_file_path else None,
                "source_files": self.source_files,
                "high_frequency_threshold": self.high_frequency_threshold,
                "auth_failure_threshold": self.auth_failure_threshold,
                "exfiltration_threshold": self.exfiltration_threshold,
                "suspicious_user_agent_max_length": self.suspicious_user_agent_max_length,
                "high_error_rate_threshold": self.high_error_rate_threshold,
                "burst_threshold": self.burst_threshold,
                "burst_window_seconds": self.burst_window_seconds,
                "not_found_threshold": self.not_found_threshold,
                "not_found_window_seconds": self.not_found_window_seconds,
                "server_error_threshold": self.server_error_threshold,
                "server_error_window_seconds": self.server_error_window_seconds,
                "ip_error_rate_threshold": self.ip_error_rate_threshold,
                "ip_error_min_requests": self.ip_error_min_requests,
                "rate_limit_threshold": self.rate_limit_threshold,
                "rate_limit_window_seconds": self.rate_limit_window_seconds,
                "auth_window_seconds": self.auth_window_seconds,
            },
            "summary": report,
            "anomalies": anomalies,
        }

        def _default_serializer(obj):
            if isinstance(obj, (pd.Timestamp, datetime)):
                return obj.isoformat()
            if hasattr(obj, "item"):
                return obj.item()
            raise TypeError(f"Object of type {type(obj)} is not JSON serializable")

        return json.dumps(payload, indent=indent, default=_default_serializer)

    def export_csv(self, filename="parsed_logs.csv", only_anomalies=False):
        content = self.to_csv(only_anomalies=only_anomalies)
        with open(filename, "w", newline="", encoding="utf-8") as stream:
            stream.write(content)
        return filename

    def to_summary_csv(self, section):
        """Serialize one aggregate report section as CSV, including an empty header."""
        if section not in SUMMARY_CSV_COLUMNS:
            raise ValueError(f"unsupported summary CSV section: {section}")
        data = self.generate_traffic_report()[section]
        if section in ("top_error_ips", "top_error_paths"):
            label = "ip" if section == "top_error_ips" else "path"
            rows = [{label: value, **stats} for value, stats in data.items()]
        elif section in SOURCE_CSV_FIELDS:
            value_field, count_field = SOURCE_CSV_FIELDS[section]
            rows = [{"source_file": name, value_field: value, count_field: count}
                    for name, values in data.items()
                    for value, count in values.items()]
        elif section in ("source_query_summaries", "source_size_percentiles"):
            rows = [{"source_file": name, **stats} for name, stats in data.items()]
        else:
            rows = data
        stream = StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=SUMMARY_CSV_COLUMNS[section])
        writer.writeheader()
        writer.writerows({key: safe_csv_cell(value) for key, value in row.items()}
                         for row in rows)
        return stream.getvalue()

    def export_summary_csv(self, filename, section):
        with open(filename, "w", newline="", encoding="utf-8") as stream:
            stream.write(self.to_summary_csv(section))
        return filename

    def to_csv(self, only_anomalies=False):
        """Serialize parsed rows or anomalies without writing a CSV file."""
        if self.df is None:
            raise ValueError("No data loaded. Please load a log file first.")
        if only_anomalies:
            anomalies = self.detect_anomalies()
            columns = ["type", "severity", "ip", "count", "error_rate", "url", "bytes", "formatted"]
            extra_columns = sorted({key for item in anomalies for key in item} - set(columns))
            stream = StringIO(newline="")
            writer = csv.DictWriter(stream, fieldnames=columns + extra_columns)
            writer.writeheader()
            writer.writerows([
                {key: safe_csv_cell(value) for key, value in item.items()}
                for item in anomalies
            ])
            return stream.getvalue()
        else:
            safe_rows = self.df.copy()
            for column in safe_rows.select_dtypes(include="object"):
                safe_rows[column] = safe_rows[column].map(safe_csv_cell)
            return safe_rows.to_csv(index=False)

    def filter_logs(self, ip=None, status=None, method=None, url_pattern=None,
                    start_date=None, end_date=None, is_error=None, is_bot=None,
                    source_file=None, path=None, protocol=None, url_text=None,
                    has_query=None, size_known=None, user_agent_text=None,
                    min_response_bytes=None, max_response_bytes=None,
                    exclude_ip=None, referrer_host_filter=None, exclude_path=None,
                    ip_cidr=None, exclude_cidr=None, status_family=None,
                    exclude_status=None, exclude_method=None, path_prefix=None,
                    exclude_path_prefix=None, exclude_status_family=None,
                    exclude_source_file=None, auth_failures_only=False,
                    exclude_protocol=None, exclude_referrer_host=None,
                    exclude_user_agent_text=None, exclude_url_text=None,
                    exclude_status_range=None):
        """Filter log records and return a new NetworkLogAnalyzer instance with matching records."""
        if self.df is None:
            raise ValueError("No data loaded. Please load a log file first.")

        filtered_df = self.df.copy()

        if ip is not None:
            filtered_df = filtered_df[filtered_df["ip"] == str(ip)]

        for network_value, exclude in ((ip_cidr, False), (exclude_cidr, True)):
            if network_value is None:
                continue
            try:
                network = ipaddress.ip_network(str(network_value), strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid IP network: {network_value}") from exc

            def in_network(value):
                try:
                    return ipaddress.ip_address(value) in network
                except ValueError:
                    return False

            matches = filtered_df["ip"].map(in_network)
            filtered_df = filtered_df[~matches if exclude else matches]

        if exclude_ip is not None:
            filtered_df = filtered_df[filtered_df["ip"] != str(exclude_ip)]

        if referrer_host_filter is not None:
            filtered_df = filtered_df[
                filtered_df["referer"].map(referrer_host).str.casefold()
                == str(referrer_host_filter).casefold()
            ]

        if exclude_referrer_host is not None:
            filtered_df = filtered_df[
                filtered_df["referer"].map(referrer_host).str.casefold()
                != str(exclude_referrer_host).casefold()
            ]

        if source_file is not None:
            filtered_df = filtered_df[filtered_df["source_file"] == str(source_file)]

        if exclude_source_file is not None:
            filtered_df = filtered_df[
                filtered_df["source_file"] != str(exclude_source_file)
            ]

        if status is not None:
            if isinstance(status, tuple) and len(status) == 2 and isinstance(status[0], int) and isinstance(status[1], int):
                if not 100 <= status[0] <= status[1] <= 599:
                    raise ValueError("status range must be between 100 and 599 in ascending order")
                filtered_df = filtered_df[(filtered_df["status"] >= status[0]) & (filtered_df["status"] <= status[1])]
            elif isinstance(status, (list, set)):
                filtered_df = filtered_df[filtered_df["status"].isin(status)]
            else:
                filtered_df = filtered_df[filtered_df["status"] == int(status)]

        if auth_failures_only:
            filtered_df = filtered_df[filtered_df["status"].isin([401, 403])]

        if status_family is not None:
            family = str(status_family).lower()
            if family not in ("1xx", "2xx", "3xx", "4xx", "5xx"):
                raise ValueError("status_family must be 1xx, 2xx, 3xx, 4xx, or 5xx")
            lower = int(family[0]) * 100
            filtered_df = filtered_df[(filtered_df["status"] >= lower) &
                                      (filtered_df["status"] < lower + 100)]

        if exclude_status_family is not None:
            family = str(exclude_status_family).lower()
            if family not in ("1xx", "2xx", "3xx", "4xx", "5xx"):
                raise ValueError("exclude_status_family must be 1xx, 2xx, 3xx, 4xx, or 5xx")
            lower = int(family[0]) * 100
            filtered_df = filtered_df[(filtered_df["status"] < lower) |
                                      (filtered_df["status"] >= lower + 100)]

        if exclude_status is not None:
            if (isinstance(exclude_status, bool) or not isinstance(exclude_status, int)
                    or not 100 <= exclude_status <= 599):
                raise ValueError("exclude_status must be an HTTP status from 100 to 599")
            filtered_df = filtered_df[filtered_df["status"] != exclude_status]

        if exclude_status_range is not None:
            if (not isinstance(exclude_status_range, (tuple, list))
                    or len(exclude_status_range) != 2
                    or any(type(bound) is not int for bound in exclude_status_range)
                    or not 100 <= exclude_status_range[0] <= exclude_status_range[1] <= 599):
                raise ValueError("exclude_status_range must be two HTTP statuses from 100 to 599 in ascending order")
            filtered_df = filtered_df[
                (filtered_df["status"] < exclude_status_range[0]) |
                (filtered_df["status"] > exclude_status_range[1])
            ]

        if method is not None:
            if isinstance(method, (list, set, tuple)):
                methods = [str(m).upper() for m in method]
                filtered_df = filtered_df[filtered_df["method"].isin(methods)]
            else:
                filtered_df = filtered_df[filtered_df["method"] == str(method).upper()]

        if exclude_method is not None:
            filtered_df = filtered_df[filtered_df["method"] != str(exclude_method).upper()]

        if protocol is not None:
            filtered_df = filtered_df[
                filtered_df["protocol"].str.casefold() == str(protocol).casefold()
            ]

        if exclude_protocol is not None:
            filtered_df = filtered_df[
                filtered_df["protocol"].str.casefold() != str(exclude_protocol).casefold()
            ]

        if url_pattern is not None:
            filtered_df = filtered_df[filtered_df["url"].str.contains(url_pattern, regex=True, na=False)]

        if url_text is not None:
            filtered_df = filtered_df[
                filtered_df["url"].str.contains(str(url_text), regex=False, na=False)
            ]

        if exclude_url_text is not None:
            filtered_df = filtered_df[
                ~filtered_df["url"].str.contains(str(exclude_url_text), regex=False, na=False)
            ]

        if path is not None:
            filtered_df = filtered_df[filtered_df["url"].map(request_path) == str(path)]

        if path_prefix is not None:
            filtered_df = filtered_df[
                filtered_df["url"].map(request_path).str.startswith(str(path_prefix), na=False)
            ]

        if exclude_path_prefix is not None:
            filtered_df = filtered_df[
                ~filtered_df["url"].map(request_path).str.startswith(
                    str(exclude_path_prefix), na=False)
            ]

        if exclude_path is not None:
            filtered_df = filtered_df[filtered_df["url"].map(request_path) != str(exclude_path)]

        ts_start = pd.to_datetime(start_date, utc=True) if start_date is not None else None
        ts_end = pd.to_datetime(end_date, utc=True) if end_date is not None else None
        if ts_start is not None and ts_end is not None and ts_start > ts_end:
            raise ValueError("start_date must be at or before end_date")
        if ts_start is not None:
            filtered_df = filtered_df[filtered_df["datetime"] >= ts_start]

        if ts_end is not None:
            filtered_df = filtered_df[filtered_df["datetime"] <= ts_end]

        if is_error is not None:
            filtered_df = filtered_df[filtered_df["is_error"] == bool(is_error)]

        if is_bot is not None:
            filtered_df = filtered_df[filtered_df["is_bot"] == bool(is_bot)]

        if has_query is not None:
            filtered_df = filtered_df[filtered_df["has_query_params"] == bool(has_query)]

        if size_known is not None:
            filtered_df = filtered_df[filtered_df["size_known"] == bool(size_known)]

        if user_agent_text is not None:
            filtered_df = filtered_df[
                filtered_df["user_agent"].str.contains(str(user_agent_text), case=False,
                                                        regex=False, na=False)
            ]

        if exclude_user_agent_text is not None:
            filtered_df = filtered_df[
                ~filtered_df["user_agent"].str.contains(
                    str(exclude_user_agent_text), case=False, regex=False, na=False)
            ]

        for name, value in (("min_response_bytes", min_response_bytes),
                            ("max_response_bytes", max_response_bytes)):
            if value is not None and (isinstance(value, bool) or not isinstance(value, int)
                                      or value < 0):
                raise ValueError(f"{name} must be a non-negative integer")
        if (min_response_bytes is not None and max_response_bytes is not None
                and min_response_bytes > max_response_bytes):
            raise ValueError("min_response_bytes must be at or below max_response_bytes")
        if min_response_bytes is not None or max_response_bytes is not None:
            filtered_df = filtered_df[filtered_df["size_known"]]
            if min_response_bytes is not None:
                filtered_df = filtered_df[filtered_df["size"] >= min_response_bytes]
            if max_response_bytes is not None:
                filtered_df = filtered_df[filtered_df["size"] <= max_response_bytes]

        new_analyzer = NetworkLogAnalyzer(
            log_file_path=self.log_file_path,
            high_frequency_threshold=self.high_frequency_threshold,
            auth_failure_threshold=self.auth_failure_threshold,
            exfiltration_threshold=self.exfiltration_threshold,
            burst_threshold=self.burst_threshold,
            burst_window_seconds=self.burst_window_seconds,
            auth_window_seconds=self.auth_window_seconds,
            high_error_rate_threshold=self.high_error_rate_threshold,
            not_found_threshold=self.not_found_threshold,
            not_found_window_seconds=self.not_found_window_seconds,
            server_error_threshold=self.server_error_threshold,
            server_error_window_seconds=self.server_error_window_seconds,
            ip_error_rate_threshold=self.ip_error_rate_threshold,
            ip_error_min_requests=self.ip_error_min_requests,
            rate_limit_threshold=self.rate_limit_threshold,
            rate_limit_window_seconds=self.rate_limit_window_seconds,
            suspicious_user_agent_max_length=self.suspicious_user_agent_max_length,
        )
        new_analyzer.df = filtered_df.reset_index(drop=True)
        new_analyzer.source_files = self.source_files.copy()
        new_analyzer.source_malformed = {}
        new_analyzer.source_malformed_reasons = {}
        new_analyzer.malformed_lines = 0
        new_analyzer.malformed_samples = []
        new_analyzer.malformed_reasons = Counter()
        new_analyzer.anomalies = []
        return new_analyzer

    def run_full_analysis(self, log_file_path=None, report_path="log_analysis_report.html"):
        self.load_log_file(log_file_path)
        self.detect_anomalies()
        report = self.generate_traffic_report()
        self.export_report(report_path)
        return report
