# Network Log Analyzer

A Python tool for reviewing Apache and Nginx access logs. It counts traffic, bandwidth consumption, status codes, malformed lines, and error rates by IP and URL path; flags suspicious URLs, sensitive file probes, authentication brute-force attempts, unusually busy IPs, data exfiltration, and high error rates; provides log filtering; and exports structured HTML, JSON, and CSV reports or an interactive Dash dashboard.

## Install

Use Python 3.10 or newer:

```bash
python -m venv .venv
# Activate the environment, then:
python -m pip install -r requirements.txt
```

## Run

```bash
python main.py --generate-sample
python main.py sample_access.log
python main.py anomaly_access.log --json report.json --csv parsed.csv
python main.py access.log --filter-status 500 --json server_errors.json
python main.py access.log.gz --json compressed_report.json
python main.py access.log.bz2 access.log.xz --no-html --json archive_report.json
python main.py access.log access.log.1.gz --json combined_report.json --csv combined_rows.csv
python main.py "access.log*" --no-html --json rotated_report.json
python main.py "logs/**/access.log*" --no-html --json nested_report.json
python main.py access.log access.log.1.gz --filter-source access.log.1.gz --no-html --json rotated_only.json
python main.py access.log --start-date 2026-12-01T00:00:00Z --end-date 2026-12-02T00:00:00Z --errors-only
python main.py access.log --anomalies-csv findings.csv
cat access.log | python main.py - --json piped_report.json
cat access.log | python main.py - --no-html --json - > piped_report.json
cat access.log | python main.py - --no-html --csv - > piped_rows.csv
python main.py access.log --no-html --json report.json --csv rows.csv
python main.py access.log --no-html --summary-csv hourly_traffic hourly.csv
python main.py access.log --no-html --summary-csv daily_traffic daily.csv
python main.py access.log access.log.1.gz --no-html --summary-csv source_summaries sources.csv
python main.py access.log --no-html --summary-csv top_error_ips error_ips.csv
python main.py access.log --no-html --summary-csv top_error_paths error_paths.csv
python main.py access.log access.log.1.gz --no-html --summary-csv source_status_distributions source_statuses.csv
python main.py access.log access.log.1.gz --no-html --summary-csv source_top_ips source_ips.csv
python main.py access.log access.log.1.gz --no-html --summary-csv source_top_paths source_paths.csv
python main.py access.log access.log.1.gz --no-html --summary-csv source_top_bandwidth_ips source_byte_ips.csv
python main.py access.log access.log.1.gz --no-html --summary-csv source_top_bandwidth_paths source_byte_paths.csv
python main.py access.log access.log.1.gz --no-html --summary-csv source_top_error_paths source_error_paths.csv
python main.py access.log access.log.1.gz --no-html --summary-csv source_top_user_agents source_agents.csv
python main.py access.log access.log.1.gz --no-html --summary-csv source_top_referrer_hosts source_referrers.csv
python main.py access.log access.log.1.gz --no-html --summary-csv source_query_summaries source_queries.csv
python main.py access.log access.log.1.gz --no-html --summary-csv source_size_percentiles source_sizes.csv
python main.py access.log --filter-status-range 500 599 --no-html --json server_errors.json
python main.py access.log --filter-path /api/items --no-html --json path_report.json
python main.py access.log --filter-protocol HTTP/2 --no-html --json http2_report.json
python main.py access.log --filter-url-text 'token=x.y' --no-html --json matched_report.json
python main.py access.log --bots-only --no-html --json bot_traffic.json
python main.py access.log --with-query --no-html --json query_traffic.json
python main.py access.log --no-html --json report.json --fail-on-anomaly
python main.py access.log --no-html --json report.json --fail-on-malformed
python main.py --dashboard
```

The command line analysis writes `log_analysis_report.html` to the current directory by default. The dashboard is available at [http://127.0.0.1:8050](http://127.0.0.1:8050). Dashboard uploads are analyzed in memory and do not create a report file. The dashboard binds to localhost.
Report output paths must be distinct from each other and from every input log path; the CLI rejects collisions, including existing hard links to the same file, before writing reports.
HTML and JSON reports include observed hourly and daily request, error, error-rate, and response-byte totals in UTC, the busiest observed hour and day, HTTP status-family and request-protocol counts, error rates by HTTP method, malformed-line rates overall and by source, top client IP details with errors, bytes, likely bot requests, and UTC spans, top user agents and referrer hosts, top 404 and 5xx paths with distinct client counts, P50 and P95 known response sizes, and the count and share of requests with query parameters. Malformed rates use valid plus malformed nonempty lines as the denominator. The dashboard plots hourly overall, 4xx, and 5xx error rates as percentages. Referrer summaries retain only the host; missing referrers appear as `(none)` and malformed or relative referrers as `(no host)`. P50 and P95 use the nearest-rank method over known sizes and are `null`/N/A when no sizes are known. URL summaries and large-response findings redact query text, fragments, and credentials embedded in absolute request URLs; parsed-row CSV retains original URLs for investigation. HTML also shows exact status codes, the busiest URL paths, and the highest-bandwidth paths.
The overall summary separates 4xx client and 5xx server error counts and shows each as a share of valid requests.
The dashboard accepts multiple plain UTF-8, `.gz`, `.bz2`, or `.xz` uploads in one analysis, up to 20 MiB per compressed upload and 20 MiB of total uncompressed content. It gives uploads with duplicate filenames distinct source labels such as `access.log (2)` and warns when an upload has malformed lines or no valid requests. It shows a per-source breakdown with separate 4xx and 5xx counts, overall error counts and rates, response-size coverage, and first and last valid request times in UTC, plus traffic and bandwidth timelines, error-heavy IPs and URL paths, and anomaly details. Apply or exclude an IPv4 or IPv6 CIDR network, apply or exclude an exact IP or URL path (ignoring query values), or apply an exact uploaded source label, referrer host, request protocol, an exact status, status family, or inclusive status range, method, errors-only, bots-only or bot exclusion, query presence, known or unknown response size, an inclusive response-byte range, inclusive UTC date/time bounds, or a literal URL or user agent substring to investigate matching requests. The High Error Rate threshold is a fraction from 0 to 1 and defaults to `0.1`. The 404 burst count and window default to 20 responses and 300 seconds. Byte bounds exclude requests with unknown response sizes. Download JSON, parsed-row CSV, or anomaly CSV for the last applied filters and threshold without writing an intermediate file on the server. Editing a filter field without pressing **Apply filters** leaves the visible analysis and downloads on the previously applied view. Error paths exclude query strings when grouping requests.

The dashboard also lets you set the 5xx and 429 burst counts and windows, and the per-client error rate and minimum request count. Its visible findings and downloads use the last applied values. Download HTML, JSON, parsed-row CSV, or anomaly CSV without writing an intermediate report file on the server.

The dashboard's high-frequency IP request threshold defaults to 100 and uses the last applied value in findings and downloads.
The dashboard can download hourly or daily traffic, source summary, top error IP, top error path, status-code-by-source, top-client-IP-by-source, top-path-by-source, top-response-byte-IP-by-source, top-response-byte-path-by-source, top-error-path-by-source, top-user-agent-by-source, top-referrer-host-by-source, query-use-by-source, and known-size-percentile-by-source CSV for the last applied filters.

Authentication brute-force detection in the dashboard has a configurable failure count and rolling window. The count defaults to the analyzer's automatic threshold (10 with the default high-frequency setting), and the window defaults to 600 seconds.

The dashboard's general request-burst count and rolling window default to 100 requests and 60 seconds. Findings and downloads use the last applied values.

The dashboard's large-response threshold for potential data exfiltration defaults to 10 MiB (10485760 bytes) and can be set in bytes.

The dashboard can change the suspicious user-agent length limit (default: fewer than 20 characters); its findings and downloads use the last applied limit.
The dashboard plots daily overall, 4xx, and 5xx error rates for observed UTC days.
Use **Auth failures only (401/403)** to focus the dashboard and its downloads on failed authentication responses.
Anomaly JSON is also available as a dashboard download and uses the last applied filters.
The dashboard shows the active filters from the last Apply action above the analysis controls.
Input source summaries in HTML, JSON, and the dashboard include distinct client IPs and likely bot request counts for each source.
They also include a count of HTTP 429 responses from each source.
Source summaries include HTTP 3xx response counts for locating redirect traffic in combined logs.
Source summaries also count HTTP 401 and 403 authentication failures for each input file.
They count distinct URL paths per source, grouping query variants under the same path.
Source summaries show the share of valid requests identified as likely bots.
They also show each source's share of measured response bytes in the filtered report.
They show each source's share of all HTTP errors in the filtered report.
They show the first and last error response times in UTC, or N/A when a source has no errors.
HTML, JSON, and the dashboard include exact HTTP status counts for each input source.
They also show request-protocol counts for each source, including sources with no valid requests.
HTML, JSON, and the dashboard show HTTP method counts for each source, including sources with no valid requests.
Hourly and daily traffic rows show separate HTTP 429 and 5xx counts alongside total errors and response bytes.
Reports identify the observed UTC hour and day with the most HTTP errors, using the earliest period for ties.
They also identify the observed hour and day with the most measured response bytes, using the earliest period for ties; N/A is shown when no bytes are known.
They also count HTTP 401 and 403 authentication failures for locating spikes in time.
Hourly and daily rows separate all 4xx client errors from 5xx server errors.
They show 4xx responses as a share of valid requests for each observed hour and day.
They also show 5xx responses as a share of valid requests for each observed hour and day.
They also count 3xx redirects by observed UTC hour and day.
Hourly and daily traffic summaries count distinct client IPs; the dashboard's hourly traffic chart plots that count alongside requests.
Hourly and daily summaries also count distinct URL paths, grouping query variants together.
They count likely bot requests by observed UTC hour and day, and the dashboard plots hourly bot requests.
Hourly and daily traffic rows show the percentage of requests identified as likely bots.
The per-method summary includes response bytes, known-size response counts, and size coverage alongside error rates.
It separates 4xx client errors from 5xx server errors for each HTTP method.
Per-method summaries also count HTTP 401 and 403 authentication failures.
They count HTTP 429 rate-limit responses by method.
They also count 3xx redirects by method.
Per-method summaries also count distinct client IPs.
Top error paths include the number of distinct client IPs that received an error response.
They show the first and last error response times in UTC for each listed path.
They show each path's share of all HTTP error responses in the filtered report.
They split 4xx client errors from 5xx server errors for each path.
They show HTTP 401/403 authentication failures within the 4xx count.
Top authentication failure paths group HTTP 401 and 403 responses by URL path, split the two statuses, and count distinct client IPs without retaining query values.
The summary reports the total HTTP 401/403 count and its share of valid requests.
Top client IP summaries include the number of distinct URL paths visited, ignoring query values.
They split HTTP 4xx and 5xx counts while retaining the total error rate.
Top client IP details also count HTTP 401 and 403 authentication failures separately from other 4xx responses.
Top error IPs split 4xx client errors from 5xx server errors.
They show HTTP 401/403 authentication failures within the 4xx count.
They count distinct URL paths that returned errors to each client, ignoring query values.
They show each client's share of all HTTP error responses in the filtered report.
They show the first and last error response times in UTC for each listed client.
Top bandwidth clients count distinct URL paths without retaining query values.
They also count likely bot requests for each client.
Top bandwidth paths count distinct client IPs for each path.
They also count likely bot requests for each path.
Top user agent summaries include request and error counts and error rates.
They also show how many distinct client IPs used each agent string.
Top user agent details include response bytes, known-size response counts, and size coverage.
They split 4xx client errors from 5xx server errors.
They also count HTTP 401 and 403 authentication failures.
Top referrer host summaries include the same error context without retaining referrer URL paths or query values.
They also count distinct client IPs for each host.
Top referrer host details include response bytes, known-size response counts, and size coverage.
They split 4xx client errors from 5xx server errors.
They also count HTTP 401 and 403 authentication failures.
Request protocol summaries include request and error counts and error rates.
They also include response bytes, known-size response counts, and size coverage.
Per-protocol summaries count distinct client IPs and split 4xx client errors from 5xx server errors.
They also count HTTP 401 and 403 authentication failures.
They count HTTP 429 rate-limit responses by protocol.
They also count 3xx redirects by protocol.
The busiest URL paths include error counts and rates alongside request and response-byte totals in HTML, JSON, and the dashboard.
They split 4xx client errors from 5xx server errors.
They also count HTTP 401 and 403 authentication failures.
They also include distinct client IP counts, grouping query variants under the same path.
The busiest-path summary shows how many response sizes are known and their share of requests.
It also counts HTTP 429 rate-limit responses for each path.
It counts HTTP 3xx redirects for each path.
Top bandwidth paths show known response-size coverage and average bytes per known-size response; the average is unavailable when no sizes are known.
They show each path's share of all measured response bytes in the filtered report.
They also show error counts and rates for each path.
Top bandwidth client IPs show request counts and known response-size coverage alongside bytes, including in the dashboard.
They show each client's share of all measured response bytes in the filtered report.
They also show error counts and rates for the same clients.
Reports also rank paths returning HTTP 429 responses, with request and distinct client counts; query values are omitted from these summaries.
Paths returning HTTP 3xx responses are ranked in the same way.

### Command Line Options

- `log_file`: One or more plain, `.gz`, `.bz2`, or `.xz` log files or wildcard patterns to analyze together, or `-` alone for standard input. `**` searches nested folders; patterns expand in sorted order, ignore matching folders, and fail if no files match. Explicit directory inputs fail with a clear error. Repeated paths and hard-linked aliases are read once, using the first-listed name.
- `--generate-sample`: Generate sample and anomaly test log files.
- `--dashboard`: Launch the interactive Dash web dashboard.
- `--output`, `-o`: Output path for the HTML report (default: `log_analysis_report.html`).
- `--no-html`: Skip HTML output; useful for console, JSON, or CSV only runs. Cannot be combined with `--output`.
- `--json`: Export structured analysis results to JSON (e.g. `--json report.json`), or use `--json -` for standard output. Progress messages go to standard error in that mode.
- `--csv`: Export parsed logs to CSV (e.g. `--csv parsed.csv`), or use `--csv -` for standard output.
- `--anomalies-csv`: Export detected anomaly records to CSV (default filename: `anomalies.csv`), or use `--anomalies-csv -` for standard output. Only one report can target standard output at a time; progress goes to standard error.
- `--anomalies-json`: Export only detected anomaly records as a JSON array (default filename: `anomalies.json`), or use `--anomalies-json -` for standard output. An analysis with no findings produces `[]`.
- `--fail-on-anomaly`: Exit with status 2 if findings are detected, after writing requested reports. Default exit status remains 0 for successful analysis.
- `--fail-on-malformed`: Exit with status 3 if the original input contains malformed lines, after writing requested reports. This checks the input before request filters; status 3 takes precedence when both failure flags apply.
- `--filter-source`: Keep requests from an exact input source path after loading multiple files.
- `--exclude-source`: Exclude requests from one exact input source path; the dashboard accepts an uploaded source label.

- `--threshold`: High frequency IP request threshold (default: 100).
- `--error-rate-threshold`: High Error Rate finding threshold as a fraction from 0 to 1 (default: `0.1`, meaning strictly above 10%).
- `--auth-threshold`: Failed authentication attempt threshold for brute-force detection.
- `--auth-window`: Rolling window in seconds for authentication-failure detection (default: 600).
- `--exfil-threshold`: Data exfiltration response size threshold in bytes (default: 10485760).
- `--burst-threshold`, `--burst-window`: Minimum requests and rolling window length in seconds for request-burst detection (defaults: 100 and 60).
- `--not-found-threshold`, `--not-found-window`: Minimum HTTP 404 responses and rolling window length in seconds for a 404 burst finding (defaults: 20 and 300).
- `--server-error-threshold`, `--server-error-window`: Minimum HTTP 5xx responses and rolling window length in seconds for a 5xx burst finding (defaults: 10 and 300).
- `--rate-limit-threshold`, `--rate-limit-window`: Minimum HTTP 429 responses and rolling window length in seconds for a 429 burst finding (defaults: 10 and 300).
- `--suspicious-agent-max-length`: Flag non-empty user agents shorter than this number of characters (default: 20).
- `--auth-failures-only`: Include only HTTP 401 and 403 responses in the analysis.
- `--ip-error-rate-threshold`, `--ip-error-min-requests`: Flag a client IP when its error rate exceeds the threshold and it has enough requests (defaults: 0.5 and 20).

- `--filter-ip`: Filter logs by specific IP address.
- `--filter-cidr`: Filter by an IPv4 or IPv6 network, such as `192.0.2.0/24`; host bits are accepted and normalized.
- `--exclude-cidr`: Exclude an IPv4 or IPv6 network; can be combined with `--filter-cidr`.
- `--exclude-ip`: Exclude requests from one exact IP address.
- `--filter-status`: Filter logs by HTTP status code.
- `--filter-status-range START END`: Filter by an inclusive HTTP status range, such as `500 599`.
- `--filter-status-family`: Filter by an HTTP status family from `1xx` to `5xx`; can be combined with an exact status or range.
- `--exclude-status-family`: Exclude an HTTP status family from `1xx` to `5xx`; available in the dashboard too.
- `--exclude-status`: Exclude one exact HTTP status code; can be combined with the status family filter.
- `--exclude-status-range START END`: Exclude an inclusive HTTP status range from 100 to 599; can be combined with include filters.
  The dashboard provides start and end controls and uses the last applied range for downloads.
- `--filter-method`: Filter logs by HTTP method (`GET`, `POST`, etc.).
- `--exclude-method`: Exclude one HTTP method, ignoring case; available in the dashboard too.
- `--filter-protocol`: Filter by exact request protocol (case insensitive), such as `HTTP/2`.
- `--exclude-protocol`: Exclude an exact request protocol, ignoring case. Can be combined with other filters.
  The dashboard provides the same exclusion and uses the last applied value for downloads.
- `--filter-url`: Filter logs matching a URL regex pattern.
- `--filter-url-text`: Filter by a literal URL substring, including query text. Cannot be combined with `--filter-url`.
- `--exclude-url-text`: Exclude URLs containing a literal substring, including query text; case sensitive.
  The dashboard provides the same exclusion and uses the last applied value for downloads.
- `--filter-user-agent-text`: Filter by a literal user agent substring, ignoring case.
- `--exclude-user-agent-text`: Exclude a literal user agent substring, ignoring case.
  The dashboard provides the same exclusion and uses the last applied value for downloads.
- `--filter-referrer-host`: Filter by exact referrer host, ignoring case. Use `(none)` for missing referrers or `(no host)` for relative or malformed referrers.
- `--exclude-referrer-host`: Exclude an exact referrer host, ignoring case. The same `(none)` and `(no host)` labels apply.
  The dashboard provides the same exclusion and uses the last applied value for downloads.
- `--filter-path`: Filter by exact URL path, ignoring query strings.
- `--filter-path-prefix`: Filter by a literal URL path prefix, ignoring query strings; use a trailing slash to match a directory such as `/api/`.
- `--exclude-path-prefix`: Exclude a literal URL path prefix, ignoring query strings; available in the dashboard too.
- `--exclude-path`: Exclude one exact URL path, ignoring query strings.
- `--start-date`, `--end-date`: Inclusive ISO 8601 date/time bounds, interpreted as UTC when no offset is given.
- `--errors-only`: Keep only HTTP 4xx/5xx requests.
- `--bots-only`: Keep only requests with a user agent containing `bot`, `crawler`, or `spider` (case insensitive).
- `--exclude-bots`: Exclude requests with those likely bot user agents. Mutually exclusive with `--bots-only`.
- `--with-query`, `--without-query`: Keep only URLs with or without a query string. These options are mutually exclusive.
- `--known-size-only`, `--unknown-size-only`: Keep requests with a measured response size (including zero) or an unknown size (`-`). These options are mutually exclusive.
- `--min-response-bytes`, `--max-response-bytes`: Keep known-size responses within an inclusive non-negative byte range; unknown sizes are excluded when either bound is set.

CSV exports prefix text that begins like a spreadsheet formula with an apostrophe. This keeps cells as text when opened in spreadsheet apps; the exported value will include that prefix.

### Python API

```python
from log_analyzer import NetworkLogAnalyzer

analyzer = NetworkLogAnalyzer(high_frequency_threshold=100)
report = analyzer.run_full_analysis("access.log", report_path="report.html")
print(f"Total requests: {report['total_requests']}")
print(f"Total bandwidth: {report['total_bytes_formatted']}")

# Machine-readable exports
analyzer.export_json("report.json")
analyzer.export_csv("parsed_logs.csv")

# Combine rotated files; duplicate paths are read once, and CSV rows retain source_file and line_number
analyzer.load_log_files(["access.log", "access.log.1.gz"])
print(analyzer.generate_traffic_report()["source_summaries"])

# Fluent log filtering
server_errors = analyzer.filter_logs(status=(500, 599))
print(f"Server errors: {server_errors.generate_traffic_report()['total_requests']}")
```

For in-memory batches, `load_log_texts([(name, text), ...])` requires a distinct name for each source so per-source counts remain unambiguous.

## Input and Detection

The parser accepts Apache/Nginx Common and Combined Log Format lines, including escaped quotes and backslashes in combined-log referer and user-agent fields, with a numeric response size from 0 through 2⁶³−1 or `-` and an HTTP status from 100 to 599. A quoted `"-"` request field is counted with unknown method, URL, and protocol so its HTTP response remains in traffic and error totals. Larger numeric sizes are counted as malformed instead of stopping analysis. Aggregate byte totals use Python integers, so their sums do not wrap at the per-response limit. Plain UTF-8 and gzip (`.gz`), bzip2 (`.bz2`), and xz (`.xz`) compressed files are supported, including UTF-8 byte-order marks. Lines containing invalid UTF-8 bytes are counted as malformed while valid lines in the same input continue to load. Timestamps must include a numeric UTC offset. Only valid requests appear in traffic counts; skipped nonempty lines appear in `malformed_lines`. Reports count all malformed lines by reason and by input source, and show the source, line number, and reason for the first 20 malformed nonempty lines without retaining their raw contents. A `-` response size is retained as `size_known=False`; byte totals include only known sizes, and the average uses only known-size requests. Times in reports are converted to UTC. Empty files produce a zero count report.

Detection flags:

- **High Frequency IP**: IPs with at least `high_frequency_threshold` requests across the whole file (default: 100). Findings include the first and last UTC request times for that IP.
- **Request Burst IP**: IPs with at least 100 requests inside any rolling 60-second window by default. The finding includes the busiest window's count and UTC start/end times; both limits are configurable.
- **404 Burst IP**: IPs with at least 20 HTTP 404 responses inside any rolling five-minute window by default. Findings include the busiest window's count, distinct URL paths, and UTC start/end times; both limits are configurable. This signals repeated missing responses, not proof of scanning.
- **5xx Burst IP**: IPs with at least 10 HTTP 5xx responses inside any rolling five-minute window by default. Findings include the busiest window's count, distinct URL paths, and UTC start/end times; both limits are configurable.
- **429 Burst IP**: IPs with at least 10 HTTP 429 responses inside any rolling five-minute window by default. Findings include the busiest window's count, distinct URL paths, and UTC start/end times; both limits are configurable.
- **High Error Rate IP**: Client IPs with at least 20 requests and more than 50% HTTP 4xx/5xx responses by default. Findings include the request and error counts, rate, and UTC span.
- **High Error Rate**: Files whose HTTP 4xx/5xx share exceeds the configurable threshold (default: 10%). Findings include the error and request counts plus the first and last UTC request times.
- **Suspicious URLs**: Directory traversal, cross-site scripting (XSS), SQL injection, and command execution patterns. Decodes percent escapes twice before evaluation and reports counts per client IP, the first and last UTC match, and one source file, line number, and UTC timestamp for investigation.
- **Sensitive File Probing**: Scanning decoded URL paths for configuration secrets, credentials, and backups (`.env`, `.git`, `.aws`, `wp-config.php`, `web.config`, `phpinfo.php`, `.sql`, `.tar.gz`), including paths followed by query strings. Findings include the same time span and example source location.
- **Potential Auth Brute Force**: Repeated HTTP 401 Unauthorized or 403 Forbidden responses from one IP within a rolling 10-minute window by default. Findings include the busiest window's UTC start/end times.
- **Potential Data Exfiltration**: The ten largest HTTP responses exceeding the size threshold (default: 10 MiB), ordered by response bytes. Findings include source file, line number, and UTC time for locating the request.
- **Suspicious User Agent**: Non-empty user agents shorter than the configurable maximum length (default: 20 characters), reported per client IP with the first and last UTC match and one example source location.

These are heuristics for triage, not proof of an attack. The high frequency rule counts the entire file, so choose a threshold that fits the log's time span.

## Tests

```bash
python -m unittest discover -s tests -v
```
