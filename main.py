#!/usr/bin/env python3
"""
Network Log Analyzer - Main Entry Point
Usage: python main.py [log_file_path]
"""

import sys
import argparse
import glob
import os
from log_analyzer import NetworkLogAnalyzer, SUMMARY_CSV_COLUMNS, unique_file_paths

def main():
    parser = argparse.ArgumentParser(description='Analyze network logs for anomalies and patterns')
    parser.add_argument('log_file', nargs='*', help='One or more log files or glob patterns to analyze, or - for standard input')
    parser.add_argument('--generate-sample', action='store_true', help='Generate sample log files')
    parser.add_argument('--dashboard', action='store_true', help='Launch interactive dashboard')
    parser.add_argument('--threshold', type=int, default=100, help='High frequency IP request threshold (default: 100)')
    parser.add_argument('--error-rate-threshold', type=float, default=0.1, help='High error rate finding threshold as a fraction from 0 to 1 (default: 0.1)')
    parser.add_argument('--auth-threshold', type=int, default=None, help='Failed authentication attempt threshold')
    parser.add_argument('--auth-window', type=int, default=600, help='Rolling authentication failure window in seconds (default: 600)')
    parser.add_argument('--exfil-threshold', type=int, default=10 * 1024 * 1024, help='Data exfiltration size threshold in bytes (default: 10485760)')
    parser.add_argument('--burst-threshold', type=int, default=100, help='Requests in a rolling window that trigger burst detection (default: 100)')
    parser.add_argument('--burst-window', type=int, default=60, help='Burst detection window in seconds (default: 60)')
    parser.add_argument('--not-found-threshold', type=int, default=20, help='HTTP 404 responses in a rolling window that trigger a finding (default: 20)')
    parser.add_argument('--not-found-window', type=int, default=300, help='404 burst window in seconds (default: 300)')
    parser.add_argument('--server-error-threshold', type=int, default=10, help='HTTP 5xx responses in a rolling window that trigger a finding (default: 10)')
    parser.add_argument('--server-error-window', type=int, default=300, help='5xx burst window in seconds (default: 300)')
    parser.add_argument('--ip-error-rate-threshold', type=float, default=0.5, help='Per-IP error rate finding threshold from 0 to 1 (default: 0.5)')
    parser.add_argument('--ip-error-min-requests', type=int, default=20, help='Minimum requests for a per-IP error rate finding (default: 20)')
    parser.add_argument('--rate-limit-threshold', type=int, default=10, help='HTTP 429 responses in a rolling window that trigger a finding (default: 10)')
    parser.add_argument('--rate-limit-window', type=int, default=300, help='429 burst window in seconds (default: 300)')
    parser.add_argument('--suspicious-agent-max-length', type=int, default=20,
                        help='Flag non-empty user agents shorter than this length (default: 20)')
    parser.add_argument('--output', '-o', default=None, help='Path for the HTML report (default: log_analysis_report.html)')
    parser.add_argument('--no-html', action='store_true', help='Skip the HTML report')
    parser.add_argument('--json', nargs='?', const='log_analysis_report.json', default=None, help='Export analysis results to JSON, or - for standard output')
    parser.add_argument('--csv', nargs='?', const='parsed_logs.csv', default=None, help='Export parsed logs to CSV, or - for standard output')
    parser.add_argument('--anomalies-csv', nargs='?', const='anomalies.csv', default=None, help='Export detected anomalies to CSV, or - for standard output')
    parser.add_argument('--anomalies-json', nargs='?', const='anomalies.json', default=None, help='Export detected anomalies to JSON, or - for standard output')
    parser.add_argument('--summary-csv', nargs=2, metavar=('SECTION', 'DEST'),
                        help='Export a summary section as CSV; DEST may be - for standard output')
    parser.add_argument('--fail-on-anomaly', action='store_true', help='Exit with status 2 when findings are detected, after writing requested reports')
    parser.add_argument('--fail-on-malformed', action='store_true', help='Exit with status 3 when input has malformed lines, after writing requested reports')
    parser.add_argument('--filter-ip', default=None, help='Filter logs by specific IP address')
    parser.add_argument('--filter-cidr', default=None, help='Filter by IPv4 or IPv6 CIDR network')
    parser.add_argument('--exclude-cidr', default=None, help='Exclude an IPv4 or IPv6 CIDR network')
    parser.add_argument('--exclude-ip', default=None, help='Exclude requests from a specific IP address')
    parser.add_argument('--filter-source', default=None, help='Filter by exact input source path')
    parser.add_argument('--exclude-source', default=None, help='Exclude one exact input source path')
    status_filters = parser.add_mutually_exclusive_group()
    status_filters.add_argument('--filter-status', type=int, default=None, help='Filter logs by HTTP status code')
    status_filters.add_argument('--filter-status-range', nargs=2, type=int, metavar=('START', 'END'),
                                help='Filter logs by inclusive HTTP status range')
    parser.add_argument('--filter-status-family', choices=('1xx', '2xx', '3xx', '4xx', '5xx'),
                        help='Filter by HTTP status family, such as 5xx')
    parser.add_argument('--exclude-status-family', choices=('1xx', '2xx', '3xx', '4xx', '5xx'),
                        help='Exclude an HTTP status family, such as 4xx')
    parser.add_argument('--exclude-status', type=int, default=None,
                        help='Exclude one exact HTTP status code')
    parser.add_argument('--exclude-status-range', nargs=2, type=int, metavar=('START', 'END'),
                        help='Exclude an inclusive HTTP status range')
    parser.add_argument('--filter-method', default=None, help='Filter logs by HTTP method (GET, POST, etc.)')
    parser.add_argument('--exclude-method', default=None, help='Exclude one HTTP method (GET, POST, etc.)')
    parser.add_argument('--filter-protocol', default=None, help='Filter by exact request protocol, such as HTTP/2')
    parser.add_argument('--exclude-protocol', default=None, help='Exclude an exact request protocol, ignoring case')
    url_filters = parser.add_mutually_exclusive_group()
    url_filters.add_argument('--filter-url', default=None, help='Filter logs matching a URL regex pattern')
    url_filters.add_argument('--filter-url-text', default=None, help='Filter logs containing literal URL text')
    parser.add_argument('--exclude-url-text', default=None, help='Exclude URLs containing literal text, including query values')
    parser.add_argument('--filter-path', default=None, help='Filter by exact URL path, ignoring query strings')
    parser.add_argument('--filter-path-prefix', default=None, help='Filter URL paths by literal prefix, ignoring query strings')
    parser.add_argument('--exclude-path-prefix', default=None, help='Exclude URL paths by literal prefix, ignoring query strings')
    parser.add_argument('--exclude-path', default=None, help='Exclude an exact URL path, ignoring query strings')
    parser.add_argument('--filter-user-agent-text', default=None, help='Filter by a literal user-agent substring, ignoring case')
    parser.add_argument('--exclude-user-agent-text', default=None, help='Exclude a literal user-agent substring, ignoring case')
    parser.add_argument('--filter-referrer-host', default=None, help='Filter by exact referrer host, ignoring case')
    parser.add_argument('--exclude-referrer-host', default=None, help='Exclude an exact referrer host, ignoring case')
    parser.add_argument('--start-date', default=None, help='Include requests at or after this ISO 8601 date/time (UTC if no offset)')
    parser.add_argument('--end-date', default=None, help='Include requests at or before this ISO 8601 date/time (UTC if no offset)')
    parser.add_argument('--errors-only', action='store_true', help='Include only HTTP 4xx and 5xx responses')
    parser.add_argument('--auth-failures-only', action='store_true',
                        help='Include only HTTP 401 and 403 responses')
    bot_filters = parser.add_mutually_exclusive_group()
    bot_filters.add_argument('--bots-only', action='store_true', help='Include only likely bot user agents')
    bot_filters.add_argument('--exclude-bots', action='store_true', help='Exclude likely bot user agents')
    query_filters = parser.add_mutually_exclusive_group()
    query_filters.add_argument('--with-query', action='store_true', help='Include only URLs with a query string')
    query_filters.add_argument('--without-query', action='store_true', help='Include only URLs without a query string')
    size_filters = parser.add_mutually_exclusive_group()
    size_filters.add_argument('--known-size-only', action='store_true', help='Include only requests with a known response size')
    size_filters.add_argument('--unknown-size-only', action='store_true', help='Include only requests with an unknown response size')
    parser.add_argument('--min-response-bytes', type=int, default=None, help='Minimum known response size in bytes, inclusive')
    parser.add_argument('--max-response-bytes', type=int, default=None, help='Maximum known response size in bytes, inclusive')
    
    args = parser.parse_args()
    if args.no_html and args.output is not None:
        parser.error('--no-html cannot be used with --output')
    if args.summary_csv and args.summary_csv[0] not in SUMMARY_CSV_COLUMNS:
        parser.error('summary CSV section must be one of: ' + ', '.join(SUMMARY_CSV_COLUMNS))
    if sum(value == '-' for value in (args.json, args.csv, args.anomalies_csv,
                                     args.anomalies_json,
                                     args.summary_csv[1] if args.summary_csv else None)) > 1:
        parser.error('only one report can use standard output')
    
    if args.generate_sample:
        from sample_data_generator import generate_sample_logs, generate_anomaly_logs
        print("Generating sample log files...")
        generate_sample_logs(10000, 'sample_access.log')
        generate_anomaly_logs(1000, 'anomaly_access.log')
        print("Sample files generated. Use 'python main.py sample_access.log' to analyze.")
        return
    
    if args.dashboard:
        from dashboard_app import app
        print("Starting dashboard at http://localhost:8050")
        app.run(debug=False, host='127.0.0.1', port=8050)
        return
    
    if not args.log_file:
        print("Usage: python main.py <log_file_path> [options]")
        print("Or use --generate-sample to create sample data")
        print("Or use --dashboard to launch interactive dashboard")
        sys.exit(1)
    
    # Run analysis
    try:
        stdout_report = '-' in (args.json, args.csv, args.anomalies_csv,
                                args.anomalies_json,
                                args.summary_csv[1] if args.summary_csv else None)
        progress_stream = sys.stderr if stdout_report else sys.stdout
        analyzer = NetworkLogAnalyzer(
            high_frequency_threshold=args.threshold,
            high_error_rate_threshold=args.error_rate_threshold,
            auth_failure_threshold=args.auth_threshold,
            auth_window_seconds=args.auth_window,
            exfiltration_threshold=args.exfil_threshold,
            burst_threshold=args.burst_threshold,
            burst_window_seconds=args.burst_window,
            not_found_threshold=args.not_found_threshold,
            not_found_window_seconds=args.not_found_window,
            server_error_threshold=args.server_error_threshold,
            server_error_window_seconds=args.server_error_window,
            ip_error_rate_threshold=args.ip_error_rate_threshold,
            ip_error_min_requests=args.ip_error_min_requests,
            rate_limit_threshold=args.rate_limit_threshold,
            rate_limit_window_seconds=args.rate_limit_window,
            suspicious_user_agent_max_length=args.suspicious_agent_max_length,
        )
        if args.log_file == ['-']:
            analyzer.load_log_stream(sys.stdin)
        elif '-' in args.log_file:
            raise ValueError("standard input (-) must be the only log source")
        else:
            paths = []
            for source in args.log_file:
                if glob.has_magic(source):
                    matches = sorted(path for path in glob.glob(source, recursive=True)
                                     if os.path.isfile(path))
                    if not matches:
                        raise ValueError(f"no log files match pattern: {source}")
                    paths.extend(matches)
                else:
                    if os.path.isdir(source):
                        raise ValueError(f"log input is a directory: {source}")
                    paths.append(source)
            paths = unique_file_paths(paths)
            if len(paths) == 1:
                analyzer.load_log_file(paths[0])
            else:
                analyzer.load_log_files(paths)
        output_paths = [args.output or 'log_analysis_report.html'] if not args.no_html else []
        output_paths.extend(path for path in (args.json, args.csv, args.anomalies_csv,
                                             args.anomalies_json,
                                             args.summary_csv[1] if args.summary_csv else None)
                            if path and path != '-')
        normalized_outputs = [os.path.normcase(os.path.realpath(path)) for path in output_paths]
        hardlinked_outputs = any(
            os.path.exists(path) and os.path.exists(previous)
            and os.path.samefile(path, previous)
            for index, path in enumerate(output_paths)
            for previous in output_paths[:index]
        )
        if len(normalized_outputs) != len(set(normalized_outputs)) or hardlinked_outputs:
            raise ValueError("report output paths must be distinct")
        if args.log_file != ['-']:
            normalized_inputs = {os.path.normcase(os.path.realpath(path))
                                 for path in analyzer.source_files}
            hardlinked_input = any(
                os.path.exists(output) and os.path.samefile(output, source)
                for output in output_paths for source in analyzer.source_files
            )
            if normalized_inputs.intersection(normalized_outputs) or hardlinked_input:
                raise ValueError("report output would overwrite an input log file")
        input_malformed = analyzer.malformed_lines
        if any([args.filter_ip, args.filter_cidr, args.exclude_cidr, args.exclude_ip, args.filter_source, args.exclude_source, args.filter_status is not None, args.filter_status_range, args.filter_status_family, args.exclude_status_family, args.exclude_status is not None, args.exclude_status_range, args.filter_method, args.exclude_method,
                args.filter_protocol, args.exclude_protocol,
                args.filter_url, args.filter_url_text, args.exclude_url_text, args.filter_path, args.filter_path_prefix, args.exclude_path_prefix, args.exclude_path,
                args.start_date, args.end_date, args.errors_only,
                args.auth_failures_only, args.bots_only,
                args.exclude_bots,
                args.with_query, args.without_query, args.known_size_only,
                args.unknown_size_only, args.filter_user_agent_text is not None,
                args.exclude_user_agent_text is not None,
                args.filter_referrer_host is not None, args.exclude_referrer_host is not None,
                args.min_response_bytes is not None, args.max_response_bytes is not None]):
            analyzer = analyzer.filter_logs(
                ip=args.filter_ip,
                ip_cidr=args.filter_cidr,
                exclude_cidr=args.exclude_cidr,
                exclude_ip=args.exclude_ip,
                source_file=args.filter_source,
                exclude_source_file=args.exclude_source,
                status=tuple(args.filter_status_range) if args.filter_status_range else args.filter_status,
                status_family=args.filter_status_family,
                exclude_status_family=args.exclude_status_family,
                exclude_status=args.exclude_status,
                exclude_status_range=tuple(args.exclude_status_range) if args.exclude_status_range else None,
                method=args.filter_method,
                exclude_method=args.exclude_method,
                protocol=args.filter_protocol,
                exclude_protocol=args.exclude_protocol,
                url_pattern=args.filter_url,
                url_text=args.filter_url_text,
                exclude_url_text=args.exclude_url_text,
                path=args.filter_path,
                path_prefix=args.filter_path_prefix,
                exclude_path_prefix=args.exclude_path_prefix,
                exclude_path=args.exclude_path,
                start_date=args.start_date,
                end_date=args.end_date,
                is_error=True if args.errors_only else None,
                auth_failures_only=args.auth_failures_only,
                is_bot=True if args.bots_only else False if args.exclude_bots else None,
                has_query=True if args.with_query else False if args.without_query else None,
                size_known=True if args.known_size_only else False if args.unknown_size_only else None,
                user_agent_text=args.filter_user_agent_text,
                exclude_user_agent_text=args.exclude_user_agent_text,
                referrer_host_filter=args.filter_referrer_host,
                exclude_referrer_host=args.exclude_referrer_host,
                min_response_bytes=args.min_response_bytes,
                max_response_bytes=args.max_response_bytes,
            )
            print(f"Applied filters - matching requests: {len(analyzer.df)}", file=progress_stream)
        analyzer.detect_anomalies()
        report = analyzer.generate_traffic_report()
        if not args.no_html:
            html_path = args.output or 'log_analysis_report.html'
            analyzer.export_report(html_path)
        print("\nAnalysis completed successfully!", file=progress_stream)
        if not args.no_html:
            print(f"HTML report written to: {html_path}", file=progress_stream)
        if args.json:
            if args.json != '-':
                analyzer.export_json(args.json)
                print(f"JSON report written to: {args.json}", file=progress_stream)
        if args.csv:
            if args.csv != '-':
                analyzer.export_csv(args.csv)
                print(f"Parsed logs exported to CSV: {args.csv}", file=progress_stream)
        if args.anomalies_csv:
            if args.anomalies_csv != '-':
                analyzer.export_csv(args.anomalies_csv, only_anomalies=True)
                print(f"Anomalies exported to CSV: {args.anomalies_csv}", file=progress_stream)
        if args.anomalies_json:
            if args.anomalies_json != '-':
                analyzer.export_anomalies_json(args.anomalies_json)
                print(f"Anomalies exported to JSON: {args.anomalies_json}", file=progress_stream)
        if args.summary_csv and args.summary_csv[1] != '-':
            analyzer.export_summary_csv(args.summary_csv[1], args.summary_csv[0])
            print(f"Summary CSV written to: {args.summary_csv[1]}", file=progress_stream)
        print(f"Valid requests: {report['total_requests']}; malformed lines: {report['malformed_lines']}", file=progress_stream)
        print(f"Known response bytes: {report['total_bytes_formatted']}; "
              f"unknown-size responses: {report['unknown_size_responses']}", file=progress_stream)
        print(f"Likely bot requests: {report['bot_requests']}", file=progress_stream)
        print(f"Total anomalies detected: {len(analyzer.anomalies)}", file=progress_stream)
        if args.fail_on_malformed:
            print(f"Malformed lines in original input: {input_malformed}", file=progress_stream)
        if args.json == '-':
            print(analyzer.to_json())
        elif args.csv == '-':
            print(analyzer.to_csv(), end='')
        elif args.anomalies_csv == '-':
            print(analyzer.to_csv(only_anomalies=True), end='')
        elif args.anomalies_json == '-':
            print(analyzer.to_anomalies_json())
        elif args.summary_csv and args.summary_csv[1] == '-':
            print(analyzer.to_summary_csv(args.summary_csv[0]), end='')
        if args.fail_on_malformed and input_malformed:
            sys.exit(3)
        if args.fail_on_anomaly and analyzer.anomalies:
            sys.exit(2)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr if stdout_report else sys.stdout)
        sys.exit(1)

if __name__ == "__main__":
    main()
