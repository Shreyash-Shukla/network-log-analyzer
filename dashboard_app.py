import base64
import binascii
import bz2
import gzip
import lzma
import re
from io import BytesIO

import dash
from dash import dcc, html, Input, Output, State, callback
from dash.exceptions import PreventUpdate
from log_analyzer import (NetworkLogAnalyzer, SUMMARY_CSV_COLUMNS,
                          format_bytes, format_peak_count)
import dash_bootstrap_components as dbc

# Initialize the Dash app
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
FILTER_KEYS = ("ip", "status", "method", "errors_only", "start_date", "end_date",
               "url_text", "bot_only", "status_end", "source_file", "path", "protocol",
               "query_filter", "size_filter", "user_agent_text",
               "min_response_bytes", "max_response_bytes", "exclude_ip",
               "referrer_host_filter", "exclude_bots", "exclude_path",
               "error_rate_threshold", "ip_cidr", "not_found_threshold",
               "not_found_window_seconds", "exclude_cidr", "status_family",
               "server_error_threshold", "server_error_window_seconds",
               "ip_error_rate_threshold", "ip_error_min_requests",
               "rate_limit_threshold", "rate_limit_window_seconds",
               "exclude_status", "exclude_method", "path_prefix",
               "exclude_path_prefix", "exclude_status_family",
               "exclude_source_file", "high_frequency_threshold",
               "auth_failure_threshold", "auth_window_seconds",
               "burst_threshold", "burst_window_seconds",
               "exfiltration_threshold", "suspicious_user_agent_max_length",
               "auth_failures_only", "exclude_protocol", "exclude_referrer_host",
               "exclude_user_agent_text", "exclude_url_text",
               "exclude_status_start", "exclude_status_end")
FINDING_SETTINGS = {"error_rate_threshold", "not_found_threshold",
                    "not_found_window_seconds", "server_error_threshold",
                    "server_error_window_seconds", "ip_error_rate_threshold",
                    "ip_error_min_requests", "rate_limit_threshold",
                    "rate_limit_window_seconds", "high_frequency_threshold",
                    "auth_failure_threshold", "auth_window_seconds",
                    "burst_threshold", "burst_window_seconds",
                    "exfiltration_threshold", "suspicious_user_agent_max_length"}
app = dash.Dash(__name__, external_stylesheets=[dbc.themes.BOOTSTRAP])

app.layout = dbc.Container([
    dbc.Row([
        dbc.Col([
            html.H1("Network Log Analyzer Dashboard", className="text-center mb-4"),
            html.Hr()
        ])
    ]),
    
    dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardBody([
                    html.H4("Upload Log File", className="card-title"),
                    dcc.Upload(
                        id='upload-data',
                        children=html.Div([
                            'Drag and Drop or ',
                            html.A('Select Log File')
                        ]),
                        style={
                            'width': '100%',
                            'height': '60px',
                            'lineHeight': '60px',
                            'borderWidth': '1px',
                            'borderStyle': 'dashed',
                            'borderRadius': '5px',
                            'textAlign': 'center',
                            'margin': '10px'
                        },
                        multiple=True
                    ),
                    html.Div(id='upload-status'),
                    html.Div(id='applied-filter-summary', className='text-muted'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='filter-ip', placeholder='IP address'), md=3),
                        dbc.Col(dbc.Input(id='filter-status', type='number', min=100, max=599,
                                          step=1, placeholder='Status start'), md=2),
                        dbc.Col(dbc.Input(id='filter-status-end', type='number', min=100, max=599,
                                          step=1, placeholder='Status end'), md=2),
                        dbc.Col(dbc.Input(id='filter-method', placeholder='Method, e.g. GET'), md=2),
                        dbc.Col(dbc.Checkbox(id='filter-errors', label='Errors', value=False), md=1),
                        dbc.Col(dbc.Button('Apply filters', id='apply-filters', color='primary'), md=2),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Checkbox(id='filter-auth-failures',
                                             label='Auth failures only (401/403)',
                                             value=False), md=4),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='filter-start', placeholder='Start UTC (ISO 8601)'), md=3),
                        dbc.Col(dbc.Input(id='filter-end', placeholder='End UTC (ISO 8601)'), md=3),
                        dbc.Col(dbc.Input(id='filter-url', placeholder='URL contains'), md=4),
                        dbc.Col(dbc.Checkbox(id='filter-bots', label='Bots only', value=False), md=2),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='filter-source', placeholder='Exact uploaded source filename'), md=3),
                        dbc.Col(dbc.Input(id='filter-path', placeholder='Exact URL path'), md=3),
                        dbc.Col(dbc.Input(id='filter-protocol', placeholder='Protocol, e.g. HTTP/2'), md=3),
                        dbc.Col(dcc.Dropdown(id='filter-query', clearable=False, value='all', options=[
                            {'label': 'All URLs', 'value': 'all'},
                            {'label': 'With query', 'value': 'with'},
                            {'label': 'Without query', 'value': 'without'},
                        ]), md=3),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dcc.Dropdown(id='filter-size', clearable=False, value='all', options=[
                            {'label': 'All response sizes', 'value': 'all'},
                            {'label': 'Known size', 'value': 'known'},
                            {'label': 'Unknown size', 'value': 'unknown'},
                        ]), md=3),
                        dbc.Col(dbc.Input(id='filter-user-agent', placeholder='User agent contains'), md=3),
                        dbc.Col(dbc.Input(id='filter-min-bytes', type='number', min=0, step=1,
                                          placeholder='Minimum response bytes'), md=2),
                        dbc.Col(dbc.Input(id='filter-max-bytes', type='number', min=0, step=1,
                                          placeholder='Maximum response bytes'), md=2),
                        dbc.Col(dbc.Input(id='exclude-ip', placeholder='Exclude IP'), md=2),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='filter-referrer-host',
                                          placeholder='Exact referrer host'), md=3),
                        dbc.Col(dbc.Checkbox(id='exclude-bots', label='Exclude bots',
                                             value=False), md=2),
                        dbc.Col(dbc.Input(id='exclude-path',
                                          placeholder='Exclude exact URL path'), md=3),
                        dbc.Col(dbc.Input(id='error-rate-threshold', type='number',
                                          min=0, max=1, step=0.01, value=0.1,
                                          placeholder='High error rate threshold (0–1)'), md=4),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='filter-cidr',
                                          placeholder='IP network, e.g. 192.0.2.0/24'), md=3),
                        dbc.Col(dbc.Input(id='not-found-threshold', type='number',
                                          min=1, step=1, value=20,
                                          placeholder='404 burst count'), md=3),
                        dbc.Col(dbc.Input(id='not-found-window', type='number',
                                          min=1, step=1, value=300,
                                          placeholder='404 burst window (seconds)'), md=3),
                        dbc.Col(dbc.Input(id='exclude-cidr',
                                          placeholder='Exclude IP network'), md=3),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dcc.Dropdown(id='filter-status-family', clearable=True,
                                            placeholder='Status family', options=[
                                                {'label': family, 'value': family}
                                                for family in ('1xx', '2xx', '3xx', '4xx', '5xx')
                                            ]), md=3),
                        dbc.Col(dbc.Input(id='exclude-status', type='number',
                                          min=100, max=599, step=1,
                                          placeholder='Exclude exact status'), md=3),
                        dbc.Col(dbc.Input(id='exclude-method',
                                          placeholder='Exclude method'), md=3),
                        dbc.Col(dbc.Input(id='filter-path-prefix',
                                          placeholder='URL path prefix, e.g. /api/'), md=3),
                        dbc.Col(dbc.Input(id='exclude-path-prefix',
                                          placeholder='Exclude path prefix'), md=3),
                        dbc.Col(dcc.Dropdown(id='exclude-status-family', clearable=True,
                                            placeholder='Exclude status family', options=[
                                                {'label': family, 'value': family}
                                                for family in ('1xx', '2xx', '3xx', '4xx', '5xx')
                                            ]), md=3),
                        dbc.Col(dbc.Input(id='exclude-source',
                                          placeholder='Exclude uploaded source filename'), md=3),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='exclude-protocol',
                                          placeholder='Exclude protocol, e.g. HTTP/2'), md=3),
                        dbc.Col(dbc.Input(id='exclude-referrer-host',
                                          placeholder='Exclude exact referrer host'), md=3),
                        dbc.Col(dbc.Input(id='exclude-user-agent-text',
                                          placeholder='Exclude user agent text'), md=3),
                        dbc.Col(dbc.Input(id='exclude-url-text',
                                          placeholder='Exclude URL text'), md=3),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='exclude-status-start', type='number',
                                          min=100, max=599, step=1,
                                          placeholder='Exclude status start'), md=3),
                        dbc.Col(dbc.Input(id='exclude-status-end', type='number',
                                          min=100, max=599, step=1,
                                          placeholder='Exclude status end'), md=3),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='server-error-threshold', type='number',
                                          min=1, step=1, value=10,
                                          placeholder='5xx burst count'), md=3),
                        dbc.Col(dbc.Input(id='server-error-window', type='number',
                                          min=1, step=1, value=300,
                                          placeholder='5xx burst window (seconds)'), md=3),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='ip-error-rate-threshold', type='number',
                                          min=0, max=1, step=0.01, value=0.5,
                                          placeholder='Client error rate (0–1)'), md=3),
                        dbc.Col(dbc.Input(id='ip-error-min-requests', type='number',
                                          min=1, step=1, value=20,
                                          placeholder='Client minimum requests'), md=3),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='rate-limit-threshold', type='number',
                                          min=1, step=1, value=10,
                                          placeholder='429 burst count'), md=3),
                        dbc.Col(dbc.Input(id='rate-limit-window', type='number',
                                          min=1, step=1, value=300,
                                          placeholder='429 burst window (seconds)'), md=3),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='high-frequency-threshold', type='number',
                                          min=1, step=1, value=100,
                                          placeholder='High frequency IP requests'), md=3),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='auth-failure-threshold', type='number',
                                          min=1, step=1,
                                          placeholder='Auth failure count (auto)'), md=3),
                        dbc.Col(dbc.Input(id='auth-window', type='number',
                                          min=1, step=1, value=600,
                                          placeholder='Auth window (seconds)'), md=3),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='burst-threshold', type='number',
                                          min=1, step=1, value=100,
                                          placeholder='Request burst count'), md=3),
                        dbc.Col(dbc.Input(id='burst-window', type='number',
                                          min=1, step=1, value=60,
                                          placeholder='Request burst window (seconds)'), md=3),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='exfiltration-threshold', type='number',
                                          min=1, step=1, value=10485760,
                                          placeholder='Large response threshold (bytes)'), md=4),
                    ], className='g-2 mt-2'),
                    dbc.Row([
                        dbc.Col(dbc.Input(id='suspicious-agent-max-length', type='number',
                                          min=1, step=1, value=20,
                                          placeholder='Short user agent length'), md=4),
                    ], className='g-2 mt-2'),
                    dbc.Button('Download JSON report', id='download-json-button',
                               color='secondary', className='mt-3'),
                    dbc.Button('Download HTML report', id='download-html-button',
                               color='secondary', className='mt-3 ms-2'),
                    dbc.Button('Download CSV rows', id='download-csv-button',
                               color='secondary', className='mt-3 ms-2'),
                    dbc.Button('Download anomaly CSV', id='download-anomalies-button',
                               color='secondary', className='mt-3 ms-2'),
                    dbc.Button('Download anomaly JSON', id='download-anomalies-json-button',
                               color='secondary', className='mt-3 ms-2'),
                    dbc.Select(id='summary-csv-section', options=[
                        {'label': 'Hourly traffic CSV', 'value': 'hourly_traffic'},
                        {'label': 'Daily traffic CSV', 'value': 'daily_traffic'},
                        {'label': 'Source summaries CSV', 'value': 'source_summaries'},
                        {'label': 'Top error IPs CSV', 'value': 'top_error_ips'},
                        {'label': 'Top error paths CSV', 'value': 'top_error_paths'},
                        {'label': 'Status codes by source CSV',
                         'value': 'source_status_distributions'},
                        {'label': 'Top client IPs by source CSV', 'value': 'source_top_ips'},
                        {'label': 'Top paths by source CSV', 'value': 'source_top_paths'},
                        {'label': 'Top response-byte IPs by source CSV',
                         'value': 'source_top_bandwidth_ips'},
                        {'label': 'Top response-byte paths by source CSV',
                         'value': 'source_top_bandwidth_paths'},
                        {'label': 'Top error paths by source CSV',
                         'value': 'source_top_error_paths'},
                        {'label': 'Top user agents by source CSV',
                         'value': 'source_top_user_agents'},
                        {'label': 'Top referrer hosts by source CSV',
                         'value': 'source_top_referrer_hosts'},
                        {'label': 'Query use by source CSV',
                         'value': 'source_query_summaries'},
                        {'label': 'Known response size percentiles by source CSV',
                         'value': 'source_size_percentiles'},
                    ], value='hourly_traffic', className='mt-3'),
                    dbc.Button('Download summary CSV', id='download-summary-csv-button',
                               color='secondary', className='mt-2'),
                    dcc.Download(id='download-json'),
                    dcc.Download(id='download-html'),
                    dcc.Download(id='download-csv'),
                    dcc.Download(id='download-anomalies'),
                    dcc.Download(id='download-anomalies-json'),
                    dcc.Download(id='download-summary-csv'),
                    dcc.Store(id='applied-filters')
                ])
            ])
        ], width=12)
    ], className="mb-4"),
    
    dbc.Row([
        dbc.Col([
            html.Div(id='analysis-content')
        ], width=12)
    ])
], fluid=True)


@callback(Output('applied-filter-summary', 'children'),
          Input('applied-filters', 'data'))
def show_applied_filters(applied_filters):
    if not applied_filters:
        return "Applied filters: All requests"
    active = [f"{key.replace('_', ' ')}: {value}"
              for key, value in applied_filters.items()
              if key in FILTER_KEYS and key not in FINDING_SETTINGS
              and value is not None and value is not False
              and value != "" and value != "all"]
    return "Applied filters: " + (", ".join(active) if active else "All requests")


@callback(
    [Output('upload-status', 'children'),
     Output('analysis-content', 'children'),
     Output('applied-filters', 'data')],
    [Input('upload-data', 'contents'),
     Input('upload-data', 'filename'),
     Input('apply-filters', 'n_clicks')],
    [State('filter-ip', 'value'), State('filter-status', 'value'),
     State('filter-method', 'value'), State('filter-errors', 'value'),
     State('filter-start', 'value'), State('filter-end', 'value'),
     State('filter-url', 'value'), State('filter-bots', 'value'),
     State('filter-status-end', 'value'), State('filter-source', 'value'),
     State('filter-path', 'value'), State('filter-protocol', 'value'),
     State('filter-query', 'value'), State('filter-size', 'value'),
     State('filter-user-agent', 'value'), State('filter-min-bytes', 'value'),
     State('filter-max-bytes', 'value'), State('exclude-ip', 'value'),
     State('filter-referrer-host', 'value'), State('exclude-bots', 'value'),
     State('exclude-path', 'value'), State('error-rate-threshold', 'value'),
     State('filter-cidr', 'value'), State('not-found-threshold', 'value'),
     State('not-found-window', 'value'), State('exclude-cidr', 'value'),
     State('filter-status-family', 'value'),
     State('server-error-threshold', 'value'), State('server-error-window', 'value'),
     State('ip-error-rate-threshold', 'value'), State('ip-error-min-requests', 'value'),
     State('rate-limit-threshold', 'value'), State('rate-limit-window', 'value'),
     State('exclude-status', 'value'), State('exclude-method', 'value'),
     State('filter-path-prefix', 'value'), State('exclude-path-prefix', 'value'),
     State('exclude-status-family', 'value'), State('exclude-source', 'value'),
     State('high-frequency-threshold', 'value'),
     State('auth-failure-threshold', 'value'), State('auth-window', 'value'),
     State('burst-threshold', 'value'), State('burst-window', 'value'),
     State('exfiltration-threshold', 'value'),
     State('suspicious-agent-max-length', 'value'),
     State('filter-auth-failures', 'value'),
     State('exclude-protocol', 'value'),
     State('exclude-referrer-host', 'value'),
     State('exclude-user-agent-text', 'value'),
     State('exclude-url-text', 'value'),
     State('exclude-status-start', 'value'),
     State('exclude-status-end', 'value')]
)
def refresh_dashboard(contents, filename, _clicks, ip, status, method,
                      errors_only, start_date=None, end_date=None,
                      url_text=None, bot_only=False, status_end=None, source_file=None,
                      path=None, protocol=None, query_filter=None, size_filter=None,
                      user_agent_text=None, min_response_bytes=None,
                      max_response_bytes=None, exclude_ip=None,
                      referrer_host_filter=None, exclude_bots=False,
                      exclude_path=None, error_rate_threshold=None, ip_cidr=None,
                      not_found_threshold=None, not_found_window_seconds=None,
                      exclude_cidr=None, status_family=None,
                      server_error_threshold=None, server_error_window_seconds=None,
                      ip_error_rate_threshold=None, ip_error_min_requests=None,
                      rate_limit_threshold=None, rate_limit_window_seconds=None,
                      exclude_status=None, exclude_method=None, path_prefix=None,
                      exclude_path_prefix=None, exclude_status_family=None,
                      exclude_source_file=None, high_frequency_threshold=None,
                      auth_failure_threshold=None, auth_window_seconds=None,
                      burst_threshold=None, burst_window_seconds=None,
                      exfiltration_threshold=None,
                      suspicious_user_agent_max_length=None,
                      auth_failures_only=False, exclude_protocol=None,
                      exclude_referrer_host=None, exclude_user_agent_text=None,
                      exclude_url_text=None, exclude_status_start=None,
                      exclude_status_end=None):
    values = (ip, status, method, errors_only, start_date, end_date, url_text,
              bot_only, status_end, source_file, path, protocol, query_filter,
              size_filter, user_agent_text, min_response_bytes,
              max_response_bytes, exclude_ip, referrer_host_filter,
              exclude_bots, exclude_path, error_rate_threshold, ip_cidr,
              not_found_threshold, not_found_window_seconds, exclude_cidr,
              status_family, server_error_threshold, server_error_window_seconds,
              ip_error_rate_threshold, ip_error_min_requests,
              rate_limit_threshold, rate_limit_window_seconds, exclude_status,
              exclude_method, path_prefix, exclude_path_prefix,
              exclude_status_family, exclude_source_file,
              high_frequency_threshold, auth_failure_threshold,
              auth_window_seconds, burst_threshold, burst_window_seconds,
              exfiltration_threshold, suspicious_user_agent_max_length,
              auth_failures_only, exclude_protocol, exclude_referrer_host,
              exclude_user_agent_text, exclude_url_text,
              exclude_status_start, exclude_status_end)
    upload_status, analysis_content = update_output(contents, filename, *values)
    return upload_status, analysis_content, dict(zip(FILTER_KEYS, values))


def applied_filter_args(applied_filters, current_values):
    if applied_filters is None:
        return tuple(current_values) + (None,) * (len(FILTER_KEYS) - len(current_values))
    return tuple(applied_filters.get(key) for key in FILTER_KEYS)


def analyze_for_download(contents, filename, values):
    try:
        analyzer, _, _, _ = analyze_uploads(contents, filename, *values)
        return analyzer
    except (ValueError, TypeError, UnicodeError, binascii.Error, OSError,
            EOFError, lzma.LZMAError, re.error) as exc:
        raise PreventUpdate from exc


@callback(
    Output('download-html', 'data'),
    Input('download-html-button', 'n_clicks'),
    State('upload-data', 'contents'), State('upload-data', 'filename'),
    State('applied-filters', 'data'),
    prevent_initial_call=True,
)
def download_html_report(clicks, contents, filename, applied_filters):
    if not clicks or contents is None:
        raise PreventUpdate
    values = applied_filter_args(applied_filters, (None,) * len(FILTER_KEYS))
    analyzer = analyze_for_download(contents, filename, values)
    return dcc.send_string(analyzer.to_html(), 'network-log-analysis.html')


@callback(
    Output('download-anomalies-json', 'data'),
    Input('download-anomalies-json-button', 'n_clicks'),
    State('upload-data', 'contents'), State('upload-data', 'filename'),
    State('applied-filters', 'data'),
    prevent_initial_call=True,
)
def download_anomalies_json(clicks, contents, filename, applied_filters):
    if not clicks or contents is None:
        raise PreventUpdate
    values = applied_filter_args(applied_filters, (None,) * len(FILTER_KEYS))
    analyzer = analyze_for_download(contents, filename, values)
    return dcc.send_string(analyzer.to_anomalies_json(), 'network-log-anomalies.json')


@callback(
    Output('download-summary-csv', 'data'),
    Input('download-summary-csv-button', 'n_clicks'),
    State('summary-csv-section', 'value'),
    State('upload-data', 'contents'),
    State('upload-data', 'filename'),
    State('applied-filters', 'data'),
    prevent_initial_call=True,
)
def download_summary_csv(clicks, section, contents, filename, applied_filters):
    if not clicks or contents is None or section not in SUMMARY_CSV_COLUMNS:
        raise PreventUpdate
    analyzer = analyze_for_download(contents, filename,
                                    applied_filter_args(applied_filters, ()))
    return dcc.send_string(analyzer.to_summary_csv(section),
                           f'network-log-{section.replace("_", "-")}.csv')


@callback(
    Output('download-json', 'data'),
    Input('download-json-button', 'n_clicks'),
    [State('upload-data', 'contents'), State('upload-data', 'filename'),
     State('filter-ip', 'value'), State('filter-status', 'value'),
     State('filter-method', 'value'), State('filter-errors', 'value'),
     State('filter-start', 'value'), State('filter-end', 'value'),
     State('filter-url', 'value'), State('filter-bots', 'value'),
     State('filter-status-end', 'value'), State('filter-source', 'value'),
     State('filter-path', 'value'), State('filter-protocol', 'value'),
     State('filter-query', 'value'), State('filter-size', 'value'),
     State('filter-user-agent', 'value'), State('filter-min-bytes', 'value'),
     State('filter-max-bytes', 'value'), State('exclude-ip', 'value'),
     State('filter-referrer-host', 'value'),
     State('exclude-bots', 'value'),
     State('exclude-path', 'value'),
     State('error-rate-threshold', 'value'),
     State('filter-cidr', 'value'),
     State('not-found-threshold', 'value'),
     State('not-found-window', 'value'),
     State('exclude-cidr', 'value'),
     State('filter-status-family', 'value'),
     State('server-error-threshold', 'value'),
     State('server-error-window', 'value'),
     State('ip-error-rate-threshold', 'value'),
     State('ip-error-min-requests', 'value'),
     State('rate-limit-threshold', 'value'),
     State('rate-limit-window', 'value'),
     State('exclude-status', 'value'),
     State('exclude-method', 'value'),
     State('filter-path-prefix', 'value'),
     State('exclude-path-prefix', 'value'),
     State('exclude-status-family', 'value'),
     State('exclude-source', 'value'),
     State('high-frequency-threshold', 'value'),
     State('auth-failure-threshold', 'value'), State('auth-window', 'value'),
     State('burst-threshold', 'value'), State('burst-window', 'value'),
     State('exfiltration-threshold', 'value'),
     State('suspicious-agent-max-length', 'value'),
     State('filter-auth-failures', 'value'),
     State('applied-filters', 'data')],
    prevent_initial_call=True,
)
def download_json_report(clicks, contents, filename, ip, status, method, errors_only,
                         start_date=None, end_date=None, url_text=None, bot_only=False,
                         status_end=None, source_file=None, path=None, protocol=None,
                         query_filter=None, size_filter=None, user_agent_text=None,
                         min_response_bytes=None, max_response_bytes=None,
                         exclude_ip=None, referrer_host_filter=None,
                         exclude_bots=False, exclude_path=None,
                         error_rate_threshold=None, ip_cidr=None,
                         not_found_threshold=None, not_found_window_seconds=None,
                         exclude_cidr=None, status_family=None,
                         server_error_threshold=None, server_error_window_seconds=None,
                         ip_error_rate_threshold=None, ip_error_min_requests=None,
                         rate_limit_threshold=None, rate_limit_window_seconds=None,
                         exclude_status=None, exclude_method=None, path_prefix=None,
                         exclude_path_prefix=None, exclude_status_family=None,
                         exclude_source_file=None, high_frequency_threshold=None,
                         auth_failure_threshold=None, auth_window_seconds=None,
                         burst_threshold=None, burst_window_seconds=None,
                         exfiltration_threshold=None,
                         suspicious_user_agent_max_length=None,
                         auth_failures_only=False,
                         applied_filters=None):
    if not clicks or contents is None:
        raise PreventUpdate
    values = applied_filter_args(applied_filters, (ip, status, method, errors_only,
                                start_date, end_date, url_text, bot_only, status_end,
                                source_file, path, protocol, query_filter, size_filter,
                                user_agent_text, min_response_bytes,
                                max_response_bytes, exclude_ip,
                                referrer_host_filter, exclude_bots, exclude_path,
                                error_rate_threshold, ip_cidr,
                                not_found_threshold, not_found_window_seconds,
                                exclude_cidr, status_family, server_error_threshold,
                                server_error_window_seconds, ip_error_rate_threshold,
                                ip_error_min_requests, rate_limit_threshold,
                                rate_limit_window_seconds, exclude_status,
                                exclude_method, path_prefix, exclude_path_prefix,
                                exclude_status_family, exclude_source_file,
                                high_frequency_threshold, auth_failure_threshold,
                                auth_window_seconds, burst_threshold,
                                burst_window_seconds, exfiltration_threshold,
                                suspicious_user_agent_max_length,
                                auth_failures_only))
    analyzer = analyze_for_download(contents, filename, values)
    return dcc.send_string(analyzer.to_json(), 'network-log-analysis.json')


@callback(
    Output('download-csv', 'data'),
    Input('download-csv-button', 'n_clicks'),
    [State('upload-data', 'contents'), State('upload-data', 'filename'),
     State('filter-ip', 'value'), State('filter-status', 'value'),
     State('filter-method', 'value'), State('filter-errors', 'value'),
     State('filter-start', 'value'), State('filter-end', 'value'),
     State('filter-url', 'value'), State('filter-bots', 'value'),
     State('filter-status-end', 'value'), State('filter-source', 'value'),
     State('filter-path', 'value'), State('filter-protocol', 'value'),
     State('filter-query', 'value'), State('filter-size', 'value'),
     State('filter-user-agent', 'value'), State('filter-min-bytes', 'value'),
     State('filter-max-bytes', 'value'), State('exclude-ip', 'value'),
     State('filter-referrer-host', 'value'),
     State('exclude-bots', 'value'),
     State('exclude-path', 'value'),
     State('error-rate-threshold', 'value'),
     State('filter-cidr', 'value'),
     State('not-found-threshold', 'value'),
     State('not-found-window', 'value'),
     State('exclude-cidr', 'value'),
     State('filter-status-family', 'value'),
     State('server-error-threshold', 'value'),
     State('server-error-window', 'value'),
     State('ip-error-rate-threshold', 'value'),
     State('ip-error-min-requests', 'value'),
     State('rate-limit-threshold', 'value'),
     State('rate-limit-window', 'value'),
     State('exclude-status', 'value'),
     State('exclude-method', 'value'),
     State('filter-path-prefix', 'value'),
     State('exclude-path-prefix', 'value'),
     State('exclude-status-family', 'value'),
     State('exclude-source', 'value'),
     State('high-frequency-threshold', 'value'),
     State('auth-failure-threshold', 'value'), State('auth-window', 'value'),
     State('burst-threshold', 'value'), State('burst-window', 'value'),
     State('exfiltration-threshold', 'value'),
     State('suspicious-agent-max-length', 'value'),
     State('filter-auth-failures', 'value'),
     State('applied-filters', 'data')],
    prevent_initial_call=True,
)
def download_csv_rows(clicks, contents, filename, ip, status, method, errors_only,
                      start_date=None, end_date=None, url_text=None, bot_only=False,
                      status_end=None, source_file=None, path=None, protocol=None,
                      query_filter=None, size_filter=None, user_agent_text=None,
                      min_response_bytes=None, max_response_bytes=None,
                      exclude_ip=None, referrer_host_filter=None,
                      exclude_bots=False, exclude_path=None,
                      error_rate_threshold=None, ip_cidr=None,
                      not_found_threshold=None, not_found_window_seconds=None,
                      exclude_cidr=None, status_family=None,
                      server_error_threshold=None, server_error_window_seconds=None,
                      ip_error_rate_threshold=None, ip_error_min_requests=None,
                      rate_limit_threshold=None, rate_limit_window_seconds=None,
                      exclude_status=None, exclude_method=None, path_prefix=None,
                      exclude_path_prefix=None, exclude_status_family=None,
                      exclude_source_file=None, high_frequency_threshold=None,
                      auth_failure_threshold=None, auth_window_seconds=None,
                      burst_threshold=None, burst_window_seconds=None,
                      exfiltration_threshold=None,
                      suspicious_user_agent_max_length=None,
                      auth_failures_only=False,
                      applied_filters=None):
    if not clicks or contents is None:
        raise PreventUpdate
    values = applied_filter_args(applied_filters, (ip, status, method, errors_only,
                                start_date, end_date, url_text, bot_only, status_end,
                                source_file, path, protocol, query_filter, size_filter,
                                user_agent_text, min_response_bytes,
                                max_response_bytes, exclude_ip,
                                referrer_host_filter, exclude_bots, exclude_path,
                                error_rate_threshold, ip_cidr,
                                not_found_threshold, not_found_window_seconds,
                                exclude_cidr, status_family, server_error_threshold,
                                server_error_window_seconds, ip_error_rate_threshold,
                                ip_error_min_requests, rate_limit_threshold,
                                rate_limit_window_seconds, exclude_status,
                                exclude_method, path_prefix, exclude_path_prefix,
                                exclude_status_family, exclude_source_file,
                                high_frequency_threshold, auth_failure_threshold,
                                auth_window_seconds, burst_threshold,
                                burst_window_seconds, exfiltration_threshold,
                                suspicious_user_agent_max_length,
                                auth_failures_only))
    analyzer = analyze_for_download(contents, filename, values)
    return dcc.send_string(analyzer.to_csv(), 'network-log-rows.csv')


@callback(
    Output('download-anomalies', 'data'),
    Input('download-anomalies-button', 'n_clicks'),
    [State('upload-data', 'contents'), State('upload-data', 'filename'),
     State('filter-ip', 'value'), State('filter-status', 'value'),
     State('filter-method', 'value'), State('filter-errors', 'value'),
     State('filter-start', 'value'), State('filter-end', 'value'),
     State('filter-url', 'value'), State('filter-bots', 'value'),
     State('filter-status-end', 'value'), State('filter-source', 'value'),
     State('filter-path', 'value'), State('filter-protocol', 'value'),
     State('filter-query', 'value'), State('filter-size', 'value'),
     State('filter-user-agent', 'value'), State('filter-min-bytes', 'value'),
     State('filter-max-bytes', 'value'), State('exclude-ip', 'value'),
     State('filter-referrer-host', 'value'),
     State('exclude-bots', 'value'),
     State('exclude-path', 'value'),
     State('error-rate-threshold', 'value'),
     State('filter-cidr', 'value'),
     State('not-found-threshold', 'value'),
     State('not-found-window', 'value'),
     State('exclude-cidr', 'value'),
     State('filter-status-family', 'value'),
     State('server-error-threshold', 'value'),
     State('server-error-window', 'value'),
     State('ip-error-rate-threshold', 'value'),
     State('ip-error-min-requests', 'value'),
     State('rate-limit-threshold', 'value'),
     State('rate-limit-window', 'value'),
     State('exclude-status', 'value'),
     State('exclude-method', 'value'),
     State('filter-path-prefix', 'value'),
     State('exclude-path-prefix', 'value'),
     State('exclude-status-family', 'value'),
     State('exclude-source', 'value'),
     State('high-frequency-threshold', 'value'),
     State('auth-failure-threshold', 'value'), State('auth-window', 'value'),
     State('burst-threshold', 'value'), State('burst-window', 'value'),
     State('exfiltration-threshold', 'value'),
     State('suspicious-agent-max-length', 'value'),
     State('filter-auth-failures', 'value'),
     State('applied-filters', 'data')],
    prevent_initial_call=True,
)
def download_anomalies_csv(clicks, contents, filename, ip, status, method, errors_only,
                           start_date=None, end_date=None, url_text=None, bot_only=False,
                           status_end=None, source_file=None, path=None, protocol=None,
                           query_filter=None, size_filter=None, user_agent_text=None,
                           min_response_bytes=None, max_response_bytes=None,
                           exclude_ip=None, referrer_host_filter=None,
                           exclude_bots=False, exclude_path=None,
                           error_rate_threshold=None, ip_cidr=None,
                           not_found_threshold=None, not_found_window_seconds=None,
                           exclude_cidr=None, status_family=None,
                           server_error_threshold=None, server_error_window_seconds=None,
                           ip_error_rate_threshold=None, ip_error_min_requests=None,
                           rate_limit_threshold=None, rate_limit_window_seconds=None,
                           exclude_status=None, exclude_method=None, path_prefix=None,
                           exclude_path_prefix=None, exclude_status_family=None,
                           exclude_source_file=None, high_frequency_threshold=None,
                           auth_failure_threshold=None, auth_window_seconds=None,
                           burst_threshold=None, burst_window_seconds=None,
                           exfiltration_threshold=None,
                           suspicious_user_agent_max_length=None,
                           auth_failures_only=False,
                           applied_filters=None):
    if not clicks or contents is None:
        raise PreventUpdate
    values = applied_filter_args(applied_filters, (ip, status, method, errors_only,
                                start_date, end_date, url_text, bot_only, status_end,
                                source_file, path, protocol, query_filter, size_filter,
                                user_agent_text, min_response_bytes,
                                max_response_bytes, exclude_ip,
                                referrer_host_filter, exclude_bots, exclude_path,
                                error_rate_threshold, ip_cidr,
                                not_found_threshold, not_found_window_seconds,
                                exclude_cidr, status_family, server_error_threshold,
                                server_error_window_seconds, ip_error_rate_threshold,
                                ip_error_min_requests, rate_limit_threshold,
                                rate_limit_window_seconds, exclude_status,
                                exclude_method, path_prefix, exclude_path_prefix,
                                exclude_status_family, exclude_source_file,
                                high_frequency_threshold, auth_failure_threshold,
                                auth_window_seconds, burst_threshold,
                                burst_window_seconds, exfiltration_threshold,
                                suspicious_user_agent_max_length,
                                auth_failures_only))
    analyzer = analyze_for_download(contents, filename, values)
    return dcc.send_string(analyzer.to_csv(only_anomalies=True),
                           'network-log-anomalies.csv')


def analyze_uploads(contents, filename, ip=None, status=None, method=None, errors_only=False,
                    start_date=None, end_date=None, url_text=None, bot_only=False,
                    status_end=None, source_file=None, path=None, protocol=None,
                    query_filter=None, size_filter=None, user_agent_text=None,
                    min_response_bytes=None, max_response_bytes=None,
                    exclude_ip=None, referrer_host_filter=None,
                    exclude_bots=False, exclude_path=None,
                    error_rate_threshold=None, ip_cidr=None,
                    not_found_threshold=None, not_found_window_seconds=None,
                    exclude_cidr=None, status_family=None,
                    server_error_threshold=None, server_error_window_seconds=None,
                    ip_error_rate_threshold=None, ip_error_min_requests=None,
                    rate_limit_threshold=None, rate_limit_window_seconds=None,
                    exclude_status=None, exclude_method=None, path_prefix=None,
                    exclude_path_prefix=None, exclude_status_family=None,
                    exclude_source_file=None, high_frequency_threshold=None,
                    auth_failure_threshold=None, auth_window_seconds=None,
                    burst_threshold=None, burst_window_seconds=None,
                    exfiltration_threshold=None,
                    suspicious_user_agent_max_length=None,
                    auth_failures_only=False, exclude_protocol=None,
                    exclude_referrer_host=None, exclude_user_agent_text=None,
                    exclude_url_text=None, exclude_status_start=None,
                    exclude_status_end=None):
    """Parse uploads and apply the current dashboard filters in memory."""
    uploads = [contents] if isinstance(contents, str) else contents
    names = [filename] if isinstance(filename, str) else filename
    if not names or len(uploads) != len(names):
        raise ValueError("Upload contents and filenames do not match")
    sources = []
    display_names = []
    used_names = set()
    total_bytes = 0
    for content, name in zip(uploads, names):
        _, content_string = content.split(',', 1)
        if len(content_string) > 4 * ((MAX_UPLOAD_BYTES + 2) // 3):
            raise ValueError("Dashboard uploads exceed the 20 MiB limit")
        decoded = base64.b64decode(content_string, validate=True)
        if len(decoded) > MAX_UPLOAD_BYTES:
            raise ValueError("Dashboard uploads exceed the 20 MiB limit")
        suffix = name.lower().rsplit('.', 1)[-1] if name else ''
        compressed_stream = {
            'gz': lambda data: gzip.GzipFile(fileobj=data),
            'bz2': bz2.BZ2File, 'xz': lzma.LZMAFile,
        }.get(suffix)
        if compressed_stream:
            with compressed_stream(BytesIO(decoded)) as stream:
                decoded = stream.read(MAX_UPLOAD_BYTES - total_bytes + 1)
        total_bytes += len(decoded)
        if total_bytes > MAX_UPLOAD_BYTES:
            raise ValueError("Dashboard uploads exceed the 20 MiB limit")
        base_name = name or "<unnamed>"
        display_name = base_name
        suffix_number = 2
        while display_name in used_names:
            display_name = f"{base_name} ({suffix_number})"
            suffix_number += 1
        used_names.add(display_name)
        display_names.append(display_name)
        sources.append((display_name, decoded.decode('utf-8-sig', errors='surrogateescape')))
    for name, value in (("404 burst count", not_found_threshold),
                        ("404 burst window", not_found_window_seconds),
                        ("5xx burst count", server_error_threshold),
                        ("5xx burst window", server_error_window_seconds),
                        ("Client minimum requests", ip_error_min_requests),
                        ("429 burst count", rate_limit_threshold),
                        ("429 burst window", rate_limit_window_seconds),
                        ("High frequency IP requests", high_frequency_threshold),
                        ("Auth failure count", auth_failure_threshold),
                        ("Auth window", auth_window_seconds),
                        ("Request burst count", burst_threshold),
                        ("Request burst window", burst_window_seconds),
                        ("Large response threshold", exfiltration_threshold),
                        ("Short user agent length", suspicious_user_agent_max_length)):
        if value is not None and (isinstance(value, bool)
                                  or not isinstance(value, (int, float))
                                  or value < 1 or int(value) != value):
            raise ValueError(f"{name} must be a positive integer")
    analyzer = NetworkLogAnalyzer(
        high_frequency_threshold=(100 if high_frequency_threshold is None
                                  else int(high_frequency_threshold)),
        auth_failure_threshold=(None if auth_failure_threshold is None
                                else int(auth_failure_threshold)),
        auth_window_seconds=(600 if auth_window_seconds is None
                             else int(auth_window_seconds)),
        burst_threshold=100 if burst_threshold is None else int(burst_threshold),
        burst_window_seconds=(60 if burst_window_seconds is None
                              else int(burst_window_seconds)),
        exfiltration_threshold=(10 * 1024 * 1024 if exfiltration_threshold is None
                                else int(exfiltration_threshold)),
        suspicious_user_agent_max_length=(
            20 if suspicious_user_agent_max_length is None
            else int(suspicious_user_agent_max_length)),
        high_error_rate_threshold=0.1 if error_rate_threshold is None else error_rate_threshold,
        not_found_threshold=20 if not_found_threshold is None else int(not_found_threshold),
        not_found_window_seconds=(300 if not_found_window_seconds is None
                                  else int(not_found_window_seconds)),
        server_error_threshold=(10 if server_error_threshold is None
                                else int(server_error_threshold)),
        server_error_window_seconds=(300 if server_error_window_seconds is None
                                     else int(server_error_window_seconds)),
        ip_error_rate_threshold=(0.5 if ip_error_rate_threshold is None
                                 else ip_error_rate_threshold),
        ip_error_min_requests=(20 if ip_error_min_requests is None
                               else int(ip_error_min_requests)),
        rate_limit_threshold=(10 if rate_limit_threshold is None
                              else int(rate_limit_threshold)),
        rate_limit_window_seconds=(300 if rate_limit_window_seconds is None
                                   else int(rate_limit_window_seconds)),
    )
    analyzer.load_log_texts(sources)
    original_requests = len(analyzer.df)
    original_malformed = analyzer.malformed_lines
    if any([ip, status is not None, method, errors_only, start_date, end_date,
            url_text, bot_only, status_end is not None, source_file, path, protocol,
            query_filter in ('with', 'without'), size_filter in ('known', 'unknown'),
            bool(user_agent_text and user_agent_text.strip()),
            min_response_bytes is not None, max_response_bytes is not None,
            bool(exclude_ip and exclude_ip.strip()),
            bool(referrer_host_filter and referrer_host_filter.strip()),
            exclude_bots, bool(exclude_path and exclude_path.strip()),
            bool(ip_cidr and ip_cidr.strip()),
            bool(exclude_cidr and exclude_cidr.strip()), status_family,
            exclude_status is not None,
            bool(exclude_method and exclude_method.strip()),
            bool(path_prefix and path_prefix.strip()),
            bool(exclude_path_prefix and exclude_path_prefix.strip()),
            exclude_status_family,
            bool(exclude_source_file and exclude_source_file.strip()),
            auth_failures_only,
            bool(exclude_protocol and exclude_protocol.strip()),
            bool(exclude_referrer_host and exclude_referrer_host.strip()),
            bool(exclude_user_agent_text and exclude_user_agent_text.strip()),
            bool(exclude_url_text and exclude_url_text.strip()),
            exclude_status_start is not None, exclude_status_end is not None]):
        if bot_only and exclude_bots:
            raise ValueError("Bots only and Exclude bots cannot both be selected")
        if status is not None and (int(status) != status or not 100 <= int(status) <= 599):
            raise ValueError("HTTP status must be an integer from 100 to 599")
        if status_end is not None:
            if status is None:
                raise ValueError("Status range requires a start status")
            if int(status_end) != status_end or not 100 <= int(status_end) <= 599:
                raise ValueError("End status must be an integer from 100 to 599")
        if exclude_status is not None:
            if (isinstance(exclude_status, bool) or int(exclude_status) != exclude_status
                    or not 100 <= int(exclude_status) <= 599):
                raise ValueError("Excluded status must be an integer from 100 to 599")
        if (exclude_status_start is None) != (exclude_status_end is None):
            raise ValueError("Exclude status range requires both start and end")
        if exclude_status_start is not None:
            bounds = (exclude_status_start, exclude_status_end)
            if (any(isinstance(value, bool) or not isinstance(value, (int, float))
                    or int(value) != value or not 100 <= value <= 599
                    for value in bounds) or bounds[0] > bounds[1]):
                raise ValueError("Exclude status range must be ascending HTTP statuses from 100 to 599")
        for name, value in (("Minimum response bytes", min_response_bytes),
                            ("Maximum response bytes", max_response_bytes)):
            if value is not None and (int(value) != value or value < 0):
                raise ValueError(f"{name} must be a non-negative integer")
        analyzer = analyzer.filter_logs(
            ip=ip.strip() if ip else None,
            ip_cidr=ip_cidr.strip() if ip_cidr and ip_cidr.strip() else None,
            exclude_cidr=(exclude_cidr.strip()
                          if exclude_cidr and exclude_cidr.strip() else None),
            status=(int(status), int(status_end)) if status_end is not None else
                   (int(status) if status is not None else None),
            status_family=status_family,
            exclude_status_family=exclude_status_family,
            exclude_status=int(exclude_status) if exclude_status is not None else None,
            exclude_status_range=((int(exclude_status_start), int(exclude_status_end))
                                  if exclude_status_start is not None else None),
            method=method.strip() if method else None,
            exclude_method=(exclude_method.strip()
                            if exclude_method and exclude_method.strip() else None),
            is_error=True if errors_only else None,
            auth_failures_only=bool(auth_failures_only),
            start_date=start_date or None,
            end_date=end_date or None,
            url_text=url_text.strip() if url_text and url_text.strip() else None,
            exclude_url_text=(exclude_url_text.strip()
                              if exclude_url_text and exclude_url_text.strip() else None),
            is_bot=True if bot_only else False if exclude_bots else None,
            source_file=source_file.strip() if source_file and source_file.strip() else None,
            exclude_source_file=(exclude_source_file.strip()
                                 if exclude_source_file and exclude_source_file.strip() else None),
            path=path.strip() if path and path.strip() else None,
            path_prefix=path_prefix.strip() if path_prefix and path_prefix.strip() else None,
            exclude_path_prefix=(exclude_path_prefix.strip()
                                 if exclude_path_prefix and exclude_path_prefix.strip() else None),
            exclude_path=exclude_path.strip() if exclude_path and exclude_path.strip() else None,
            protocol=protocol.strip() if protocol and protocol.strip() else None,
            exclude_protocol=(exclude_protocol.strip()
                              if exclude_protocol and exclude_protocol.strip() else None),
            exclude_referrer_host=(exclude_referrer_host.strip()
                                   if exclude_referrer_host and exclude_referrer_host.strip()
                                   else None),
            has_query={'with': True, 'without': False}.get(query_filter),
            size_known={'known': True, 'unknown': False}.get(size_filter),
            user_agent_text=user_agent_text.strip() if user_agent_text and user_agent_text.strip() else None,
            exclude_user_agent_text=(exclude_user_agent_text.strip()
                                     if exclude_user_agent_text and exclude_user_agent_text.strip()
                                     else None),
            min_response_bytes=int(min_response_bytes) if min_response_bytes is not None else None,
            max_response_bytes=int(max_response_bytes) if max_response_bytes is not None else None,
            exclude_ip=exclude_ip.strip() if exclude_ip and exclude_ip.strip() else None,
            referrer_host_filter=(referrer_host_filter.strip()
                                  if referrer_host_filter and referrer_host_filter.strip() else None),
        )
    return analyzer, display_names, original_requests, original_malformed


def update_output(contents, filename, ip=None, status=None, method=None, errors_only=False,
                  start_date=None, end_date=None, url_text=None, bot_only=False,
                  status_end=None, source_file=None, path=None, protocol=None,
                  query_filter=None, size_filter=None, user_agent_text=None,
                  min_response_bytes=None, max_response_bytes=None,
                  exclude_ip=None, referrer_host_filter=None,
                  exclude_bots=False, exclude_path=None,
                  error_rate_threshold=None, ip_cidr=None,
                  not_found_threshold=None, not_found_window_seconds=None,
                  exclude_cidr=None, status_family=None,
                  server_error_threshold=None, server_error_window_seconds=None,
                  ip_error_rate_threshold=None, ip_error_min_requests=None,
                  rate_limit_threshold=None, rate_limit_window_seconds=None,
                  exclude_status=None, exclude_method=None, path_prefix=None,
                  exclude_path_prefix=None, exclude_status_family=None,
                  exclude_source_file=None, high_frequency_threshold=None,
                  auth_failure_threshold=None, auth_window_seconds=None,
                  burst_threshold=None, burst_window_seconds=None,
                  exfiltration_threshold=None,
                  suspicious_user_agent_max_length=None,
                  auth_failures_only=False, exclude_protocol=None,
                  exclude_referrer_host=None, exclude_user_agent_text=None,
                  exclude_url_text=None, exclude_status_start=None,
                  exclude_status_end=None):
    if contents is None:
        return "", html.Div("Please upload a log file to begin analysis.", className="text-center text-muted")

    try:
        analyzer, names, original_requests, original_malformed = analyze_uploads(
            contents, filename, ip, status, method, errors_only, start_date, end_date,
            url_text, bot_only, status_end, source_file, path, protocol,
            query_filter, size_filter, user_agent_text, min_response_bytes,
            max_response_bytes, exclude_ip, referrer_host_filter,
            exclude_bots, exclude_path, error_rate_threshold, ip_cidr,
            not_found_threshold, not_found_window_seconds, exclude_cidr,
            status_family, server_error_threshold, server_error_window_seconds,
            ip_error_rate_threshold, ip_error_min_requests,
            rate_limit_threshold, rate_limit_window_seconds, exclude_status,
            exclude_method, path_prefix, exclude_path_prefix,
            exclude_status_family, exclude_source_file,
            high_frequency_threshold, auth_failure_threshold,
            auth_window_seconds, burst_threshold, burst_window_seconds,
            exfiltration_threshold, suspicious_user_agent_max_length,
            auth_failures_only, exclude_protocol, exclude_referrer_host,
            exclude_user_agent_text, exclude_url_text,
            exclude_status_start, exclude_status_end
        )
        analyzer.detect_anomalies()
        
        # Generate visualizations
        figs = analyzer.create_visualizations()
        report = analyzer.generate_traffic_report()
        anomalies = analyzer.anomalies
        
        # Create dashboard content
        label = names[0] if len(names) == 1 else f"{len(names)} files"
        malformed_label = f"{original_malformed:,} malformed {'line' if original_malformed == 1 else 'lines'}"
        if not original_requests:
            message = (f"No valid requests in {label}. Skipped {malformed_label}."
                       if original_malformed else f"No requests found in {label}.")
            color = "warning"
        elif original_malformed:
            message = (f"Analyzed {label} with {malformed_label}. "
                       f"Showing {report['total_requests']:,} of {original_requests:,} valid requests.")
            color = "warning"
        else:
            message = (f"Successfully analyzed {label}. Showing {report['total_requests']:,} "
                       f"of {original_requests:,} valid requests.")
            color = "success"
        upload_status = dbc.Alert(message, color=color)
        
        analysis_content = [
            # Summary Statistics
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Summary Statistics", className="card-title"),
                            html.P(f"Total Requests: {report['total_requests']:,}"),
                            html.P(f"Total Bandwidth: {report.get('total_bytes_formatted', '0 B')} "
                                   "(known response sizes)"),
                            html.P(f"Response Size Coverage: {report['response_size_coverage']:.2%}; "
                                   f"Unknown Sizes: {report['unknown_size_responses']:,}"),
                            html.P("Known Response Size P50 / P95: " +
                                   (f"{format_bytes(report['p50_response_bytes'])} / "
                                    f"{format_bytes(report['p95_response_bytes'])}"
                                    if report['p50_response_bytes'] is not None else "N/A")),
                            html.P(f"Malformed Lines: {report['malformed_lines']:,}"),
                            html.P(f"Malformed Rate: {report['malformed_rate']:.2%} "
                                   "of nonempty lines"),
                            html.P(f"Unique IPs: {report['unique_ips']:,}"),
                            html.P(f"Error Rate: {report.get('error_rate', 0):.2%}"),
                            html.P(f"4xx Client Errors: {report['client_errors']:,} "
                                   f"({report['client_error_rate']:.2%} of requests)"),
                            html.P(f"5xx Server Errors: {report['server_errors']:,} "
                                   f"({report['server_error_rate']:.2%} of requests)"),
                            html.P(f"Authentication Failures (401/403): "
                                   f"{report['auth_failures']:,} "
                                   f"({report['auth_failure_rate']:.2%} of requests)"),
                            html.P(f"Requests with Query Parameters: {report['query_requests']:,} "
                                   f"({report['query_request_rate']:.2%})"),
                            html.P("Status Families: " + ", ".join(
                                f"{family} {count:,}" for family, count in
                                report["status_family_distribution"].items()
                            )),
                            html.P("Request Protocols: " + ", ".join(
                                f"{protocol} {stats['requests']:,} "
                                f"({stats['errors']:,} errors, {stats['error_rate']:.2%}; "
                                f"4xx {stats['client_errors']:,}, 5xx {stats['server_errors']:,}, "
                                f"401/403 {stats['auth_failures']:,}, "
                                f"429 {stats['rate_limited']:,}, 3xx {stats['redirects']:,}; "
                                f"{stats['unique_ips']:,} client IPs; "
                                f"{format_bytes(stats['response_bytes'])} responses, "
                                f"size coverage {stats['size_coverage']:.2%})"
                                for protocol, stats in
                                report["protocol_error_rates"].items()
                            )),
                            html.P(f"Likely Bot Requests: {report['bot_requests']:,} "
                                   f"({report['bot_request_rate']:.2%}); "
                                   f"Response Bytes: {format_bytes(report['bot_bytes'])}"),
                            html.P(f"Date Range: {report['date_range']['start']} to {report['date_range']['end']}"),
                            html.P(
                                f"Busiest Hour (UTC): {report['peak_hour']['hour_start_utc']} "
                                f"({report['peak_hour']['requests']:,} "
                                f"{'request' if report['peak_hour']['requests'] == 1 else 'requests'})"
                                if report["peak_hour"] else "Busiest Hour (UTC): N/A"
                            ),
                            html.P(
                                f"Busiest Day (UTC): {report['peak_day']['date_utc']} "
                                f"({report['peak_day']['requests']:,} "
                                f"{'request' if report['peak_day']['requests'] == 1 else 'requests'})"
                                if report["peak_day"] else "Busiest Day (UTC): N/A"
                            ),
                            html.P(
                                f"Peak Error Hour (UTC): {report['peak_error_hour']['hour_start_utc']} "
                                f"({report['peak_error_hour']['errors']:,} "
                                f"{'error' if report['peak_error_hour']['errors'] == 1 else 'errors'})"
                                if report["peak_error_hour"] else "Peak Error Hour (UTC): N/A"
                            ),
                            html.P(
                                f"Peak Error Day (UTC): {report['peak_error_day']['date_utc']} "
                                f"({report['peak_error_day']['errors']:,} "
                                f"{'error' if report['peak_error_day']['errors'] == 1 else 'errors'})"
                                if report["peak_error_day"] else "Peak Error Day (UTC): N/A"
                            ),
                            html.P("Peak Authentication Failure Hour (UTC): " +
                                   format_peak_count(report["peak_auth_failure_hour"],
                                                     "hour_start_utc", "auth_failures", "failures")),
                            html.P("Peak Authentication Failure Day (UTC): " +
                                   format_peak_count(report["peak_auth_failure_day"],
                                                     "date_utc", "auth_failures", "failures")),
                            html.P("Peak 429 Hour (UTC): " +
                                   format_peak_count(report["peak_rate_limited_hour"],
                                                     "hour_start_utc", "rate_limited", "responses")),
                            html.P("Peak 429 Day (UTC): " +
                                   format_peak_count(report["peak_rate_limited_day"],
                                                     "date_utc", "rate_limited", "responses")),
                            html.P("Peak Likely Bot Hour (UTC): " +
                                   format_peak_count(report["peak_bot_hour"],
                                                     "hour_start_utc", "bot_requests", "requests")),
                            html.P("Peak Likely Bot Day (UTC): " +
                                   format_peak_count(report["peak_bot_day"],
                                                     "date_utc", "bot_requests", "requests")),
                            html.P("Peak 4xx Hour (UTC): " +
                                   format_peak_count(report["peak_client_error_hour"],
                                                     "hour_start_utc", "client_errors", "errors")),
                            html.P("Peak 4xx Day (UTC): " +
                                   format_peak_count(report["peak_client_error_day"],
                                                     "date_utc", "client_errors", "errors")),
                            html.P("Peak 5xx Hour (UTC): " +
                                   format_peak_count(report["peak_server_error_hour"],
                                                     "hour_start_utc", "server_errors", "errors")),
                            html.P("Peak 5xx Day (UTC): " +
                                   format_peak_count(report["peak_server_error_day"],
                                                     "date_utc", "server_errors", "errors")),
                            html.P(
                                f"Peak Response Bytes Hour (UTC): "
                                f"{report['peak_bandwidth_hour']['hour_start_utc']} "
                                f"({format_bytes(report['peak_bandwidth_hour']['bytes'])})"
                                if report["peak_bandwidth_hour"]
                                else "Peak Response Bytes Hour (UTC): N/A"
                            ),
                            html.P(
                                f"Peak Response Bytes Day (UTC): "
                                f"{report['peak_bandwidth_day']['date_utc']} "
                                f"({format_bytes(report['peak_bandwidth_day']['bytes'])})"
                                if report["peak_bandwidth_day"]
                                else "Peak Response Bytes Day (UTC): N/A"
                            )
                        ])
                    ])
                ], width=4),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Anomalies Detected", className="card-title"),
                            html.P(f"Total Anomalies: {len(anomalies)}", 
                                  className="text-danger" if len(anomalies) > 0 else "text-success"),
                            html.P(f"High Error Rate threshold: "
                                   f"{analyzer.high_error_rate_threshold:.0%}"),
                            html.P(f"404 burst: {analyzer.not_found_threshold} responses "
                                   f"in {analyzer.not_found_window_seconds} seconds"),
                            html.P(f"5xx burst: {analyzer.server_error_threshold} responses "
                                   f"in {analyzer.server_error_window_seconds} seconds"),
                            html.P(f"Client error rate: above "
                                   f"{analyzer.ip_error_rate_threshold:.0%} across at least "
                                   f"{analyzer.ip_error_min_requests} requests"),
                            html.P(f"429 burst: {analyzer.rate_limit_threshold} responses "
                                   f"in {analyzer.rate_limit_window_seconds} seconds"),
                            html.P(f"High frequency IP: {analyzer.high_frequency_threshold} requests"),
                            html.P(f"Auth brute force: {analyzer.auth_failure_threshold} failures "
                                   f"in {analyzer.auth_window_seconds} seconds"),
                            html.P(f"Request burst: {analyzer.burst_threshold} requests "
                                   f"in {analyzer.burst_window_seconds} seconds"),
                            html.P(f"Large response threshold: "
                                   f"{format_bytes(analyzer.exfiltration_threshold)}"),
                            html.P(f"Short user agent: fewer than "
                                   f"{analyzer.suspicious_user_agent_max_length} characters"),
                            html.Ul([
                                html.Li(f"{a['type']} - {a['severity']}") for a in anomalies[:5]
                            ]) if anomalies else html.P("No anomalies detected", className="text-success")
                        ])
                    ])
                ], width=4),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Top Methods", className="card-title"),
                            html.Ul([
                                html.Li(f"{method}: {stats['errors']:,}/{stats['requests']:,} "
                                        f"failed ({stats['error_rate']:.2%}); "
                                        f"{stats['unique_ips']:,} client IPs; "
                                        f"4xx {stats['client_errors']:,}, "
                                        f"5xx {stats['server_errors']:,}, "
                                        f"401/403 {stats['auth_failures']:,}, "
                                        f"429 {stats['rate_limited']:,}, "
                                        f"3xx {stats['redirects']:,}; "
                                        f"{format_bytes(stats['response_bytes'])} responses; "
                                        f"size coverage {stats['size_coverage']:.2%}")
                                for method, stats in list(report['method_error_rates'].items())[:5]
                            ])
                        ])
                    ])
                ], width=4)
            ], className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Input Sources"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("Valid requests"),
                        html.Th("Unique client IPs"), html.Th("Unique paths"),
                        html.Th("Likely bot requests"),
                        html.Th("Likely bot rate"),
                        html.Th("Malformed lines"), html.Th("Malformed rate"),
                        html.Th("Errors"), html.Th("Share of all errors"),
                        html.Th("4xx"), html.Th("5xx"),
                        html.Th("401/403"),
                        html.Th("429"), html.Th("3xx"),
                        html.Th("Error rate"), html.Th("Unknown sizes"),
                        html.Th("Size coverage"), html.Th("First request UTC"),
                        html.Th("Last request UTC"), html.Th("First error UTC"),
                        html.Th("Last error UTC"), html.Th("Response bytes"),
                        html.Th("Share of measured bytes")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(item["source_file"]), html.Td(item["valid_requests"]),
                            html.Td(item["unique_ips"]), html.Td(item["unique_paths"]),
                            html.Td(item["bot_requests"]),
                            html.Td(f'{item["bot_request_rate"]:.2%}'),
                            html.Td(item["malformed_lines"]),
                            html.Td(f'{item["malformed_rate"]:.2%}'),
                            html.Td(item["errors"]),
                            html.Td(f'{item["error_share"]:.2%}'),
                            html.Td(item["client_errors"]),
                            html.Td(item["server_errors"]),
                            html.Td(item["auth_failures"]),
                            html.Td(item["rate_limited"]),
                            html.Td(item["redirects"]),
                            html.Td(f'{item["error_rate"]:.2%}'),
                            html.Td(item["unknown_size_responses"]),
                            html.Td(f'{item["response_size_coverage"]:.2%}'),
                            html.Td(item["first_request_utc"] or "N/A"),
                            html.Td(item["last_request_utc"] or "N/A"),
                            html.Td(item["first_error_utc"] or "N/A"),
                            html.Td(item["last_error_utc"] or "N/A"),
                            html.Td(format_bytes(item["total_bytes"])),
                            html.Td(f'{item["byte_share"]:.2%}')
                        ]) for item in report["source_summaries"]
                    ])
                ], className="table table-striped"),
                html.H4("Status Codes by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("Status"), html.Th("Requests")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(status), html.Td(count)])
                        for name, statuses in report["source_status_distributions"].items()
                        for status, count in statuses.items()
                    ])
                ], className="table table-striped"),
                html.H4("Status Families by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("Family"), html.Th("Requests")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(family), html.Td(count)])
                        for name, families in report["source_status_family_distributions"].items()
                        for family, count in families.items()
                    ])
                ], className="table table-striped"),
                html.H4("Request Protocols by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("Protocol"), html.Th("Requests")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(protocol), html.Td(count)])
                        for name, protocols in report["source_protocol_distributions"].items()
                        for protocol, count in protocols.items()
                    ])
                ], className="table table-striped"),
                html.H4("HTTP Methods by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("Method"), html.Th("Requests")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(method), html.Td(count)])
                        for name, methods in report["source_method_distributions"].items()
                        for method, count in methods.items()
                    ])
                ], className="table table-striped"),
                html.H4("Top Client IPs by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("IP address"), html.Th("Requests")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(ip), html.Td(count)])
                        for name, ips in report["source_top_ips"].items()
                        for ip, count in ips.items()
                    ])
                ], className="table table-striped"),
                html.H4("Top Paths by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("URL path"), html.Th("Requests")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(path), html.Td(count)])
                        for name, paths in report["source_top_paths"].items()
                        for path, count in paths.items()
                    ])
                ], className="table table-striped"),
                html.H4("Top Error Paths by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("URL path"), html.Th("Errors")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(path), html.Td(count)])
                        for name, paths in report["source_top_error_paths"].items()
                        for path, count in paths.items()
                    ])
                ], className="table table-striped"),
                html.H4("Top User Agents by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("User agent"), html.Th("Requests")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(agent), html.Td(count)])
                        for name, agents in report["source_top_user_agents"].items()
                        for agent, count in agents.items()
                    ])
                ], className="table table-striped"),
                html.H4("Top Referrer Hosts by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("Referrer host"), html.Th("Requests")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(host), html.Td(count)])
                        for name, hosts in report["source_top_referrer_hosts"].items()
                        for host, count in hosts.items()
                    ])
                ], className="table table-striped"),
                html.H4("Top Response-Byte Client IPs by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("IP address"),
                        html.Th("Known response bytes")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(ip), html.Td(format_bytes(total))])
                        for name, ips in report["source_top_bandwidth_ips"].items()
                        for ip, total in ips.items()
                    ])
                ], className="table table-striped"),
                html.H4("Top Response-Byte Paths by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("URL path"),
                        html.Th("Known response bytes")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(path), html.Td(format_bytes(total))])
                        for name, paths in report["source_top_bandwidth_paths"].items()
                        for path, total in paths.items()
                    ])
                ], className="table table-striped"),
                html.H4("Query Use by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("Requests with query"),
                        html.Th("Share of valid requests")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(stats["query_requests"]),
                                 html.Td(f'{stats["query_request_rate"]:.2%}')])
                        for name, stats in report["source_query_summaries"].items()
                    ])
                ], className="table table-striped"),
                html.H4("Known Response Size Percentiles by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("P50"), html.Th("P95")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name),
                                 html.Td(format_bytes(stats["p50_response_bytes"])
                                         if stats["p50_response_bytes"] is not None else "N/A"),
                                 html.Td(format_bytes(stats["p95_response_bytes"])
                                         if stats["p95_response_bytes"] is not None else "N/A")])
                        for name, stats in report["source_size_percentiles"].items()
                    ])
                ], className="table table-striped"),
                html.H4("Daily Traffic (UTC)"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Date"), html.Th("Requests"),
                        html.Th("Unique client IPs"), html.Th("Unique paths"),
                        html.Th("Likely bot requests"), html.Th("Likely bot rate"),
                        html.Th("Errors"), html.Th("Error rate"),
                        html.Th("Response bytes"), html.Th("429"), html.Th("3xx"),
                        html.Th("4xx"), html.Th("4xx rate"),
                        html.Th("5xx"), html.Th("5xx rate"), html.Th("401/403")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(item["date_utc"]), html.Td(item["requests"]),
                            html.Td(item["unique_ips"]),
                            html.Td(item["unique_paths"]),
                            html.Td(item["bot_requests"]),
                            html.Td(f'{item["bot_request_rate"]:.2%}'),
                            html.Td(item["errors"]),
                            html.Td(f'{item["error_rate"]:.2%}'),
                            html.Td(format_bytes(item["bytes"])),
                            html.Td(item["rate_limited"]),
                            html.Td(item["redirects"]),
                            html.Td(item["client_errors"]),
                            html.Td(f'{item["client_error_rate"]:.2%}'),
                            html.Td(item["server_errors"]),
                            html.Td(f'{item["server_error_rate"]:.2%}'),
                            html.Td(item["auth_failures"])
                        ]) for item in report["daily_traffic"]
                    ])
                ], className="table table-striped"),
                html.H5("Malformed Line Reasons"),
                html.Ul([
                    html.Li(f"{reason}: {count:,}")
                    for reason, count in report["malformed_reason_distribution"].items()
                ]) if report["malformed_reason_distribution"] else html.P("No malformed lines found."),
                html.H5("Malformed Reasons by Source"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("Reason"), html.Th("Lines")
                    ])),
                    html.Tbody([
                        html.Tr([html.Td(name), html.Td(reason), html.Td(count)])
                        for name, reasons in report["source_malformed_reason_distribution"].items()
                        for reason, count in reasons.items()
                    ])
                ], className="table table-striped"),
                html.H5("Malformed Line Locations"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Source"), html.Th("Line"), html.Th("Reason")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(item["source_file"] or "<memory>"),
                            html.Td(item["line_number"]), html.Td(item["reason"])
                        ]) for item in report["malformed_samples"]
                    ])
                ], className="table table-striped") if report["malformed_samples"]
                else html.P("No malformed lines found.")
            ]), className="mb-4"),
            
            # Visualizations
            dbc.Row([
                dbc.Col([
                    html.H4("Traffic Over Time"),
                    dcc.Graph(figure=figs.get('traffic_timeline', {}))
                ], width=6),
                dbc.Col([
                    html.H4("Status Code Distribution"),
                    dcc.Graph(figure=figs.get('status_distribution', {}))
                ], width=6)
            ], className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Daily Traffic"),
                dcc.Graph(figure=figs.get('daily_traffic_timeline', {}))
            ]), className="mb-4"),
            
            dbc.Row([
                dbc.Col([
                    html.H4("Top IP Addresses"),
                    dcc.Graph(figure=figs.get('top_ips', {}))
                ], width=6),
                dbc.Col([
                    html.H4("HTTP Methods"),
                    dcc.Graph(figure=figs.get('method_distribution', {}))
                ], width=6)
            ], className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Top Client Details"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("IP address"), html.Th("Requests"),
                        html.Th("Errors"), html.Th("4xx"), html.Th("5xx"),
                        html.Th("401/403"),
                        html.Th("Error rate"),
                        html.Th("Response bytes"), html.Th("Likely bot requests"),
                        html.Th("Unique paths"),
                        html.Th("First request UTC"), html.Th("Last request UTC")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(ip), html.Td(stats["requests"]),
                            html.Td(stats["errors"]),
                            html.Td(stats["client_errors"]),
                            html.Td(stats["server_errors"]),
                            html.Td(stats["auth_failures"]),
                            html.Td(f'{stats["error_rate"]:.2%}'),
                            html.Td(format_bytes(stats["bytes"])),
                            html.Td(stats["bot_requests"]),
                            html.Td(stats["unique_paths"]),
                            html.Td(stats["first_request_utc"]),
                            html.Td(stats["last_request_utc"])
                        ]) for ip, stats in report["top_ip_summaries"].items()
                    ])
                ], className="table table-striped")
            ]), className="mb-4"),

            dbc.Row([
                dbc.Col([
                    html.H4("Bandwidth Over Time"),
                    dcc.Graph(figure=figs.get('bandwidth_timeline', {}))
                ], width=6),
                dbc.Col([
                    html.H4("Top Error IPs"),
                    html.Table([
                        html.Thead(html.Tr([
                            html.Th("IP address"), html.Th("Errors"),
                            html.Th("Share of all errors"),
                            html.Th("4xx"), html.Th("5xx"),
                            html.Th("401/403"),
                            html.Th("Distinct error paths"),
                            html.Th("Requests"), html.Th("Error rate"),
                            html.Th("First error UTC"), html.Th("Last error UTC")
                        ])),
                        html.Tbody([
                            html.Tr([
                                html.Td(ip), html.Td(stats["errors"]),
                                html.Td(f'{stats["error_share"]:.2%}'),
                                html.Td(stats["client_errors"]),
                                html.Td(stats["server_errors"]),
                                html.Td(stats["auth_failures"]),
                                html.Td(stats["unique_error_paths"]),
                                html.Td(stats["requests"]),
                                html.Td(f'{stats["error_rate"]:.2%}'),
                                html.Td(stats["first_error_utc"]),
                                html.Td(stats["last_error_utc"])
                            ])
                            for ip, stats in report["top_error_ips"].items()
                        ])
                    ], className="table table-striped") if report["top_error_ips"]
                    else html.P("No HTTP errors found.")
                ], width=6)
            ], className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Daily Bandwidth"),
                dcc.Graph(figure=figs.get('daily_bandwidth_timeline', {}))
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Hourly Likely Bot Rate"),
                dcc.Graph(figure=figs.get('hourly_bot_rate_timeline', {}))
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Daily Likely Bot Rate"),
                dcc.Graph(figure=figs.get('daily_bot_rate_timeline', {}))
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Hourly Status Families"),
                dcc.Graph(figure=figs.get('hourly_status_family_timeline', {}))
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Daily Status Families"),
                dcc.Graph(figure=figs.get('daily_status_family_timeline', {}))
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Hourly Authentication Failure Rate"),
                dcc.Graph(figure=figs.get('hourly_auth_failure_rate_timeline', {}))
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Daily Authentication Failure Rate"),
                dcc.Graph(figure=figs.get('daily_auth_failure_rate_timeline', {}))
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Hourly 429 Rate"),
                dcc.Graph(figure=figs.get('hourly_rate_limited_timeline', {}))
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Daily 429 Rate"),
                dcc.Graph(figure=figs.get('daily_rate_limited_timeline', {}))
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Hourly Error Rate"),
                dcc.Graph(figure=figs.get('error_rate_timeline', {}))
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Daily Error Rate"),
                dcc.Graph(figure=figs.get('daily_error_rate_timeline', {}))
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Top Bandwidth Consumers"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("IP address"), html.Th("Response bytes"),
                        html.Th("Share of measured bytes"),
                        html.Th("Requests"), html.Th("Unique paths"),
                        html.Th("Likely bot requests"), html.Th("Errors"),
                        html.Th("Error rate"), html.Th("Size coverage")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(ip), html.Td(format_bytes(stats["bytes"])),
                            html.Td(f'{stats["byte_share"]:.2%}'),
                            html.Td(stats["requests"]),
                            html.Td(stats["unique_paths"]),
                            html.Td(stats["bot_requests"]),
                            html.Td(stats["errors"]),
                            html.Td(f'{stats["error_rate"]:.2%}'),
                            html.Td(f'{stats["size_coverage"]:.2%}')
                        ]) for ip, stats in report["top_bandwidth_ip_details"].items()
                    ]),
                ], className="table table-striped") if report["top_bandwidth_ip_details"]
                else html.P("No valid requests found.")
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Busiest URL Paths"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("URL path"), html.Th("Requests"),
                        html.Th("Response bytes"), html.Th("Unique client IPs"),
                        html.Th("Errors"), html.Th("4xx"), html.Th("5xx"),
                        html.Th("401/403"), html.Th("429"), html.Th("3xx"),
                        html.Th("Error rate"), html.Th("Size coverage")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(path), html.Td(stats["requests"]),
                            html.Td(format_bytes(stats["bytes"])),
                            html.Td(stats["unique_ips"]),
                            html.Td(stats["errors"]),
                            html.Td(stats["client_errors"]),
                            html.Td(stats["server_errors"]),
                            html.Td(stats["auth_failures"]),
                            html.Td(stats["rate_limited"]),
                            html.Td(stats["redirects"]),
                            html.Td(f'{stats["error_rate"]:.2%}'),
                            html.Td(f'{stats["size_coverage"]:.2%}')
                        ]) for path, stats in report["top_paths"].items()
                    ]),
                ], className="table table-striped") if report["top_paths"]
                else html.P("No valid requests found.")
            ]), className="mb-4"),

            dbc.Row([
                dbc.Col([
                    html.H4("Top Error Paths"),
                    html.Table([
                        html.Thead(html.Tr([
                            html.Th("URL path"), html.Th("Errors"),
                            html.Th("Share of all errors"),
                            html.Th("4xx"), html.Th("5xx"),
                            html.Th("401/403"),
                            html.Th("Requests"), html.Th("Error rate"),
                            html.Th("Affected client IPs"),
                            html.Th("First error UTC"), html.Th("Last error UTC")
                        ])),
                        html.Tbody([
                            html.Tr([
                                html.Td(path), html.Td(stats["errors"]),
                                html.Td(f'{stats["error_share"]:.2%}'),
                                html.Td(stats["client_errors"]),
                                html.Td(stats["server_errors"]),
                                html.Td(stats["auth_failures"]),
                                html.Td(stats["requests"]),
                                html.Td(f'{stats["error_rate"]:.2%}'),
                                html.Td(stats["unique_error_ips"]),
                                html.Td(stats["first_error_utc"]),
                                html.Td(stats["last_error_utc"])
                            ])
                            for path, stats in report["top_error_paths"].items()
                        ])
                    ], className="table table-striped") if report["top_error_paths"]
                    else html.P("No HTTP errors found.")
                ], width=6),
                dbc.Col([
                    html.H4("Top Bandwidth Paths"),
                    html.Table([
                        html.Thead(html.Tr([
                            html.Th("URL path"), html.Th("Response bytes"),
                            html.Th("Share of measured bytes"),
                            html.Th("Requests"), html.Th("Unique client IPs"),
                            html.Th("Likely bot requests"), html.Th("Errors"),
                            html.Th("Error rate"), html.Th("Size coverage"),
                            html.Th("Average known response size")
                        ])),
                        html.Tbody([
                            html.Tr([
                                html.Td(path), html.Td(format_bytes(stats["bytes"])),
                                html.Td(f'{stats["byte_share"]:.2%}'),
                                html.Td(stats["requests"]),
                                html.Td(stats["unique_ips"]),
                                html.Td(stats["bot_requests"]),
                                html.Td(stats["errors"]),
                                html.Td(f'{stats["error_rate"]:.2%}'),
                                html.Td(f'{stats["size_coverage"]:.2%}'),
                                html.Td(format_bytes(stats["avg_known_response_bytes"])
                                        if stats["avg_known_response_bytes"] is not None
                                        else "N/A")
                            ]) for path, stats in report["top_bandwidth_paths"].items()
                        ])
                    ], className="table table-striped") if report["top_bandwidth_paths"]
                    else html.P("No measured response bytes.")
                ], width=6)
            ], className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Top 404 Paths"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("URL path"), html.Th("404 requests"),
                        html.Th("Unique IPs")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(path), html.Td(stats["requests"]),
                            html.Td(stats["unique_ips"])
                        ]) for path, stats in report["top_not_found_paths"].items()
                    ]),
                ], className="table table-striped") if report["top_not_found_paths"]
                else html.P("No HTTP 404 responses found.")
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Top Authentication Failure Paths"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("URL path"), html.Th("401/403 requests"),
                        html.Th("401"), html.Th("403"), html.Th("Unique IPs")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(path), html.Td(stats["requests"]),
                            html.Td(stats["unauthorized"]),
                            html.Td(stats["forbidden"]),
                            html.Td(stats["unique_ips"])
                        ]) for path, stats in report["top_auth_failure_paths"].items()
                    ]),
                ], className="table table-striped") if report["top_auth_failure_paths"]
                else html.P("No HTTP 401 or 403 responses found.")
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Top 3xx Paths"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("URL path"), html.Th("3xx requests"),
                        html.Th("Unique IPs")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(path), html.Td(stats["requests"]),
                            html.Td(stats["unique_ips"])
                        ]) for path, stats in report["top_redirect_paths"].items()
                    ]),
                ], className="table table-striped") if report["top_redirect_paths"]
                else html.P("No HTTP 3xx responses found.")
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Top 429 Paths"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("URL path"), html.Th("429 requests"),
                        html.Th("Unique IPs")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(path), html.Td(stats["requests"]),
                            html.Td(stats["unique_ips"])
                        ]) for path, stats in report["top_rate_limited_paths"].items()
                    ]),
                ], className="table table-striped") if report["top_rate_limited_paths"]
                else html.P("No HTTP 429 responses found.")
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Top 5xx Paths"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("URL path"), html.Th("5xx requests"),
                        html.Th("Unique IPs")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(path), html.Td(stats["requests"]),
                            html.Td(stats["unique_ips"])
                        ]) for path, stats in report["top_server_error_paths"].items()
                    ]),
                ], className="table table-striped") if report["top_server_error_paths"]
                else html.P("No HTTP 5xx responses found.")
            ]), className="mb-4"),

            dbc.Row(dbc.Col([
                html.H4("Anomaly Details"),
                html.Table([
                    html.Thead(html.Tr([
                        html.Th("Type"), html.Th("Severity"), html.Th("Details")
                    ])),
                    html.Tbody([
                        html.Tr([
                            html.Td(item["type"]), html.Td(item["severity"]),
                            html.Td(", ".join(
                                f"{key}: {value}" for key, value in item.items()
                                if key not in {"type", "severity"}
                            ))
                        ]) for item in anomalies
                    ])
                ], className="table table-striped") if anomalies
                else html.P("No anomalies detected.")
            ])),
            dbc.Row(dbc.Col([
                html.H4("Top User Agents"),
                html.Table([
                    html.Thead(html.Tr([html.Th("User agent"), html.Th("Requests"),
                                       html.Th("Errors"), html.Th("4xx"), html.Th("5xx"),
                                       html.Th("401/403"),
                                       html.Th("Error rate"),
                                       html.Th("Unique client IPs"),
                                       html.Th("Response bytes"),
                                       html.Th("Size coverage")])),
                    html.Tbody([
                        html.Tr([html.Td(agent), html.Td(stats["requests"]),
                                 html.Td(stats["errors"]),
                                 html.Td(stats["client_errors"]),
                                 html.Td(stats["server_errors"]),
                                 html.Td(stats["auth_failures"]),
                                 html.Td(f'{stats["error_rate"]:.2%}'),
                                 html.Td(stats["unique_ips"]),
                                 html.Td(format_bytes(stats["response_bytes"])),
                                 html.Td(f'{stats["size_coverage"]:.2%}')])
                        for agent, stats in report["top_user_agent_details"].items()
                    ]),
                ], className="table table-striped")
            ])),
            dbc.Row(dbc.Col([
                html.H4("Top Referrer Hosts"),
                html.Table([
                    html.Thead(html.Tr([html.Th("Host"), html.Th("Requests"),
                                       html.Th("Errors"), html.Th("4xx"), html.Th("5xx"),
                                       html.Th("401/403"),
                                       html.Th("Error rate"),
                                       html.Th("Unique client IPs"),
                                       html.Th("Response bytes"),
                                       html.Th("Size coverage")])),
                    html.Tbody([
                        html.Tr([html.Td(host), html.Td(stats["requests"]),
                                 html.Td(stats["errors"]),
                                 html.Td(stats["client_errors"]),
                                 html.Td(stats["server_errors"]),
                                 html.Td(stats["auth_failures"]),
                                 html.Td(f'{stats["error_rate"]:.2%}'),
                                 html.Td(stats["unique_ips"]),
                                 html.Td(format_bytes(stats["response_bytes"])),
                                 html.Td(f'{stats["size_coverage"]:.2%}')])
                        for host, stats in report["top_referrer_host_details"].items()
                    ]),
                ], className="table table-striped")
            ]))
        ]
        
        return upload_status, analysis_content
        
    except Exception as e:
        error_msg = dbc.Alert(f"Error analyzing file: {str(e)}", color="danger")
        return error_msg, html.Div("Analysis failed. Please check the log file format.", className="text-center text-danger")

if __name__ == '__main__':
    app.run(debug=False, host='127.0.0.1', port=8050)
