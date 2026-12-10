#!/usr/bin/env python3
"""
log-sentinel: Parse Linux auth.log and flag brute-force IPs; export a report (SOC skill).

⚠️ ETHICAL USE NOTICE: This tool is for authorized log analysis only.
Only analyze logs from systems you own or have explicit written permission to monitor.
"""

import re
import argparse
import json
import csv
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Tuple, Optional
import sys


class AuthLogParser:
    """Parse Linux auth.log files for authentication events."""

    # Common auth.log patterns
    PATTERNS = {
        'sshd_failed': re.compile(
            r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
            r'(?P<host>\S+)\s+'
            r'sshd\[\d+\]:\s+'
            r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)'
        ),
        'sshd_accepted': re.compile(
            r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
            r'(?P<host>\S+)\s+'
            r'sshd\[\d+\]:\s+'
            r'Accepted password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)'
        ),
        'sshd_invalid': re.compile(
            r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
            r'(?P<host>\S+)\s+'
            r'sshd\[\d+\]:\s+'
            r'Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)'
        ),
        'su_failed': re.compile(
            r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
            r'(?P<host>\S+)\s+'
            r'su\[\d+\]:\s+'
            r'FAILED su for (?P<user>\S+) by (?P<by_user>\S+)'
        ),
        'sudo_failed': re.compile(
            r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
            r'(?P<host>\S+)\s+'
            r'sudo:\s+'
            r'(?P<user>\S+) : .* ; COMMAND=.* ; USER=.* ; PWD=.* ; '
        ),
    }

    def __init__(self, year: Optional[int] = None):
        self.year = year or datetime.now().year

    def _parse_timestamp(self, ts_str: str) -> datetime:
        """Parse syslog timestamp (e.g., 'Jan 15 10:30:45')."""
        try:
            return datetime.strptime(f"{self.year} {ts_str}", "%Y %b %d %H:%M:%S")
        except ValueError:
            # Handle edge case of year rollover
            try:
                return datetime.strptime(f"{self.year - 1} {ts_str}", "%Y %b %d %H:%M:%S")
            except ValueError:
                return datetime.now()

    def parse_line(self, line: str) -> Optional[Dict]:
        """Parse a single auth.log line."""
        for event_type, pattern in self.PATTERNS.items():
            match = pattern.search(line)
            if match:
                data = match.groupdict()
                data['event_type'] = event_type
                data['timestamp'] = self._parse_timestamp(data['timestamp'])
                data['raw'] = line.strip()
                return data
        return None

    def parse_file(self, filepath: Path) -> List[Dict]:
        """Parse entire auth.log file."""
        events = []
        with open(filepath, 'r', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                parsed = self.parse_line(line)
                if parsed:
                    parsed['line_number'] = line_num
                    events.append(parsed)
        return events


class BruteForceDetector:
    """Detect brute-force attempts from parsed auth events."""

    def __init__(
        self,
        threshold: int = 5,
        window_minutes: int = 10,
        whitelist: Optional[List[str]] = None
    ):
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)
        self.whitelist = set(whitelist or [])

    def detect(self, events: List[Dict]) -> List[Dict]:
        """Detect brute-force patterns."""
        # Group failed attempts by IP
        ip_attempts = defaultdict(list)

        for event in events:
            if event['event_type'] in ('sshd_failed', 'sshd_invalid', 'su_failed'):
                ip = event.get('ip')
                if ip and ip not in self.whitelist:
                    ip_attempts[ip].append(event)

        alerts = []
        for ip, attempts in ip_attempts.items():
            # Sort by timestamp
            attempts.sort(key=lambda x: x['timestamp'])

            # Sliding window detection
            for i, attempt in enumerate(attempts):
                window_start = attempt['timestamp']
                window_end = window_start + self.window

                window_attempts = [
                    a for a in attempts[i:]
                    if window_start <= a['timestamp'] <= window_end
                ]

                if len(window_attempts) >= self.threshold:
                    unique_users = set(a.get('user', '') for a in window_attempts)
                    alert = {
                        'ip': ip,
                        'attempt_count': len(window_attempts),
                        'unique_users_targeted': len(unique_users),
                        'users': list(unique_users),
                        'first_attempt': window_attempts[0]['timestamp'].isoformat(),
                        'last_attempt': window_attempts[-1]['timestamp'].isoformat(),
                        'window_minutes': self.window.total_seconds() / 60,
                        'threshold': self.threshold,
                        'sample_events': [
                            {
                                'timestamp': a['timestamp'].isoformat(),
                                'user': a.get('user'),
                                'event_type': a['event_type']
                            }
                            for a in window_attempts[:5]
                        ]
                    }
                    alerts.append(alert)
                    break  # Only report first window per IP

        return alerts


class ReportGenerator:
    """Generate reports in multiple formats."""

    def __init__(self, parser: AuthLogParser, detector: BruteForceDetector):
        self.parser = parser
        self.detector = detector

    def generate(self, events: List[Dict], alerts: List[Dict]) -> Dict:
        """Generate full report data."""
        # Statistics
        total_events = len(events)
        failed_ssh = sum(1 for e in events if e['event_type'] == 'sshd_failed')
        invalid_users = sum(1 for e in events if e['event_type'] == 'sshd_invalid')
        accepted_ssh = sum(1 for e in events if e['event_type'] == 'sshd_accepted')
        su_failed = sum(1 for e in events if e['event_type'] == 'su_failed')

        # Top attacked users
        user_targets = defaultdict(int)
        for e in events:
            if e['event_type'] in ('sshd_failed', 'sshd_invalid'):
                user_targets[e.get('user', 'unknown')] += 1

        top_users = sorted(user_targets.items(), key=lambda x: x[1], reverse=True)[:10]

        # Top attacking IPs (by total attempts)
        ip_totals = defaultdict(int)
        for e in events:
            if e['event_type'] in ('sshd_failed', 'sshd_invalid', 'su_failed'):
                ip = e.get('ip')
                if ip:
                    ip_totals[ip] += 1

        top_ips = sorted(ip_totals.items(), key=lambda x: x[1], reverse=True)[:10]

        return {
            'generated_at': datetime.now().isoformat(),
            'log_file': str(self.parser.__dict__.get('last_file', 'unknown')),
            'summary': {
                'total_events_parsed': total_events,
                'failed_ssh_attempts': failed_ssh,
                'invalid_user_attempts': invalid_users,
                'accepted_ssh_logins': accepted_ssh,
                'failed_su_attempts': su_failed,
                'brute_force_alerts': len(alerts),
            },
            'top_targeted_users': [
                {'user': u, 'attempts': c} for u, c in top_users
            ],
            'top_attacking_ips': [
                {'ip': ip, 'total_attempts': c} for ip, c in top_ips
            ],
            'brute_force_alerts': alerts,
        }

    def to_json(self, report: Dict, filepath: Path):
        """Export report as JSON."""
        with open(filepath, 'w') as f:
            json.dump(report, f, indent=2, default=str)

    def to_csv(self, report: Dict, filepath: Path):
        """Export alerts as CSV."""
        with open(filepath, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow([
                'IP', 'Attempt Count', 'Unique Users Targeted',
                'Users', 'First Attempt', 'Last Attempt',
                'Window (min)', 'Threshold'
            ])
            for alert in report['brute_force_alerts']:
                writer.writerow([
                    alert['ip'],
                    alert['attempt_count'],
                    alert['unique_users_targeted'],
                    ', '.join(alert['users']),
                    alert['first_attempt'],
                    alert['last_attempt'],
                    alert['window_minutes'],
                    alert['threshold']
                ])

    def to_html(self, report: Dict, filepath: Path):
        """Export report as HTML."""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>log-sentinel Report</title>
    <style>
        body {{ font-family: monospace; margin: 20px; background: #1e1e1e; color: #d4d4d4; }}
        h1 {{ color: #569cd6; }}
        h2 {{ color: #4ec9b0; border-bottom: 1px solid #333; padding-bottom: 5px; }}
        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 20px 0; }}
        .stat {{ background: #2d2d2d; padding: 15px; border-radius: 5px; border-left: 4px solid #569cd6; }}
        .stat-label {{ color: #9cdcfe; font-size: 0.9em; }}
        .stat-value {{ font-size: 1.5em; font-weight: bold; color: #dcdcaa; }}
        table {{ width: 100%; border-collapse: collapse; margin: 15px 0; }}
        th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #333; }}
        th {{ background: #2d2d2d; color: #4ec9b0; }}
        tr:hover {{ background: #2d2d2d; }}
        .alert-high {{ border-left: 4px solid #f44747; }}
        .alert-medium {{ border-left: 4px solid #dcdcaa; }}
        .alert-low {{ border-left: 4px solid #4ec9b0; }}
        .alert {{ background: #2d2d2d; padding: 15px; margin: 10px 0; border-radius: 5px; }}
    </style>
</head>
<body>
    <h1>🛡️ log-sentinel Authentication Log Analysis Report</h1>
    <p>Generated: {report['generated_at']}</p>
    <p>Log file: {report['log_file']}</p>

    <h2>Summary</h2>
    <div class="summary">
        <div class="stat">
            <div class="stat-label">Total Events Parsed</div>
            <div class="stat-value">{report['summary']['total_events_parsed']}</div>
        </div>
        <div class="stat">
            <div class="stat-label">Failed SSH Attempts</div>
            <div class="stat-value">{report['summary']['failed_ssh_attempts']}</div>
        </div>
        <div class="stat">
            <div class="stat-label">Invalid User Attempts</div>
            <div class="stat-value">{report['summary']['invalid_user_attempts']}</div>
        </div>
        <div class="stat">
            <div class="stat-label">Accepted SSH Logins</div>
            <div class="stat-value">{report['summary']['accepted_ssh_logins']}</div>
        </div>
        <div class="stat">
            <div class="stat-label">Failed SU Attempts</div>
            <div class="stat-value">{report['summary']['failed_su_attempts']}</div>
        </div>
        <div class="stat">
            <div class="stat-label">Brute-Force Alerts</div>
            <div class="stat-value" style="color: {'#f44747' if report['summary']['brute_force_alerts'] > 0 else '#4ec9b0'}">{report['summary']['brute_force_alerts']}</div>
        </div>
    </div>

    <h2>Top Targeted Users</h2>
    <table>
        <tr><th>Username</th><th>Attempts</th></tr>
"""
        for user in report['top_targeted_users']:
            html += f"        <tr><td>{user['user']}</td><td>{user['attempts']}</td></tr>\n"

        html += """    </table>

    <h2>Top Attacking IPs</h2>
    <table>
        <tr><th>IP Address</th><th>Total Attempts</th></tr>
"""
        for ip in report['top_attacking_ips']:
            html += f"        <tr><td>{ip['ip']}</td><td>{ip['total_attempts']}</td></tr>\n"

        html += """    </table>

    <h2>Brute-Force Alerts</h2>
"""
        if not report['brute_force_alerts']:
            html += "    <p>No brute-force attacks detected.</p>\n"
        else:
            for alert in report['brute_force_alerts']:
                severity = 'alert-high' if alert['attempt_count'] > 20 else ('alert-medium' if alert['attempt_count'] > 10 else 'alert-low')
                html += f"""    <div class="alert {severity}">
        <h3>🚨 IP: {alert['ip']} — {alert['attempt_count']} attempts in {alert['window_minutes']:.0f} minutes</h3>
        <p><strong>Unique users targeted:</strong> {alert['unique_users_targeted']} ({', '.join(alert['users'])})</p>
        <p><strong>Time window:</strong> {alert['first_attempt']} to {alert['last_attempt']}</p>
        <p><strong>Sample events:</strong></p>
        <table>
            <tr><th>Timestamp</th><th>User</th><th>Event Type</th></tr>
"""
                for evt in alert['sample_events']:
                    html += f"            <tr><td>{evt['timestamp']}</td><td>{evt['user']}</td><td>{evt['event_type']}</td></tr>\n"
                html += """        </table>
    </div>
"""

        html += """
</body>
</html>"""

        with open(filepath, 'w') as f:
            f.write(html)


def main():
    parser = argparse.ArgumentParser(
        description="log-sentinel: Parse auth.log and detect brute-force attempts",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s /var/log/auth.log
  %(prog)s auth.log --threshold 10 --window 5 --output report.html
  %(prog)s auth.log --whitelist 192.168.1.1,10.0.0.1 --format json,csv
        """
    )
    parser.add_argument('logfile', help='Path to auth.log file')
    parser.add_argument('-t', '--threshold', type=int, default=5,
                        help='Minimum attempts to trigger alert (default: 5)')
    parser.add_argument('-w', '--window', type=int, default=10,
                        help='Time window in minutes (default: 10)')
    parser.add_argument('--whitelist', help='Comma-separated IPs to ignore')
    parser.add_argument('-o', '--output', help='Output file (default: stdout)')
    parser.add_argument('-f', '--format', default='html',
                        choices=['json', 'csv', 'html', 'all'],
                        help='Output format (default: html)')
    parser.add_argument('--year', type=int, help='Log year (default: current year)')

    args = parser.parse_args()

    log_path = Path(args.logfile)
    if not log_path.exists():
        print(f"Error: Log file not found: {log_path}", file=sys.stderr)
        sys.exit(1)

    # Initialize components
    auth_parser = AuthLogParser(year=args.year)
    auth_parser.last_file = str(log_path)

    whitelist = [ip.strip() for ip in args.whitelist.split(',')] if args.whitelist else []
    detector = BruteForceDetector(
        threshold=args.threshold,
        window_minutes=args.window,
        whitelist=whitelist
    )

    reporter = ReportGenerator(auth_parser, detector)

    # Parse and analyze
    print(f"[+] Parsing {log_path}...", file=sys.stderr)
    events = auth_parser.parse_file(log_path)
    print(f"[+] Parsed {len(events)} authentication events", file=sys.stderr)

    print("[+] Detecting brute-force patterns...", file=sys.stderr)
    alerts = detector.detect(events)
    print(f"[+] Found {len(alerts)} brute-force alerts", file=sys.stderr)

    print("[+] Generating report...", file=sys.stderr)
    report = reporter.generate(events, alerts)

    # Output
    formats = [args.format] if args.format != 'all' else ['json', 'csv', 'html']

    for fmt in formats:
        if args.output:
            base = Path(args.output).with_suffix('')
            outfile = base.with_suffix(f'.{fmt}')
        else:
            outfile = log_path.with_suffix(f'.report.{fmt}')

        if fmt == 'json':
            reporter.to_json(report, outfile)
        elif fmt == 'csv':
            reporter.to_csv(report, outfile)
        elif fmt == 'html':
            reporter.to_html(report, outfile)

        print(f"[+] Report saved: {outfile}", file=sys.stderr)

    # Print summary to stdout if no output file
    if not args.output:
        print(json.dumps(report['summary'], indent=2))

    # Exit with code based on alerts
    sys.exit(1 if alerts else 0)


if __name__ == '__main__':
    main()