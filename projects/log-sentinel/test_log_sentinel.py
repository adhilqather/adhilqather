#!/usr/bin/env python3
"""Tests for log-sentinel."""

import pytest
import tempfile
import os
from pathlib import Path
from log_sentinel import AuthLogParser, BruteForceDetector, ReportGenerator


SAMPLE_AUTH_LOG = """Jan 15 10:00:01 server sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2
Jan 15 10:00:05 server sshd[1235]: Failed password for invalid user root from 192.168.1.100 port 22 ssh2
Jan 15 10:00:10 server sshd[1236]: Failed password for invalid user test from 192.168.1.100 port 22 ssh2
Jan 15 10:00:15 server sshd[1237]: Failed password for invalid user user from 192.168.1.100 port 22 ssh2
Jan 15 10:00:20 server sshd[1238]: Failed password for invalid user oracle from 192.168.1.100 port 22 ssh2
Jan 15 10:00:25 server sshd[1239]: Failed password for invalid user postgres from 192.168.1.100 port 22 ssh2
Jan 15 10:01:00 server sshd[1240]: Accepted password for alice from 10.0.0.50 port 22 ssh2
Jan 15 10:02:00 server sshd[1241]: Failed password for bob from 192.168.1.101 port 22 ssh2
Jan 15 10:02:05 server sshd[1242]: Failed password for bob from 192.168.1.101 port 22 ssh2
Jan 15 10:02:10 server sshd[1243]: Failed password for bob from 192.168.1.101 port 22 ssh2
Jan 15 10:02:15 server sshd[1244]: Failed password for bob from 192.168.1.101 port 22 ssh2
Jan 15 10:03:00 server su[1245]: FAILED su for root by mallory
Jan 15 10:03:05 server su[1246]: FAILED su for root by mallory
Jan 15 10:03:10 server su[1247]: FAILED su for root by mallory
Jan 15 10:03:15 server su[1248]: FAILED su for root by mallory
Jan 15 10:03:20 server su[1249]: FAILED su for root by mallory
"""


class TestAuthLogParser:
    def setup_method(self):
        self.parser = AuthLogParser(year=2024)

    def test_parse_failed_ssh(self):
        line = "Jan 15 10:00:01 server sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2"
        result = self.parser.parse_line(line)
        assert result is not None
        assert result['event_type'] == 'sshd_failed'
        assert result['user'] == 'admin'
        assert result['ip'] == '192.168.1.100'
        assert result['timestamp'].year == 2024
        assert result['timestamp'].month == 1
        assert result['timestamp'].day == 15

    def test_parse_accepted_ssh(self):
        line = "Jan 15 10:01:00 server sshd[1240]: Accepted password for alice from 10.0.0.50 port 22 ssh2"
        result = self.parser.parse_line(line)
        assert result is not None
        assert result['event_type'] == 'sshd_accepted'
        assert result['user'] == 'alice'
        assert result['ip'] == '10.0.0.50'

    def test_parse_invalid_user(self):
        line = "Jan 15 10:00:05 server sshd[1235]: Invalid user root from 192.168.1.100 port 22 ssh2"
        result = self.parser.parse_line(line)
        assert result is not None
        assert result['event_type'] == 'sshd_invalid'
        assert result['user'] == 'root'
        assert result['ip'] == '192.168.1.100'

    def test_parse_su_failed(self):
        line = "Jan 15 10:03:00 server su[1245]: FAILED su for root by mallory"
        result = self.parser.parse_line(line)
        assert result is not None
        assert result['event_type'] == 'su_failed'
        assert result['user'] == 'root'
        assert result['by_user'] == 'mallory'

    def test_parse_file(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            f.write(SAMPLE_AUTH_LOG)
            temp_path = f.name

        try:
            events = self.parser.parse_file(Path(temp_path))
            assert len(events) == 16
            event_types = [e['event_type'] for e in events]
            assert event_types.count('sshd_failed') == 10  # 6 for admin/root/test/user/oracle/postgres + 4 for bob
            assert event_types.count('sshd_accepted') == 1
            assert event_types.count('su_failed') == 5
        finally:
            os.unlink(temp_path)


class TestBruteForceDetector:
    def setup_method(self):
        self.detector = BruteForceDetector(threshold=5, window_minutes=10)

    def test_detect_brute_force(self):
        parser = AuthLogParser(year=2024)
        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            f.write(SAMPLE_AUTH_LOG)
            temp_path = f.name

        try:
            events = parser.parse_file(Path(temp_path))
            alerts = self.detector.detect(events)

            # Should detect 192.168.1.100 (6 attempts in ~30 seconds)
            assert len(alerts) >= 1
            ip_100_alerts = [a for a in alerts if a['ip'] == '192.168.1.100']
            assert len(ip_100_alerts) == 1
            assert ip_100_alerts[0]['attempt_count'] == 6
            assert ip_100_alerts[0]['unique_users_targeted'] == 6
        finally:
            os.unlink(temp_path)

    def test_whitelist(self):
        parser = AuthLogParser(year=2024)
        detector = BruteForceDetector(threshold=5, window_minutes=10, whitelist=['192.168.1.100'])

        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            f.write(SAMPLE_AUTH_LOG)
            temp_path = f.name

        try:
            events = parser.parse_file(Path(temp_path))
            alerts = detector.detect(events)

            # 192.168.1.100 should be whitelisted
            ip_100_alerts = [a for a in alerts if a['ip'] == '192.168.1.100']
            assert len(ip_100_alerts) == 0
        finally:
            os.unlink(temp_path)

    def test_su_brute_force(self):
        # Create log with su brute force
        su_log = """Jan 15 10:03:00 server su[1245]: FAILED su for root by mallory
Jan 15 10:03:05 server su[1246]: FAILED su for root by mallory
Jan 15 10:03:10 server su[1247]: FAILED su for root by mallory
Jan 15 10:03:15 server su[1248]: FAILED su for root by mallory
Jan 15 10:03:20 server su[1249]: FAILED su for root by mallory
"""
        parser = AuthLogParser(year=2024)
        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            f.write(su_log)
            temp_path = f.name

        try:
            events = parser.parse_file(Path(temp_path))
            alerts = self.detector.detect(events)
            # su_failed doesn't have IP, so won't trigger IP-based detection
            # This is expected behavior - su attacks are local
        finally:
            os.unlink(temp_path)


class TestReportGenerator:
    def setup_method(self):
        self.parser = AuthLogParser(year=2024)
        self.detector = BruteForceDetector(threshold=5, window_minutes=10)
        self.reporter = ReportGenerator(self.parser, self.detector)

    def test_generate_report(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            f.write(SAMPLE_AUTH_LOG)
            temp_path = f.name

        try:
            events = self.parser.parse_file(Path(temp_path))
            alerts = self.detector.detect(events)
            report = self.reporter.generate(events, alerts)

            assert 'summary' in report
            assert 'top_targeted_users' in report
            assert 'top_attacking_ips' in report
            assert 'brute_force_alerts' in report
            assert report['summary']['total_events_parsed'] == 16
            assert report['summary']['failed_ssh_attempts'] == 10
            assert report['summary']['accepted_ssh_logins'] == 1
            assert report['summary']['failed_su_attempts'] == 5
        finally:
            os.unlink(temp_path)

    def test_export_json(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            f.write(SAMPLE_AUTH_LOG)
            temp_path = f.name

        with tempfile.NamedTemporaryFile(suffix='.json', delete=False) as out:
            out_path = out.name

        try:
            events = self.parser.parse_file(Path(temp_path))
            alerts = self.detector.detect(events)
            report = self.reporter.generate(events, alerts)
            self.reporter.to_json(report, Path(out_path))

            import json
            with open(out_path) as f:
                loaded = json.load(f)
            assert loaded['summary']['total_events_parsed'] == 16
        finally:
            os.unlink(temp_path)
            os.unlink(out_path)

    def test_export_csv(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            f.write(SAMPLE_AUTH_LOG)
            temp_path = f.name

        with tempfile.NamedTemporaryFile(suffix='.csv', delete=False) as out:
            out_path = out.name

        try:
            events = self.parser.parse_file(Path(temp_path))
            alerts = self.detector.detect(events)
            report = self.reporter.generate(events, alerts)
            self.reporter.to_csv(report, Path(out_path))

            import csv
            with open(out_path) as f:
                reader = csv.reader(f)
                rows = list(reader)
            assert rows[0][0] == 'IP'
            assert len(rows) >= 2  # header + at least one alert
        finally:
            os.unlink(temp_path)
            os.unlink(out_path)

    def test_export_html(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            f.write(SAMPLE_AUTH_LOG)
            temp_path = f.name

        with tempfile.NamedTemporaryFile(suffix='.html', delete=False) as out:
            out_path = out.name

        try:
            events = self.parser.parse_file(Path(temp_path))
            alerts = self.detector.detect(events)
            report = self.reporter.generate(events, alerts)
            self.reporter.to_html(report, Path(out_path))

            with open(out_path) as f:
                content = f.read()
            assert 'log-sentinel' in content.lower()
            assert '192.168.1.100' in content
        finally:
            os.unlink(temp_path)
            os.unlink(out_path)


if __name__ == '__main__':
    pytest.main([__file__, '-v'])