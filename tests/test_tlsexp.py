import csv
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import tlsexp

NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)


class ParseHostLineTest(unittest.TestCase):
    def test_plain_host(self):
        entry = tlsexp.parse_host_line('mail.internal.test')
        self.assertEqual(entry.host, 'mail.internal.test')
        self.assertEqual(entry.port, 443)
        self.assertEqual(entry.label, '')

    def test_host_and_port(self):
        entry = tlsexp.parse_host_line('api.internal.test:8443')
        self.assertEqual(entry.host, 'api.internal.test')
        self.assertEqual(entry.port, 8443)

    def test_label_prefix(self):
        entry = tlsexp.parse_host_line('status=status.internal.test')
        self.assertEqual(entry.label, 'status')
        self.assertEqual(entry.display, 'status')

    def test_comment_returns_none(self):
        self.assertIsNone(tlsexp.parse_host_line('# ignored'))

    def test_bad_port_raises(self):
        with self.assertRaises(ValueError):
            tlsexp.parse_host_line('mail.internal.test:99999')


class LoadHostsTest(unittest.TestCase):
    def test_skips_comments_and_blanks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'hosts.txt'
            path.write_text('# comment\n\napi.internal.test:8443\n', encoding='utf-8')
            entries = tlsexp.load_hosts(path)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].port, 8443)

    def test_empty_file_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'hosts.txt'
            path.write_text('# only comments\n', encoding='utf-8')
            with self.assertRaises(ValueError):
                tlsexp.load_hosts(path)


class EvaluateTest(unittest.TestCase):
    def test_ok_when_above_threshold(self):
        entry = tlsexp.HostEntry('mail.internal.test')
        expires = datetime(2030, 2, 1, tzinfo=timezone.utc)
        result = tlsexp.evaluate(entry, expires, 21, NOW)
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.days_left, 31)

    def test_warn_below_threshold(self):
        entry = tlsexp.HostEntry('mail.internal.test')
        expires = datetime(2030, 1, 10, tzinfo=timezone.utc)
        result = tlsexp.evaluate(entry, expires, 21, NOW)
        self.assertEqual(result.status, 'warn')
        self.assertEqual(result.days_left, 9)

    def test_expired_certificate(self):
        entry = tlsexp.HostEntry('mail.internal.test')
        expires = datetime(2029, 12, 31, tzinfo=timezone.utc)
        result = tlsexp.evaluate(entry, expires, 21, NOW)
        self.assertEqual(result.status, 'expired')


class FormatTest(unittest.TestCase):
    def test_json_output(self):
        entry = tlsexp.HostEntry('mail.internal.test')
        expires = datetime(2030, 1, 10, tzinfo=timezone.utc)
        result = tlsexp.evaluate(entry, expires, 21, NOW)
        payload = json.loads(tlsexp.format_json([result]))
        self.assertEqual(payload[0]['status'], 'warn')

    def test_table_has_headers(self):
        entry = tlsexp.HostEntry('mail.internal.test')
        expires = datetime(2030, 1, 10, tzinfo=timezone.utc)
        result = tlsexp.evaluate(entry, expires, 21, NOW)
        table = tlsexp.format_table([result])
        self.assertIn('HOST', table)
        self.assertIn('mail.internal.test:443', table)

    def test_csv_output(self):
        entry = tlsexp.HostEntry('mail.internal.test')
        expires = datetime(2030, 1, 10, tzinfo=timezone.utc)
        result = tlsexp.evaluate(entry, expires, 21, NOW)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'report.csv'
            tlsexp.write_csv(path, [result])
            with path.open(encoding='utf-8', newline='') as handle:
                rows = list(csv.reader(handle))
        self.assertEqual(rows[0][0], 'host')
        self.assertEqual(rows[1][3], 'warn')


class MainTest(unittest.TestCase):
    def test_main_returns_one_for_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'hosts.txt'
            path.write_text('mail.internal.test\n', encoding='utf-8')
            entry = tlsexp.HostEntry('mail.internal.test')
            expires = datetime(2030, 1, 10, tzinfo=timezone.utc)
            result = tlsexp.evaluate(entry, expires, 21, NOW)
            with mock.patch.object(tlsexp, 'check_host', return_value=result):
                code = tlsexp.main([str(path), '--quiet'])
        self.assertEqual(code, 1)

    def test_main_bad_file_returns_two(self):
        code = tlsexp.main(['/no/such/hosts.txt', '--quiet'])
        self.assertEqual(code, 2)
