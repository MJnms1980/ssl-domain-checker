import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import ssl
import ssl_domain_checker as checker


class CheckerTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(checker.normalize_domain('https://BÜCHER.de/test'), 'xn--bcher-kva.de')
        self.assertEqual(checker.normalize_domain('EXAMPLE.org:8443'), 'example.org:8443')
        self.assertEqual(checker.normalize_domain('[::1]:8443'), '[::1]:8443')
        for value in ('http://example.org', 'bad_host.de', 'https://user:pass@example.org', '-bad.de', 'example.org:99999'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                checker.normalize_domain(value)

    def test_boundaries(self):
        now = datetime(2026, 12, 2, tzinfo=timezone.utc)
        start = now - timedelta(days=30)
        for days, status in [(31, 'Gültig'), (30, 'Gültig (≤ 30 Tage)'), (8, 'Gültig (≤ 30 Tage)'), (7, 'Bald am Ablaufen (≤ 7 Tage)'), (3, 'Kritisch (≤ 3 Tage)'), (0, 'Ungültig'), (-2, 'Ungültig')]:
            with self.subTest(days=days):
                self.assertEqual(checker.classify(start, now + timedelta(days=days), now)[0], status)
        self.assertEqual(checker.classify(now + timedelta(days=1), now + timedelta(days=10), now)[0], 'Ungültig')
        self.assertEqual(checker.classify(start, now + timedelta(days=10), now, False)[0], 'Prüfung fehlgeschlagen')
        self.assertIn('Abgelaufen seit 2 Tage', checker.classify(start, now - timedelta(days=2), now)[1])

    def test_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'domains.json'
            self.assertEqual(checker.load_domains(path), [])
            self.assertEqual(json.loads(path.read_text(encoding='utf-8')), [])
            checker.save_domains(path, ['EXAMPLE.org', 'example.org', 'bücher.de'])
            self.assertEqual(checker.load_domains(path), ['example.org', 'xn--bcher-kva.de'])
            path.write_text('{}')
            with self.assertRaises(ValueError):
                checker.load_domains(path)

    def test_network_failure(self):
        with patch.object(checker.socket, 'create_connection', side_effect=OSError('offline')):
            self.assertEqual(checker.check_domain('example.org')['status'], 'Nicht prüfbar')

    def test_failed_validation_without_readable_certificate(self):
        error = ssl.SSLCertVerificationError(1, 'invalid')
        error.verify_message = 'self signed certificate'
        with patch.object(checker.socket, 'create_connection', side_effect=[error, OSError('offline')]):
            result = checker.check_domain('example.org')
            self.assertEqual(result['status'], 'Prüfung fehlgeschlagen')
            self.assertIn('self signed', result['details'])


if __name__ == '__main__':
    unittest.main()

class CertificateTests(unittest.TestCase):
    def test_der_dates_and_handshake_results(self):
        import socket
        from unittest.mock import MagicMock
        pem = (Path(__file__).parent / 'fixtures' / 'certificate.pem').read_text()
        der = ssl.PEM_cert_to_DER_cert(pem)
        start, end = checker.certificate_dates(der)
        self.assertEqual(end - start, timedelta(days=10))
        self.assertEqual(start.tzinfo, timezone.utc)
        connection = MagicMock()
        connection.__enter__.return_value.getpeercert.return_value = der
        context = MagicMock()
        context.wrap_socket.return_value = connection
        raw = MagicMock()
        with patch.object(checker.socket, 'create_connection', return_value=raw), patch.object(checker.ssl, 'create_default_context', return_value=context):
            result = checker.check_domain('example.org')
            self.assertNotEqual(result['expires'], '—')
            self.assertIn('erfolgreich', result['details'])
        error = ssl.SSLCertVerificationError(1, 'invalid')
        error.verify_message = 'self signed certificate'
        with patch.object(checker.socket, 'create_connection', side_effect=[error, raw]), patch.object(checker.ssl, 'SSLContext', return_value=context), patch.object(checker.ssl, 'create_default_context', return_value=context):
            result = checker.check_domain('example.org')
            self.assertEqual(result['status'], 'Prüfung fehlgeschlagen')
            self.assertNotEqual(result['expires'], '—')
        for der in (b'', b'\x30\x82\xff', b'\x30\x08abc', b'\x01\x00'):
            with self.subTest(der=der), self.assertRaises((ValueError, IndexError)):
                checker.certificate_dates(der)


class TrustAndColorTests(unittest.TestCase):
    def test_additional_trust_stores_keep_validation_enabled(self):
        from unittest.mock import MagicMock
        context = MagicMock()
        with patch.object(checker.ssl, 'create_default_context', return_value=context), patch.object(checker.certifi, 'where', return_value='bundle.pem'), patch.object(checker.sys, 'platform', 'darwin'), patch.object(checker.Path, 'is_file', return_value=True):
            self.assertIs(checker.verification_context(), context)
        self.assertEqual(context.load_verify_locations.call_args_list, [unittest.mock.call(cafile='bundle.pem'), unittest.mock.call(cafile='/etc/ssl/cert.pem')])

    def test_row_colors(self):
        for status, tag in [('Gültig', 'valid'), ('Bald am Ablaufen (≤ 7 Tage)', 'warning'), ('Kritisch (≤ 3 Tage)', 'critical'), ('Gültig (≤ 30 Tage)', 'soon'), ('Ungültig', 'invalid'), ('Prüfung fehlgeschlagen', 'error'), ('Nicht prüfbar', 'error')]:
            with self.subTest(status=status):
                self.assertEqual(checker.row_tag(status), tag)


class TableTests(unittest.TestCase):
    def test_export_preserves_visible_order(self):
        import csv
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'export.csv'
            rows = [('z.de', 'Gültig', 'Noch 40 Tage', '01.02.2027', 'heute'), ('a.de', 'Ungültig', 'Abgelaufen', '01.01.2026', 'heute')]
            checker.export_csv(path, rows)
            with path.open(encoding='utf-8-sig', newline='') as source:
                exported = list(csv.reader(source, delimiter=';'))
            self.assertEqual(exported[1:], [list(row) for row in rows])

    def test_sort_uses_dates_and_keeps_unknown_last(self):
        from unittest.mock import MagicMock
        app = checker.App.__new__(checker.App)
        app.table = MagicMock()
        app.table.get_children.return_value = ['unknown.de', 'z.de', 'a.de']
        app.results = {'z.de': {'expires_ts': 100}, 'a.de': {'expires_ts': 200}}
        app.sort_column, app.sort_reverse = None, False
        app.sort_table('expires')
        self.assertEqual([call.args[0] for call in app.table.move.call_args_list], ['z.de', 'a.de', 'unknown.de'])
        app.table.move.reset_mock()
        app.sort_table('expires')
        self.assertEqual([call.args[0] for call in app.table.move.call_args_list], ['a.de', 'z.de', 'unknown.de'])

    def test_click_toggles_selection(self):
        from unittest.mock import MagicMock
        app = checker.App.__new__(checker.App)
        app.table = MagicMock()
        app.table.identify_region.return_value = 'cell'
        app.table.identify_row.return_value = 'a.de'
        app.show_details = MagicMock()
        event = MagicMock(x=10, y=20)
        for _ in range(2):
            self.assertEqual(app.toggle_selection(event), 'break')
        self.assertEqual(app.table.selection_toggle.call_count, 2)


class PortableStorageTests(unittest.TestCase):
    def test_path_uses_working_directory(self):
        with patch.object(checker.Path, 'cwd', return_value=Path('/customer-folder')):
            self.assertEqual(checker.data_path(), Path('/customer-folder/domains.json'))

    def test_frozen_windows_keeps_list_beside_executable(self):
        target = Path.cwd() / 'Kunden Ordner'
        with patch.object(checker.sys, 'frozen', True, create=True), patch.object(checker.sys, 'platform', 'win32'), patch.object(checker.sys, 'executable', str(target / 'SSL Domain Checker.exe')):
            self.assertEqual(checker.data_path(), target / 'domains.json')

    def test_frozen_mac_keeps_list_beside_app_bundle(self):
        target = Path.cwd() / 'Kunden Ordner'
        executable = target / 'SSL Domain Checker.app' / 'Contents' / 'MacOS' / 'SSL Domain Checker'
        with patch.object(checker.sys, 'frozen', True, create=True), patch.object(checker.sys, 'platform', 'darwin'), patch.object(checker.sys, 'executable', str(executable)):
            self.assertEqual(checker.data_path(), target / 'domains.json')

    def test_existing_list_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'domains.json'
            path.write_text('["customer.example"]', encoding='utf-8')
            self.assertEqual(checker.load_domains(path), ['customer.example'])
            self.assertEqual(path.read_text(encoding='utf-8'), '["customer.example"]')

    def test_creation_error_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(OSError):
                checker.load_domains(Path(directory) / 'missing-folder' / 'domains.json')
