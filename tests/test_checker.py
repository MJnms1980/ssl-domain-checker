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
        for days, status in [(8, 'Gültig'), (7, 'Bald am Ablaufen (≤ 7 Tage)'), (3, 'Kritisch (≤ 3 Tage)'), (0, 'Ungültig'), (-2, 'Ungültig')]:
            with self.subTest(days=days):
                self.assertEqual(checker.classify(start, now + timedelta(days=days), now)[0], status)
        self.assertEqual(checker.classify(now + timedelta(days=1), now + timedelta(days=10), now)[0], 'Ungültig')
        self.assertEqual(checker.classify(start, now + timedelta(days=10), now, False)[0], 'Ungültig')
        self.assertIn('Abgelaufen seit 2 Tage', checker.classify(start, now - timedelta(days=2), now)[1])

    def test_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'nested' / 'domains.json'
            self.assertEqual(checker.load_domains(path), [])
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
            self.assertEqual(result['status'], 'Ungültig')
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
            self.assertEqual(result['status'], 'Ungültig')
            self.assertNotEqual(result['expires'], '—')
        for der in (b'', b'\x30\x82\xff', b'\x30\x08abc', b'\x01\x00'):
            with self.subTest(der=der), self.assertRaises((ValueError, IndexError)):
                checker.certificate_dates(der)
