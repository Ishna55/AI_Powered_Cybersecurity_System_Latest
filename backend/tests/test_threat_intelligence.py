import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import app
from src.database import init_db
from src.threat_intelligence_service import ThreatIntelligenceService


class ThreatIntelligenceServiceTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db = Path(self.tempdir.name) / 'threat-intelligence.db'
        init_db(self.db)

    def tearDown(self):
        self.tempdir.cleanup()

    def test_missing_api_keys_are_explicitly_unconfigured(self):
        service = ThreatIntelligenceService(
            self.db,
            provider_overrides={
                'google': '',
                'virustotal': '',
                'abuseipdb': '',
            },
        )
        result = service.check('ip', '8.8.8.8')
        self.assertEqual(result['verdict'], 'unknown')
        self.assertIsNone(result['risk_score'])
        self.assertTrue(all(
            item['status'] in ('unconfigured', 'unavailable')
            for item in result['providers']
        ))

    def test_malicious_indicator_is_mapped_to_malicious_verdict(self):
        service = ThreatIntelligenceService(
            self.db,
            provider_overrides={'virustotal': '', 'abuseipdb': 'test-key'},
        )
        with patch.object(service, '_abuseipdb', return_value={
            'verdict': 'malicious',
            'confidence': 91.0,
            'status': 'available',
            'details': {'abuse_confidence_score': 91},
        }), patch.object(service, '_virustotal', return_value={
            'verdict': 'unknown',
            'confidence': None,
            'status': 'unavailable',
            'details': {},
        }):
            result = service.check('ip', '8.8.8.8')
        self.assertEqual(result['verdict'], 'malicious')
        self.assertGreaterEqual(result['risk_score'], 70)

    def test_conflicting_provider_results_are_reported(self):
        service = ThreatIntelligenceService(
            self.db,
            provider_overrides={'virustotal': 'test-key', 'abuseipdb': 'test-key'},
        )
        with patch.object(service, '_abuseipdb', return_value={
            'verdict': 'malicious',
            'confidence': 90.0,
            'status': 'available',
            'details': {},
        }), patch.object(service, '_virustotal', return_value={
            'verdict': 'clean',
            'confidence': 80.0,
            'status': 'available',
            'details': {},
        }):
            result = service.check('ip', '8.8.8.8')
        self.assertTrue(result['conflicting'])
        self.assertEqual(result['verdict'], 'suspicious')

    def test_provider_timeout_is_unavailable_not_safe(self):
        service = ThreatIntelligenceService(
            self.db,
            provider_overrides={'virustotal': '', 'abuseipdb': 'test-key'},
        )
        with patch.object(service, '_abuseipdb', side_effect=TimeoutError('timed out')):
            result = service.check('ip', '8.8.8.8')
        self.assertEqual(result['verdict'], 'unknown')
        self.assertIsNone(result['risk_score'])
        self.assertIn('unavailable', ' '.join(
            item['status'] for item in result['providers']
        ))

    def test_cache_hit_returns_saved_result(self):
        service = ThreatIntelligenceService(
            self.db,
            provider_overrides={'virustotal': 'test-key', 'abuseipdb': 'test-key'},
        )
        with patch.object(service, '_abuseipdb', return_value={
            'verdict': 'clean',
            'confidence': 75.0,
            'status': 'available',
            'details': {},
        }) as abuseipdb, patch.object(service, '_virustotal', return_value={
            'verdict': 'clean',
            'confidence': 70.0,
            'status': 'available',
            'details': {},
        }) as virustotal:
            first = service.check('ip', '8.8.8.8')
            second = service.check('ip', '8.8.8.8')
        self.assertEqual(first['verdict'], 'clean')
        self.assertEqual(second['verdict'], 'clean')
        self.assertTrue(any(item['cached'] for item in second['providers']))
        abuseipdb.assert_called_once()
        virustotal.assert_called_once()

    def test_invalid_url_domain_and_ip_are_rejected(self):
        service = ThreatIntelligenceService(self.db)
        with self.assertRaises(ValueError):
            service.normalize_url('ftp://example.com/file')
        with self.assertRaises(ValueError):
            service.normalize_domain('bad domain')
        with self.assertRaises(ValueError):
            service.normalize_ip('127.0.0.1')

    def test_status_and_check_endpoints_require_api_key_when_configured(self):
        module = __import__('app')
        old_key = module.api_key
        module.api_key = 'test-key'
        try:
            client = app.test_client()
            status = client.get('/api/threat-intelligence/status')
            check = client.post(
                '/api/threat-intelligence/check-ip',
                json={'ip': '8.8.8.8'},
            )
            self.assertEqual(status.status_code, 401)
            self.assertEqual(check.status_code, 401)

            headers = {'X-Sentinel-Key': 'test-key'}
            status = client.get('/api/threat-intelligence/status', headers=headers)
            check = client.post(
                '/api/threat-intelligence/check-ip',
                json={'ip': '127.0.0.1'},
                headers=headers,
            )
            self.assertEqual(status.status_code, 200)
            self.assertEqual(check.status_code, 400)
        finally:
            module.api_key = old_key

    def test_status_endpoint_lists_provider_configuration_without_credentials(self):
        module = __import__('app')
        old_key = module.api_key
        module.api_key = ''
        try:
            response = app.test_client().get('/api/threat-intelligence/status')
            self.assertEqual(response.status_code, 200)
            body = response.get_json()
            self.assertIn('providers', body)
            self.assertIn('cache_ttl_seconds', body)
            serialized = str(body)
            self.assertNotIn('GOOGLE_SAFE_BROWSING_API_KEY', serialized)
        finally:
            module.api_key = old_key


if __name__ == '__main__':
    unittest.main()
