import tempfile
import unittest
from pathlib import Path

from app import app, DB
from src.database import init_db

class BackendAPISmokeTests(unittest.TestCase):
    def setUp(self):
        app.config['TESTING'] = True
        self.tempdir = tempfile.TemporaryDirectory()
        self.db = Path(self.tempdir.name) / 'test.db'
        init_db(self.db)
        self.app_module = __import__('app')
        self.original_api_key = self.app_module.api_key
        self.app_module.api_key = ''
        self.app_module.DB = self.db
        self.client = app.test_client()

    def tearDown(self):
        self.app_module.DB = DB
        self.app_module.api_key = self.original_api_key
        self.tempdir.cleanup()

    def test_health_reports_models(self):
        response = self.client.get('/api/health')
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertTrue(body['message_model_trained'])
        self.assertTrue(body['url_model_trained'])
        self.assertTrue(body['phone_anomaly_model_trained'])
        self.assertTrue(body['risk_meta_model_trained'])

    def test_message_url_phone_endpoints(self):
        cases = [
            ('/api/analyze/message', {'message': 'Your bank account is blocked. Send OTP now.'}),
            ('/api/analyze/url', {'url': 'http://secure-bank-login-account.site/login/verify'}),
            ('/api/analyze/phone', {'phone': '9999999999'}),
        ]
        for path, payload in cases:
            with self.subTest(path=path):
                response = self.client.post(path, json=payload)
                self.assertEqual(response.status_code, 200)
                self.assertIn('risk_score', response.get_json())
                self.assertIn('record_id', response.get_json())

    def test_combined_endpoint(self):
        response = self.client.post('/api/analyze/all', json={
            'message': 'Your bank account is blocked. Send OTP now.',
            'url': 'http://secure-bank-login-account.site/login/verify',
            'phone': '9999999999',
        })
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertIn(body['risk_level'], ['Low', 'Medium', 'High'])
        self.assertEqual(set(body['signals_analyzed']), {'message', 'url', 'phone'})

if __name__ == '__main__':
    unittest.main()
