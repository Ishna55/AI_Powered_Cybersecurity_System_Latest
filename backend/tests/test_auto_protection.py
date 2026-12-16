import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import app, DB
from src.database import (
    get_auto_protection_simulator_last_seen,
    init_db,
    list_auto_protection_events,
    set_protection_status,
)
from src.threat_notification_service import ThreatNotificationService
from src.unified_threat_manager import UnifiedThreatManager


class AutoProtectionAPITests(unittest.TestCase):
    def setUp(self):
        app.config['TESTING'] = True
        self.tempdir = tempfile.TemporaryDirectory()
        self.db = Path(self.tempdir.name) / 'auto-protection.db'
        init_db(self.db)
        self.module = __import__('app')
        self.old_values = {
            'DB': self.module.DB,
            'api_key': self.module.api_key,
            'notification_service': self.module.threat_notification_service,
            'threat_manager': self.module.unified_threat_manager,
            'event_limit': self.module.AUTO_PROTECTION_EVENT_LIMIT,
        }
        self.module.DB = self.db
        self.module.api_key = ''
        self.module.threat_notification_service = ThreatNotificationService(self.db)
        self.module.unified_threat_manager = UnifiedThreatManager(
            self.db, self.module.threat_notification_service
        )
        self.module.AUTO_PROTECTION_EVENT_LIMIT = 30
        with self.module._auto_protection_request_lock:
            self.module._auto_protection_request_times.clear()
        with self.module._url_request_lock:
            self.module._url_request_times.clear()
        self.client = app.test_client()

    def tearDown(self):
        self.module.DB = self.old_values['DB']
        self.module.api_key = self.old_values['api_key']
        self.module.threat_notification_service = self.old_values['notification_service']
        self.module.unified_threat_manager = self.old_values['threat_manager']
        self.module.AUTO_PROTECTION_EVENT_LIMIT = self.old_values['event_limit']
        self.tempdir.cleanup()

    @staticmethod
    def event(scenario, event_type, payload):
        return {
            'source': 'Attacker Simulator',
            'scenario': scenario,
            'event_type': event_type,
            'payload': payload,
            'simulation': True,
        }

    def enable_protection(self, **features):
        set_protection_status(self.db, True, features)

    def test_all_scenarios_use_existing_detectors_and_are_persisted(self):
        self.enable_protection()
        cases = [
            ('suspicious_sms', 'sms', {
                'message': 'Your test account is locked. Verify with a one-time code.'
            }, 201),
            ('phishing_url', 'url', {
                'url': 'https://example.invalid/suspicious-login'
            }, 201),
            ('suspicious_call_pattern', 'call', {
                'phone': '+15555550199'
            }, 201),
            ('repeated_request', 'sms', {
                'message': 'Harmless local health-check status request.'
            }, 201),
            ('multiple_threat_events', 'multiple', {
                'message': 'Synthetic local test message.',
                'url': 'https://example.invalid/account-check',
                'phone': '+15555550199',
            }, 201),
            ('unknown_activity', 'unknown', {
                'activity': 'local_test_activity_without_detector'
            }, 503),
        ]
        for scenario, event_type, payload, expected_status in cases:
            with self.subTest(scenario=scenario):
                response = self.client.post(
                    '/api/auto-protection/event',
                    json=self.event(scenario, event_type, payload),
                )
                self.assertEqual(response.status_code, expected_status)
                result = response.get_json()
                self.assertTrue(result['event_id'])
                self.assertEqual(result['scenario'], scenario)
                if scenario == 'unknown_activity':
                    self.assertIsNone(result['risk_score'])
                    self.assertEqual(result['threat_level'], 'Unknown')
                    self.assertEqual(result['risk_category'], 'UNKNOWN')
                    self.assertEqual(result['processing_status'], 'unknown')
                else:
                    self.assertIsInstance(result['risk_score'], (int, float))
                    self.assertGreaterEqual(result['risk_score'], 0)
                    self.assertLessEqual(result['risk_score'], 100)
                    self.assertIn(result['threat_level'], ['Low', 'Medium', 'High', 'Critical'])
                    self.assertTrue(result['recommended_action'])

        history = self.client.get('/api/auto-protection/history?limit=100').get_json()
        live = self.client.get('/api/auto-protection/events').get_json()
        self.assertEqual(history['total'], len(cases))
        self.assertEqual(len(history['items']), len(cases))
        self.assertEqual(live['total'], len(cases))
        self.assertTrue(all(item['processing_status'] for item in history['items']))

    def test_suspicious_message_can_produce_a_medium_risk_score(self):
        self.enable_protection()
        response = self.client.post(
            '/api/auto-protection/event',
            json=self.event(
                'suspicious_sms',
                'sms',
                {'message': 'Your test account is locked. Verify with a one-time code to restore access.'},
            ),
        )

        self.assertEqual(response.status_code, 201)
        result = response.get_json()
        self.assertEqual(result['risk_score'], 65)
        self.assertEqual(result['threat_level'], 'Medium')

    def test_disabled_protection_and_disabled_feature_reject_events(self):
        payload = self.event(
            'suspicious_sms', 'sms', {'message': 'Synthetic test message.'}
        )
        disabled = self.client.post('/api/auto-protection/event', json=payload)
        self.assertEqual(disabled.status_code, 409)
        self.enable_protection(sms=False)
        feature_disabled = self.client.post('/api/auto-protection/event', json=payload)
        self.assertEqual(feature_disabled.status_code, 409)
        self.assertEqual(list_auto_protection_events(self.db)[1], 0)

    def test_invalid_json_missing_fields_and_mismatched_scenario_are_rejected(self):
        self.enable_protection()
        malformed = self.client.post(
            '/api/auto-protection/event',
            data='not json',
            content_type='application/json',
        )
        missing = self.client.post(
            '/api/auto-protection/event',
            json={'source': 'Attacker Simulator'},
        )
        mismatch = self.client.post(
            '/api/auto-protection/event',
            json=self.event(
                'phishing_url', 'sms', {'url': 'https://example.invalid/login'}
            ),
        )
        malformed_scenario = self.client.post(
            '/api/auto-protection/event',
            json=self.event([], 'sms', {'message': 'Synthetic test message.'}),
        )
        self.assertEqual(malformed.status_code, 400)
        self.assertEqual(missing.status_code, 400)
        self.assertEqual(mismatch.status_code, 400)
        self.assertEqual(malformed_scenario.status_code, 400)
        self.assertEqual(list_auto_protection_events(self.db)[1], 0)

    def test_configured_authentication_and_loopback_are_required(self):
        self.enable_protection()
        self.module.api_key = 'test-secret'
        for path, method in (
            ('/api/auto-protection/status', 'get'),
            ('/api/auto-protection/history', 'get'),
            ('/api/auto-protection/events', 'get'),
            ('/api/auto-protection/toggle', 'post'),
            ('/api/auto-protection/event', 'post'),
        ):
            with self.subTest(path=path):
                response = getattr(self.client, method)(path)
                self.assertEqual(response.status_code, 401)

        body = self.event(
            'suspicious_sms', 'sms', {'message': 'Synthetic test message.'}
        )
        remote_client = app.test_client()
        remote = remote_client.post(
            '/api/auto-protection/event',
            json=body,
            headers={'X-Sentinel-Key': 'test-secret'},
            environ_base={'REMOTE_ADDR': '192.0.2.10'},
        )
        self.assertEqual(remote.status_code, 403)

    def test_status_toggle_heartbeat_and_event_rate_limit(self):
        self.module.api_key = 'test-secret'
        headers = {'X-Sentinel-Key': 'test-secret'}
        toggled = self.client.post(
            '/api/auto-protection/toggle',
            json={'enabled': True, 'features': {'sms': True}},
            headers=headers,
        )
        self.assertEqual(toggled.status_code, 200)
        self.assertTrue(toggled.get_json()['enabled'])
        heartbeat = self.client.get(
            '/api/auto-protection/status?role=simulator', headers=headers
        )
        self.assertEqual(heartbeat.status_code, 200)
        self.assertTrue(heartbeat.get_json()['simulator_connected'])
        self.assertIsNotNone(get_auto_protection_simulator_last_seen(self.db))

        self.module.AUTO_PROTECTION_EVENT_LIMIT = 1
        body = self.event(
            'repeated_request', 'sms',
            {'message': 'Harmless local health-check status request.'},
        )
        self.assertEqual(self.client.post(
            '/api/auto-protection/event', json=body, headers=headers
        ).status_code, 201)
        limited = self.client.post(
            '/api/auto-protection/event', json=body, headers=headers
        )
        self.assertEqual(limited.status_code, 429)

    def test_simulation_content_is_saved_to_auto_detection_history(self):
        self.enable_protection()
        private_text = 'Synthetic unique text that must not be persisted 12345.'
        response = self.client.post(
            '/api/auto-protection/event',
            json=self.event('suspicious_sms', 'sms', {'message': private_text}),
        )
        self.assertEqual(response.status_code, 201)
        connection = sqlite3.connect(self.db)
        try:
            stored = connection.execute(
                'SELECT input_preview, result_json FROM threat_events'
            ).fetchone()
            auto_history = connection.execute(
                'SELECT analysis, classification, event_details_json '
                'FROM auto_protection_events'
            ).fetchone()
        finally:
            connection.close()
        self.assertNotIn(private_text, str(stored))
        self.assertNotIn(private_text, str(auto_history[:2]))
        self.assertEqual(
            json.loads(auto_history[2]),
            {'message': private_text},
        )
        self.assertIn('content not retained', stored[0])
        live_event = self.client.get(
            '/api/auto-protection/events'
        ).get_json()['items'][0]
        history_event = self.client.get(
            '/api/auto-protection/history'
        ).get_json()['items'][0]
        self.assertEqual(live_event['details'], {'message': private_text})
        self.assertEqual(history_event['details'], {'message': private_text})

    def test_phone_and_full_url_are_saved_in_auto_detection_history(self):
        self.enable_protection()
        phone = '+1 (555) 555-0199'
        url = 'https://example.invalid/account-check?token=sample-value'
        call_response = self.client.post(
            '/api/auto-protection/event',
            json=self.event(
                'suspicious_call_pattern', 'call', {'phone': phone}
            ),
        )
        url_response = self.client.post(
            '/api/auto-protection/event',
            json=self.event('phishing_url', 'url', {'url': url}),
        )
        self.assertEqual(call_response.status_code, 201)
        self.assertEqual(url_response.status_code, 201)

        history = self.client.get(
            '/api/auto-protection/history?limit=10'
        ).get_json()['items']
        details_by_id = {item['event_uuid']: item['details'] for item in history}
        self.assertEqual(
            details_by_id[call_response.get_json()['event_id']],
            {'phone': phone},
        )
        self.assertEqual(
            details_by_id[url_response.get_json()['event_id']],
            {'url': url},
        )

        connection = sqlite3.connect(self.db)
        try:
            threat_history = connection.execute(
                'SELECT input_preview, result_json FROM threat_events'
            ).fetchall()
        finally:
            connection.close()
        self.assertNotIn(phone, str(threat_history))
        self.assertNotIn(url, str(threat_history))

    def test_existing_auto_detection_history_schema_gets_details_column(self):
        legacy_db = Path(self.tempdir.name) / 'legacy-auto-protection.db'
        connection = sqlite3.connect(legacy_db)
        try:
            connection.execute('''CREATE TABLE auto_protection_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_uuid TEXT NOT NULL UNIQUE,
                scenario TEXT NOT NULL,
                event_type TEXT NOT NULL,
                source TEXT NOT NULL,
                received_at TEXT NOT NULL,
                risk_score REAL,
                threat_level TEXT NOT NULL,
                classification TEXT NOT NULL,
                analysis TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                processing_status TEXT NOT NULL
            )''')
            connection.commit()
        finally:
            connection.close()

        init_db(legacy_db)

        connection = sqlite3.connect(legacy_db)
        try:
            columns = {
                row[1] for row in connection.execute(
                    'PRAGMA table_info(auto_protection_events)'
                )
            }
        finally:
            connection.close()
        self.assertIn('event_details_json', columns)

    def test_defender_and_simulator_pages_are_served_by_the_same_flask_app(self):
        pages = {
            '/': b'Sentinel AI',
            '/auto-protection': b'Auto Detection',
            '/attacker': b'Attacker Simulator',
            '/auto-protection.js': b'/api/auto-protection/events',
            '/attacker.js': b'/api/auto-protection/event',
            '/auto-protection.css': b'.auto-event-card',
            '/attacker.css': b'.scenario-grid',
        }
        for path, expected in pages.items():
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn(expected, response.data)
                response.close()


if __name__ == '__main__':
    unittest.main()
