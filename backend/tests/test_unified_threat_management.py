import tempfile
import unittest
from pathlib import Path

from app import app, DB
from src.database import (
    get_threat_event,
    init_db,
    list_unified_threat_events,
)
from src.threat_notification_service import ThreatNotificationService
from src.unified_threat_manager import UnifiedThreatManager


class UnifiedThreatManagementTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db = Path(self.tempdir.name) / 'unified.db'
        init_db(self.db)
        self.notifications = ThreatNotificationService(self.db)
        self.manager = UnifiedThreatManager(self.db, self.notifications)
        self.client = app.test_client()
        self.module = __import__('app')
        self.old_key = self.module.api_key
        self.old_db = self.module.DB
        self.old_service_db = self.module.threat_notification_service.database_path
        self.old_manager_db = self.module.unified_threat_manager.database_path
        self.module.api_key = ''
        self.module.DB = self.db
        self.module.threat_notification_service.database_path = self.db
        self.module.unified_threat_manager.database_path = self.db

    def tearDown(self):
        self.module.api_key = self.old_key
        self.module.DB = self.old_db
        self.module.threat_notification_service.database_path = self.old_service_db
        self.module.unified_threat_manager.database_path = self.old_manager_db
        self.tempdir.cleanup()

    def make_event(self, event_type, source, score, level, **kwargs):
        return self.manager.process_event(
            event_type,
            source,
            {
                'risk_score': score,
                'risk_level': level,
                'classification': f'Synthetic {level} result',
                'reasons': ['Synthetic test explanation'],
            },
            **kwargs,
        )

    def test_incoming_call_is_persisted_without_the_phone_number(self):
        event = self.make_event(
            'incoming_call', 'android_call_screening', 82, 'High',
            preview='+15551234567',
        )
        report = get_threat_event(self.db, event['event_uuid'])
        self.assertEqual(report['event_type'], 'call')
        self.assertEqual(report['risk_category'], 'HIGH_RISK')
        self.assertEqual(report['input_preview'], 'Incoming call (number redacted)')
        self.assertNotIn('+15551234567', str(report))

    def test_sms_url_safe_and_unknown_categories_are_distinct(self):
        sms = self.make_event(
            'sms', 'android_sms_notification', 55, 'Medium',
            preview='private message body',
        )
        url = self.make_event(
            'shared_url', 'android_share_intent', 90, 'High',
            preview='https://example.test/private/path?token=secret',
        )
        safe = self.make_event('url', 'web_dashboard', 10, 'Low',
                               preview='https://docs.example.test/')
        unknown = self.manager.record_unknown(
            'url', 'android_share_intent', 'Detector unavailable.',
            preview='example.test',
        )
        self.assertEqual(sms['risk_category'], 'SUSPICIOUS')
        self.assertEqual(url['risk_category'], 'HIGH_RISK')
        self.assertEqual(safe['risk_category'], 'SAFE')
        self.assertEqual(unknown['risk_category'], 'UNKNOWN')
        self.assertEqual(
            get_threat_event(self.db, unknown['event_uuid'])['processing_status'],
            'failed',
        )
        url_report = get_threat_event(self.db, url['event_uuid'])
        self.assertNotIn('/private/path', str(url_report))
        self.assertNotIn('secret', str(url_report))

    def test_idempotency_prevents_duplicate_event_and_notification(self):
        first = self.make_event(
            'sms', 'android_sms_notification', 75, 'High',
            idempotency_key='a' * 64,
        )
        duplicate = self.make_event(
            'sms', 'android_sms_notification', 75, 'High',
            idempotency_key='a' * 64,
        )
        rows, total = list_unified_threat_events(self.db)
        notifications, notification_total = self.notifications.history()
        self.assertEqual(first['event_id'], duplicate['event_id'])
        self.assertFalse(first['duplicate'])
        self.assertTrue(duplicate['duplicate'])
        self.assertEqual(total, 1)
        self.assertEqual(notification_total, 1)

    def test_only_matching_suspicious_evidence_correlates(self):
        first = self.make_event(
            'call', 'android_call_screening', 75, 'High',
            correlation_values={'caller': '+15551234567'},
        )
        unrelated = self.make_event(
            'call', 'android_call_screening', 75, 'High',
            correlation_values={'caller': '+15557654321'},
        )
        repeated = self.make_event(
            'call', 'android_call_screening', 75, 'High',
            correlation_values={'caller': '+15551234567'},
        )
        self.assertEqual(first['incidents'][0]['event_count'], 1)
        self.assertEqual(unrelated['incidents'][0]['event_count'], 1)
        self.assertEqual(repeated['incidents'][0]['event_count'], 2)
        self.assertEqual(
            repeated['incidents'][0]['incident_uuid'],
            first['incidents'][0]['incident_uuid'],
        )

    def test_notifications_can_be_marked_read_and_cleared(self):
        event = self.make_event('sms', 'android_sms_notification', 65, 'Medium')
        notification_id = event['notification_id']
        response = self.client.post(
            f'/api/notifications/{notification_id}/read'
        )
        self.assertEqual(response.status_code, 200)
        items, _ = self.notifications.history()
        self.assertTrue(items[0]['read_status'])
        response = self.client.delete(f'/api/notifications/{notification_id}')
        self.assertEqual(response.status_code, 200)
        items, total = self.notifications.history()
        self.assertEqual(items, [])
        self.assertEqual(total, 0)

    def test_dashboard_polling_and_detail_endpoints_return_saved_events(self):
        event = self.make_event('url', 'android_share_intent', 80, 'High')
        overview = self.client.get('/api/security/overview')
        recent = self.client.get('/api/threats/recent?limit=5')
        detail = self.client.get(f"/api/threats/{event['event_uuid']}")
        self.assertEqual(overview.status_code, 200)
        self.assertEqual(recent.status_code, 200)
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(recent.get_json()['items'][0]['event_uuid'], event['event_uuid'])
        self.assertEqual(detail.get_json()['risk_category'], 'HIGH_RISK')

    def test_new_history_apis_require_configured_authentication(self):
        self.module.api_key = 'test-secret'
        for path in (
            '/api/security/overview',
            '/api/security/analytics',
            '/api/threats',
            '/api/threats/recent',
            '/api/notifications',
        ):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 401)
                response = self.client.get(
                    path, headers={'X-Sentinel-Key': 'test-secret'}
                )
                self.assertEqual(response.status_code, 200)

    def test_history_filters_and_pagination_validate_inputs(self):
        self.make_event('sms', 'android_sms_notification', 55, 'Medium')
        invalid = self.client.get('/api/threats?risk_category=bad')
        self.assertEqual(invalid.status_code, 400)
        filtered = self.client.get(
            '/api/threats?event_type=sms&risk_category=SUSPICIOUS&page=1&per_page=1'
        )
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(filtered.get_json()['total'], 1)
        self.assertEqual(filtered.get_json()['items'][0]['event_type'], 'sms')


if __name__ == '__main__':
    unittest.main()
