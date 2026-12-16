import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import app as app_module
from src.database import init_db
from src.threat_notification_service import ThreatNotificationService
from src.unified_threat_manager import UnifiedThreatManager


class AdvancedAnalyticsTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db = Path(self.tempdir.name) / 'analytics.db'
        init_db(self.db)
        self.old_db = app_module.DB
        self.old_key = app_module.api_key
        app_module.DB = self.db
        app_module.api_key = ''
        app_module.threat_notification_service.database_path = self.db
        app_module.unified_threat_manager.database_path = self.db
        app_module.unified_threat_manager._correlation_key = (
            app_module.unified_threat_manager._correlation_key
        )
        self.client = app_module.app.test_client()
        notifications = ThreatNotificationService(self.db)
        self.manager = UnifiedThreatManager(self.db, notifications)

    def tearDown(self):
        app_module.DB = self.old_db
        app_module.api_key = self.old_key
        app_module.threat_notification_service.database_path = self.old_db
        app_module.unified_threat_manager.database_path = self.old_db
        self.tempdir.cleanup()

    def add_event(self, kind, level, category, source='android_share_intent'):
        return self.manager.process_event(
            kind, source,
            {
                'risk_score': {'Low': 20, 'Medium': 55, 'High': 85}[level],
                'risk_level': level,
                'classification': 'Synthetic test result',
                'reasons': ['Synthetic test explanation'],
            },
        )

    def test_empty_analytics_dataset_is_structured(self):
        response = self.client.get('/api/analytics/overview')
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body['overview']['total_events'], 0)
        self.assertEqual(body['threat_distribution']['SAFE'], 0)
        self.assertEqual(body['threat_types']['call'], 0)

    def test_real_events_match_distribution_and_pagination(self):
        self.add_event('url', 'High', 'HIGH_RISK')
        self.add_event('sms', 'Medium', 'SUSPICIOUS', 'android_sms_notification')
        self.add_event('call', 'Low', 'SAFE', 'android_call_screening')

        overview = self.client.get('/api/analytics/overview')
        self.assertEqual(overview.status_code, 200)
        body = overview.get_json()
        self.assertEqual(body['overview']['total_events'], 3)
        self.assertEqual(body['threat_distribution']['HIGH_RISK'], 1)
        self.assertEqual(body['threat_distribution']['SUSPICIOUS'], 1)
        self.assertEqual(body['threat_distribution']['SAFE'], 1)
        self.assertEqual(body['threat_types']['call'], 1)
        self.assertEqual(body['threat_types']['sms'], 1)
        self.assertEqual(body['threat_types']['url'], 1)

        threats = self.client.get('/api/threats?page=1&per_page=2&sort_by=risk_score&sort_dir=desc')
        self.assertEqual(threats.status_code, 200)
        threat_body = threats.get_json()
        self.assertEqual(threat_body['total'], 3)
        self.assertLessEqual(len(threat_body['items']), 2)

    def test_date_range_validation_and_trend_api(self):
        invalid = self.client.get(
            '/api/analytics/overview?start_date=2026-12-31&end_date=2026-12-01'
        )
        self.assertEqual(invalid.status_code, 400)

        invalid_format = self.client.get(
            '/api/analytics/overview?range=forever'
        )
        self.assertEqual(invalid_format.status_code, 400)

        today = datetime.now(timezone.utc).date()
        trend = self.client.get(
            f'/api/analytics/threat-trends?start_date={today.isoformat()}'
            f'&end_date={today.isoformat()}&granularity=daily'
        )
        self.assertEqual(trend.status_code, 200)
        body = trend.get_json()
        self.assertIn('current', body)
        self.assertIn('previous', body)
        self.assertIn('percent_change', body)

    def test_filters_and_authentication(self):
        self.add_event('sms', 'Medium', 'SUSPICIOUS', 'android_sms_notification')
        filtered = self.client.get(
            '/api/analytics/overview?range=7d&event_type=sms'
            '&risk_category=SUSPICIOUS&source=android_sms_notification'
        )
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(filtered.get_json()['overview']['total_events'], 1)

        module_key = app_module.api_key
        app_module.api_key = 'required-key'
        try:
            denied = self.client.get('/api/analytics/overview')
            self.assertEqual(denied.status_code, 401)
        finally:
            app_module.api_key = module_key


if __name__ == '__main__':
    unittest.main()
