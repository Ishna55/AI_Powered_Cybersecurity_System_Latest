import tempfile
import unittest
from pathlib import Path

import app as app_module
from src.database import init_db


class SecurityReportTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db = Path(self.tempdir.name) / 'report.db'
        init_db(self.db)
        self.old_db = app_module.DB
        self.old_key = app_module.api_key
        app_module.DB = self.db
        app_module.api_key = ''
        self.client = app_module.app.test_client()

    def tearDown(self):
        app_module.DB = self.old_db
        app_module.api_key = self.old_key
        self.tempdir.cleanup()

    def test_pdf_report_download_is_valid_and_empty_dataset_safe(self):
        response = self.client.get('/api/security/report/pdf')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, 'application/pdf')
        self.assertTrue(response.data.startswith(b'%PDF'))

    def test_pdf_report_requires_authentication_and_valid_dates(self):
        app_module.api_key = 'report-key'
        denied = self.client.get('/api/security/report/pdf')
        self.assertEqual(denied.status_code, 401)
        authorized = self.client.get(
            '/api/security/report/pdf',
            headers={'X-Sentinel-Key': 'report-key'},
        )
        self.assertEqual(authorized.status_code, 200)
        invalid = self.client.get(
            '/api/security/report/pdf?start_date=2026-12-31',
            headers={'X-Sentinel-Key': 'report-key'},
        )
        self.assertEqual(invalid.status_code, 400)


if __name__ == '__main__':
    unittest.main()
