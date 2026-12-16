"""Normalize detector outputs, persist privacy-safe events, and correlate evidence."""

import hashlib
import hmac
import uuid

from src.database import (
    get_correlation_salt,
    get_threat_event_result,
    save_correlated_incident,
    save_unified_threat_event,
)
from src.url_detector import safe_url_preview


_PRIVATE_RESULT_KEYS = {
    'message', 'text', 'sms', 'sender', 'phone_number', 'normalized_digits',
    'url', 'raw_url', 'content', 'body',
}


class UnifiedThreatManager:
    def __init__(self, database_path, notification_service):
        self.database_path = database_path
        self.notification_service = notification_service
        self._correlation_key = bytes.fromhex(get_correlation_salt(database_path))

    @staticmethod
    def normalize_event_type(event_type):
        value = str(event_type or '').strip().lower()
        if value in ('call', 'incoming_call'):
            return 'call'
        if value in ('sms', 'message', 'incoming_sms'):
            return 'sms'
        if value in ('url', 'link', 'shared_url'):
            return 'url'
        return value or 'unknown'

    @staticmethod
    def _platform(source):
        value = str(source or 'unknown').lower()
        if value.startswith('web'):
            return 'web'
        return value[:64]

    @staticmethod
    def _safe_result(value):
        if isinstance(value, dict):
            return {
                key: UnifiedThreatManager._safe_result(item)
                for key, item in value.items()
                if key.lower() not in _PRIVATE_RESULT_KEYS
            }
        if isinstance(value, list):
            return [UnifiedThreatManager._safe_result(item) for item in value]
        if isinstance(value, tuple):
            return [UnifiedThreatManager._safe_result(item) for item in value]
        return value

    @staticmethod
    def _classification(result, processing_status):
        if processing_status == 'failed' or not isinstance(result, dict):
            return 'Unknown', 'UNKNOWN', None

        signals = result.get('signals')
        if isinstance(signals, dict):
            for signal in signals.values():
                if not isinstance(signal, dict):
                    return 'Unknown', 'UNKNOWN', None
                if signal.get('model_status') in ('unavailable', 'not_scored'):
                    return 'Unknown', 'UNKNOWN', None
                if signal.get('risk_level') == 'Unknown':
                    return 'Unknown', 'UNKNOWN', None

        level = result.get('risk_level')
        score = result.get('risk_score')
        if (level not in ('Low', 'Medium', 'High') or
                not isinstance(score, (int, float)) or isinstance(score, bool) or
                not 0 <= score <= 100):
            return 'Unknown', 'UNKNOWN', None
        category = {
            'Low': 'SAFE',
            'Medium': 'SUSPICIOUS',
            'High': 'HIGH_RISK',
        }[level]
        return level, category, score

    @staticmethod
    def _reason(result):
        reason = result.get('reason') if isinstance(result, dict) else None
        if isinstance(reason, str) and reason.strip():
            return reason.strip()[:2000]
        reasons = result.get('reasons') if isinstance(result, dict) else None
        if isinstance(reasons, list):
            return '; '.join(str(item) for item in reasons if item)[:2000]
        return 'Analysis did not provide an explanation.'

    @staticmethod
    def _preview(event_type, source, preview):
        if event_type == 'sms':
            return 'Message analyzed (content not retained)'
        if event_type == 'call':
            return 'Incoming call (number redacted)'
        if event_type == 'url':
            try:
                return safe_url_preview(preview)
            except ValueError:
                return 'URL analyzed (destination redacted)'
        return str(preview or 'Analysis event')[:1000]

    def _digest(self, evidence):
        return hmac.new(
            self._correlation_key,
            evidence.encode('utf-8'),
            hashlib.sha256,
        ).hexdigest()

    def process_event(self, event_type, source, result, preview='', device_id=None,
                      idempotency_key=None, correlation_values=None,
                      processing_status='processed', analysis_record_id=None):
        kind = self.normalize_event_type(event_type)
        source = str(source or 'unknown')[:64]
        status = processing_status
        level, category, score = self._classification(result, status)
        if category == 'UNKNOWN' and status == 'processed':
            status = 'unknown'

        safe_result = self._safe_result(result if isinstance(result, dict) else {})
        event_uuid = str(uuid.uuid4())
        safe_result['event_id'] = event_uuid
        safe_result['risk_category'] = category
        safe_result['processing_status'] = status
        reason = self._reason(result if isinstance(result, dict) else {})
        detection_result = (
            str(result.get('classification') or result.get('model_classification') or
                result.get('category') or category)[:500]
            if isinstance(result, dict) else category
        )
        event_id, event_uuid, duplicate = save_unified_threat_event(
            self.database_path,
            event_uuid,
            device_id,
            source,
            self._platform(source),
            kind,
            self._preview(kind, source, preview),
            safe_result,
            level,
            category,
            score,
            detection_result,
            reason,
            status,
            idempotency_key,
            analysis_record_id,
        )
        if duplicate:
            stored_result = get_threat_event_result(self.database_path, event_id)
            if isinstance(stored_result, dict):
                safe_result = stored_result

        notification_id = None
        notification_uuid = None
        incidents = []
        if not duplicate:
            notification = self.notification_service.notify_event(
                event_id, event_uuid, device_id, kind, level, category
            )
            if notification:
                notification_id, notification_uuid = notification
            if category in ('SUSPICIOUS', 'HIGH_RISK'):
                evidence = correlation_values or {}
                correlation_type = (
                    'repeated_suspicious_caller' if kind == 'call'
                    else 'shared_suspicious_link' if kind == 'url' else None
                )
                evidence_value = (
                    evidence.get('caller') if kind == 'call'
                    else evidence.get('url') if kind == 'url' else None
                )
                if correlation_type and isinstance(evidence_value, str) and evidence_value:
                    incident = save_correlated_incident(
                        self.database_path,
                        correlation_type,
                        self._digest(evidence_value),
                        ('Repeated suspicious activity from one caller.' if kind == 'call'
                         else 'The same suspicious link appeared in multiple events.'),
                        event_uuid,
                        event_id,
                    )
                    incidents.append(incident)
                    if incident['event_count'] == 2:
                        incident_notification = self.notification_service.notify_incident(
                            event_id, event_uuid, device_id,
                            incident['incident_uuid'], correlation_type,
                        )
                        if notification_id is None and incident_notification:
                            notification_id = incident_notification[0]
                            notification_uuid = incident_notification[1]

        safe_result['event_id'] = event_uuid
        safe_result['record_id'] = event_id
        return {
            'event_id': event_id,
            'event_uuid': event_uuid,
            'duplicate': duplicate,
            'risk_level': level,
            'risk_category': category,
            'processing_status': status,
            'notification_id': notification_id,
            'notification_uuid': notification_uuid,
            'incidents': incidents,
            'stored_result': safe_result,
        }

    def record_unknown(self, event_type, source, reason, preview='', device_id=None,
                       idempotency_key=None):
        result = {
            'risk_level': 'Unknown',
            'risk_score': None,
            'classification': 'Analysis unavailable',
            'reason': str(reason)[:2000],
        }
        return self.process_event(
            event_type,
            source,
            result,
            preview=preview,
            device_id=device_id,
            idempotency_key=idempotency_key,
            processing_status='failed',
        )
