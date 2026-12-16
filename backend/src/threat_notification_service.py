"""Persist and manage privacy-conscious notifications for threat events."""

from src.database import (
    clear_notification,
    list_unified_notifications,
    mark_notification_read,
    save_unified_notification,
)


class ThreatNotificationService:
    def __init__(self, database_path):
        self.database_path = database_path

    def notify_event(self, event_id, event_uuid, device_id, event_type,
                     risk_level, risk_category):
        if risk_category not in ('SUSPICIOUS', 'HIGH_RISK'):
            return None

        if event_type in ('call', 'incoming_call'):
            title = ('HIGH RISK CALL DETECTED' if risk_category == 'HIGH_RISK'
                     else 'SUSPICIOUS CALL DETECTED')
            threat_type = 'call'
            description = 'A call showed unusual caller-number pattern indicators.'
            action = 'Verify the caller independently before responding.'
        elif event_type in ('sms', 'message', 'incoming_sms'):
            title = 'SUSPICIOUS SMS DETECTED'
            threat_type = 'sms'
            description = 'A message matched suspicious content indicators.'
            action = 'Do not click links or share sensitive information until verified.'
        else:
            title = 'PHISHING LINK DETECTED'
            threat_type = 'url'
            description = 'A link matched phishing-like structural indicators.'
            action = 'Do not open the link or enter personal information.'

        return save_unified_notification(
            self.database_path,
            event_id,
            event_uuid,
            device_id,
            threat_type,
            risk_level,
            title,
            description,
            action,
            f'event:{event_uuid}:{threat_type}',
        )

    def notify_incident(self, event_id, event_uuid, device_id, incident_uuid,
                        incident_type):
        description = {
            'repeated_suspicious_caller':
                'Repeated suspicious activity was observed from the same caller.',
            'shared_suspicious_link':
                'The same suspicious link appeared in multiple analyzed events.',
        }.get(incident_type, 'Related suspicious activity was detected.')
        return save_unified_notification(
            self.database_path,
            event_id,
            event_uuid,
            device_id,
            'incident',
            'High',
            'MULTIPLE SUSPICIOUS ACTIVITIES DETECTED',
            description,
            'Review the related events and verify the source independently.',
            f'incident:{incident_uuid}',
        )

    def history(self, limit=20, offset=0, unread_only=False, device_id=None):
        return list_unified_notifications(
            self.database_path, limit, offset, unread_only, device_id
        )

    def mark_read(self, notification_identifier):
        return mark_notification_read(self.database_path, notification_identifier)

    def clear(self, notification_identifier):
        return clear_notification(self.database_path, notification_identifier)
