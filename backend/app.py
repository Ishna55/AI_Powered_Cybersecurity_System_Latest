from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from pathlib import Path
from datetime import datetime, timedelta, timezone
import ipaddress
import logging
import json
import os
import re
import time
import threading
import sqlite3
import logging.config
from collections import defaultdict, deque
from src.message_detector import MessageDetector
from src.url_detector import URLDetector, normalize_http_url, safe_url_preview
from src.phone_analyzer import PhoneAnalyzer, normalize_phone_number
from src.risk_engine import RiskEngine
from src.database import (init_db, save_detection, get_recent_detections,
                          save_threat_event,
                          get_recent_threat_events, save_notification,
                          get_recent_notifications, get_platform_summary,
                          get_protection_status, set_protection_status)
from src.threat_notifications import notification_for_result
from src.threat_notification_service import ThreatNotificationService
from src.unified_threat_manager import UnifiedThreatManager
from src.threat_intelligence_service import ThreatIntelligenceService
from src.database import (clear_notification, get_security_counts,
                          get_security_overview, list_unified_threat_events,
                          get_advanced_analytics, get_threat_event,
                          count_auto_protection_threats,
                          list_auto_protection_events,
                          save_auto_protection_event,
                          mark_auto_protection_simulator_seen,
                          get_auto_protection_simulator_last_seen)
from src.security_report_service import SecurityReportService

ROOT = Path(__file__).resolve().parent
FRONTEND_ROOT = ROOT.parent / 'frontend'
DB = Path(os.getenv('SENTINEL_DB_PATH', str(ROOT / 'data' / 'detections.db')))
app = Flask(__name__)
logger = logging.getLogger(__name__)
logging.basicConfig(
    level=os.getenv('LOG_LEVEL', 'INFO').upper(),
    format='%(asctime)s %(levelname)s %(name)s %(message)s',
)
app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_CONTENT_LENGTH', '1048576'))  # 1 MiB default
_allowed_origins = [origin.strip() for origin in os.getenv(
    'CORS_ORIGINS', 'http://127.0.0.1:3000,http://localhost:3000,http://127.0.0.1:5173,http://localhost:5173'
).split(',') if origin.strip()]
CORS(app, resources={r'/api/*': {'origins': _allowed_origins}})


@app.after_request
def add_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'no-referrer')
    response.headers.setdefault('Cache-Control', 'no-store')
    return response
init_db(DB)
message_detector = MessageDetector(ROOT / 'models' / 'message_model.joblib')
url_detector = URLDetector(ROOT / 'models' / 'url_model.joblib')
phone_analyzer = PhoneAnalyzer(ROOT / 'models' / 'phone_anomaly_model.joblib')
risk_engine = RiskEngine(ROOT / 'models' / 'risk_meta_model.joblib')
threat_notification_service = ThreatNotificationService(DB)
unified_threat_manager = UnifiedThreatManager(DB, threat_notification_service)
threat_intelligence = ThreatIntelligenceService(DB)
security_report_service = SecurityReportService(DB)

api_key = os.getenv('SENTINEL_API_KEY', '').strip()
URL_RATE_LIMIT = 60
URL_RATE_WINDOW_SECONDS = 60
_url_request_times = defaultdict(deque)
_url_request_lock = threading.Lock()
AUTO_PROTECTION_EVENT_LIMIT = min(
    60, max(1, int(os.getenv('AUTO_PROTECTION_EVENT_LIMIT', '30')))
)
AUTO_PROTECTION_RATE_WINDOW_SECONDS = 60
AUTO_PROTECTION_SIMULATOR_HEARTBEAT_SECONDS = 15
_auto_protection_request_times = defaultdict(deque)
_auto_protection_request_lock = threading.Lock()
_EMBEDDED_URL_PATTERN = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)


def _is_loopback_request():
    try:
        return ipaddress.ip_address(request.remote_addr or '').is_loopback
    except ValueError:
        return False


def _allow_auto_protection_event():
    now = time.monotonic()
    client = request.remote_addr or 'unknown'
    with _auto_protection_request_lock:
        timestamps = _auto_protection_request_times[client]
        while timestamps and now - timestamps[0] >= AUTO_PROTECTION_RATE_WINDOW_SECONDS:
            timestamps.popleft()
        if len(timestamps) >= AUTO_PROTECTION_EVENT_LIMIT:
            return False
        timestamps.append(now)
        return True

def allow_url_analysis():
    now = time.monotonic()
    client = request.remote_addr or 'unknown'
    with _url_request_lock:
        for address, timestamps in list(_url_request_times.items()):
            while timestamps and now - timestamps[0] >= URL_RATE_WINDOW_SECONDS:
                timestamps.popleft()
            if not timestamps:
                del _url_request_times[address]
        timestamps = _url_request_times[client]
        if len(timestamps) >= URL_RATE_LIMIT:
            return False
        timestamps.append(now)
        return True


def record_embedded_message_links(message, source, device_id, parent_event_uuid):
    related_events = []
    seen = set()
    for raw_url in _EMBEDDED_URL_PATTERN.findall(message or ''):
        try:
            normalized, _ = normalize_http_url(raw_url)
        except ValueError:
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        if not allow_url_analysis():
            break
        try:
            url_signal = url_detector.analyze(normalized)
            reputation = threat_intelligence.check('url', normalized)
            result = apply_url_reputation(url_signal, url_signal, reputation)
        except (AttributeError, ArithmeticError, KeyError, OSError,
                RuntimeError, TimeoutError, TypeError, ValueError):
            logger.warning('Embedded URL analysis failed for a message link.')
            result = {
                'risk_score': None,
                'risk_level': 'Unknown',
                'classification': 'Threat analysis unavailable',
            }
        record_id = save_detection(
            DB, 'url', safe_url_preview(normalized), result
        )
        recorded = unified_threat_manager.process_event(
            'url',
            source,
            result,
            preview=safe_url_preview(normalized),
            device_id=device_id,
            correlation_values={'url': normalized},
            analysis_record_id=record_id,
        )
        related_events.append({
            'event_id': recorded['event_id'],
            'event_uuid': recorded['event_uuid'],
            'risk_category': recorded['risk_category'],
        })
    return related_events


def authorized():
    if not api_key:
        return True
    return request.headers.get('X-Sentinel-Key') == api_key


def auth_required():
    if authorized():
        return None
    return jsonify({'error': 'Unauthorized.'}), 401

def bad(message):
    return jsonify({'error': message}), 400

def protection_request_features():
    if not request.data:
        return {}
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValueError('Provide a JSON object.')
    if set(body) - {'features'}:
        raise ValueError("Only the 'features' object is accepted.")
    features = body.get('features', {})
    if not isinstance(features, dict):
        raise ValueError("'features' must be a JSON object.")
    if set(features) - {'calls', 'sms', 'urls'}:
        raise ValueError("Feature keys must be calls, sms, or urls.")
    if any(not isinstance(value, bool) for value in features.values()):
        raise ValueError('Each protection feature setting must be a boolean.')
    return features

def apply_url_reputation(result, url_signal, reputation):
    """Supplement existing URL and risk-engine output with live reputation evidence."""
    result = dict(result)
    result['threat_intelligence'] = reputation
    result['reputation_source'] = [
        item['provider'] for item in reputation.get('providers', [])
        if item.get('status') == 'available'
    ]

    verdict = reputation.get('verdict')
    providers = reputation.get('providers', [])
    configured_failure = any(
        item.get('provider') != 'URLhaus'
        and item.get('status') in ('error', 'unavailable')
        for item in providers
    )
    if verdict == 'malicious':
        score = max(
            70,
            int(reputation.get('risk_score') or 90),
            int(result.get('risk_score') or 0),
        )
        result.update({
            'risk_score': score,
            'risk_level': 'High',
            'classification': 'Malicious or known-threat reputation detected',
        })
    elif verdict == 'suspicious' or reputation.get('conflicting'):
        score = max(
            40,
            int(reputation.get('risk_score') or 60),
            int(result.get('risk_score') or 0),
        )
        result.update({
            'risk_score': score,
            'risk_level': 'Medium',
            'classification': 'Suspicious reputation or conflicting provider findings',
        })
    elif verdict == 'clean':
        reputation_signal = {
            'type': 'reputation',
            'risk_score': 10,
            'risk_level': 'Low',
            'classification': 'No reputation finding',
            'reasons': [
                'The configured reputation providers reported no matching threat finding.'
            ],
            'model_status': 'external',
        }
        try:
            result = risk_engine.combine({
                'url': url_signal,
                'reputation': reputation_signal,
            })
            result['threat_intelligence'] = reputation
            result['reputation_source'] = [
                item['provider'] for item in reputation.get('providers', [])
                if item.get('status') == 'available'
            ]
        except (AttributeError, ArithmeticError, KeyError, TypeError, ValueError):
            logger.error('Reputation and URL risk aggregation failed.')
    elif configured_failure:
        result.update({
            'risk_score': None,
            'risk_level': 'Unknown',
            'classification': 'Threat reputation check unavailable',
        })

    reasons = result.get('reasons')
    if not isinstance(reasons, list):
        reasons = [str(reasons)] if reasons else []
    reasons.append(reputation.get('explanation') or 'No reputation explanation available.')
    result['reasons'] = reasons[:16]
    return result

@app.get('/api/health')
def health():
    return jsonify({'status': 'ok', 'service': 'AI-Powered Cybersecurity System', 'message_model_trained': message_detector.is_trained, 'message_model_version': message_detector.model_metadata.get('model_version', 'unknown'), 'message_training_rows': message_detector.model_metadata.get('training_rows'), 'url_model_trained': url_detector.is_trained, 'phone_anomaly_model_trained': phone_analyzer.is_trained, 'risk_meta_model_trained': risk_engine.is_trained, 'database': 'sqlite', 'api_version': '1.0'})


@app.post('/api/threat-intelligence/check-url')
def threat_intelligence_check_url_api():
    denied = auth_required()
    if denied:
        return denied
    if not allow_url_analysis():
        return jsonify({
            'error': 'Threat-intelligence URL checks are rate limited.',
            'code': 'rate_limited',
        }), 429
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) - {'url'}:
        return bad("Provide a JSON object containing only 'url'.")
    value = body.get('url')
    try:
        normalized, domain = threat_intelligence.normalize_url(value)
    except ValueError as error:
        return bad(str(error))
    result = threat_intelligence.check('url', normalized)
    try:
        url_signal = url_detector.analyze(normalized)
        combined = apply_url_reputation(
            risk_engine.combine({'url': url_signal}),
            url_signal,
            result,
        )
    except (AttributeError, ArithmeticError, KeyError, OSError, RuntimeError,
            TypeError, ValueError) as error:
        combined = {
            'risk_score': None,
            'risk_level': 'Unknown',
            'classification': 'URL and reputation analysis unavailable',
            'reasons': [str(error)],
        }
        combined['threat_intelligence'] = result
    result['ml_result'] = url_signal if 'url_signal' in locals() else None
    result['combined'] = combined
    return jsonify(result)


@app.post('/api/threat-intelligence/check-domain')
def threat_intelligence_check_domain_api():
    denied = auth_required()
    if denied:
        return denied
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) - {'domain'}:
        return bad("Provide a JSON object containing only 'domain'.")
    try:
        return jsonify(threat_intelligence.check('domain', body.get('domain')))
    except ValueError as error:
        return bad(str(error))


@app.post('/api/threat-intelligence/check-ip')
def threat_intelligence_check_ip_api():
    denied = auth_required()
    if denied:
        return denied
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) - {'ip'}:
        return bad("Provide a JSON object containing only 'ip'.")
    try:
        return jsonify(threat_intelligence.check('ip', body.get('ip')))
    except ValueError as error:
        return bad(str(error))


@app.get('/api/threat-intelligence/status')
def threat_intelligence_status_api():
    denied = auth_required()
    if denied:
        return denied
    limit = request.args.get('limit', '50')
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        return bad("'limit' must be an integer.")
    return jsonify({
        'providers': threat_intelligence.provider_status(),
        'recent': threat_intelligence.recent(limit),
        'cache_ttl_seconds': threat_intelligence.cache_ttl,
        'timeout_seconds': threat_intelligence.timeout,
    })

@app.get('/api/protection/status')
def protection_status_api():
    denied = auth_required()
    if denied:
        return denied
    status = get_protection_status(DB)
    return jsonify(status)

@app.post('/api/protection/enable')
def protection_enable_api():
    denied = auth_required()
    if denied:
        return denied
    try:
        features = protection_request_features()
    except ValueError as error:
        return bad(str(error))
    return jsonify(set_protection_status(DB, True, features))

@app.post('/api/protection/disable')
def protection_disable_api():
    denied = auth_required()
    if denied:
        return denied
    try:
        features = protection_request_features()
    except ValueError as error:
        return bad(str(error))
    return jsonify(set_protection_status(DB, False, features))


def _auto_protection_status():
    protection = get_protection_status(DB)
    last_seen = get_auto_protection_simulator_last_seen(DB)
    connected = False
    if last_seen:
        try:
            heartbeat = datetime.fromisoformat(last_seen)
            connected = (
                datetime.now(timezone.utc) - heartbeat
            ).total_seconds() <= AUTO_PROTECTION_SIMULATOR_HEARTBEAT_SECONDS
        except ValueError:
            logger.warning('Invalid Auto Detection simulator heartbeat timestamp.')
    return {
        **protection,
        'simulator_connected': connected,
        'simulator_last_seen': last_seen,
        'event_limit_per_minute': AUTO_PROTECTION_EVENT_LIMIT,
    }


@app.get('/api/auto-protection/status')
def auto_protection_status_api():
    denied = auth_required()
    if denied:
        return denied
    if not _is_loopback_request():
        return jsonify({'error': 'Auto Detection is available only from localhost.'}), 403
    role = request.args.get('role', '')
    if role not in ('', 'defender', 'simulator'):
        return bad("'role' must be defender or simulator.")
    if role == 'simulator':
        mark_auto_protection_simulator_seen(DB)
    return jsonify(_auto_protection_status())


@app.post('/api/auto-protection/toggle')
def auto_protection_toggle_api():
    denied = auth_required()
    if denied:
        return denied
    if not _is_loopback_request():
        return jsonify({'error': 'Auto Detection is available only from localhost.'}), 403
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) - {'enabled', 'features'}:
        return bad("Provide a JSON object containing 'enabled' and optional 'features'.")
    enabled = body.get('enabled')
    if not isinstance(enabled, bool):
        return bad("'enabled' must be a boolean.")
    try:
        if 'features' in body:
            features = body['features']
            if not isinstance(features, dict) or set(features) - {'calls', 'sms', 'urls'}:
                return bad("'features' may contain only calls, sms, and urls.")
            if any(not isinstance(value, bool) for value in features.values()):
                return bad("Each protection feature setting must be a boolean.")
        else:
            features = {}
        return jsonify(set_protection_status(DB, enabled, features))
    except ValueError as error:
        return bad(str(error))


_AUTO_PROTECTION_SCENARIOS = {
    'suspicious_sms': ('sms', {'message'}),
    'phishing_url': ('url', {'url'}),
    'suspicious_call_pattern': ('call', {'phone'}),
    'repeated_request': ('sms', {'message'}),
    'multiple_threat_events': ('multiple', {'message', 'url', 'phone'}),
    'unknown_activity': ('unknown', {'activity'}),
}


def _validate_simulator_event(body):
    if not isinstance(body, dict):
        raise ValueError('Provide a JSON object.')
    if set(body) != {'source', 'scenario', 'event_type', 'payload', 'simulation'}:
        raise ValueError(
            "Required fields are source, scenario, event_type, payload, and simulation."
        )
    if body.get('source') != 'Attacker Simulator':
        raise ValueError("The source must be 'Attacker Simulator'.")
    if body.get('simulation') is not True:
        raise ValueError('Only explicitly marked simulation events are accepted.')
    scenario = body.get('scenario')
    if not isinstance(scenario, str) or scenario not in _AUTO_PROTECTION_SCENARIOS:
        raise ValueError('Select one of the supported harmless simulation scenarios.')
    expected_type, fields = _AUTO_PROTECTION_SCENARIOS[scenario]
    if body.get('event_type') != expected_type:
        raise ValueError("The event_type does not match the selected scenario.")
    payload = body.get('payload')
    if not isinstance(payload, dict) or set(payload) != fields:
        raise ValueError('The payload fields do not match the selected scenario.')

    validated = {}
    for key in fields:
        value = payload.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Provide a non-empty '{key}' string.")
        limit = 2048 if key == 'url' else 500 if key == 'activity' else 10000
        if len(value) > limit:
            raise ValueError(f"'{key}' must not exceed {limit} characters.")
        validated[key] = value.strip()
    return scenario, expected_type, validated


def _auto_protection_action(score):
    if score is None:
        return 'No automated action was taken; review this unclassified event manually.'
    if score >= 90:
        return 'Escalate for immediate human review; this prototype did not block activity.'
    if score >= 70:
        return 'Flag for security review and verify independently; no activity was blocked.'
    if score >= 40:
        return 'Review the indicator before interacting; no activity was blocked.'
    return 'Continue monitoring; the simulated event was analyzed but not blocked.'


@app.post('/api/auto-protection/event')
def auto_protection_event_api():
    denied = auth_required()
    if denied:
        return denied
    if not _is_loopback_request():
        return jsonify({'error': 'Simulator events are accepted only from localhost.'}), 403
    body = request.get_json(silent=True)
    try:
        scenario, event_type, payload = _validate_simulator_event(body)
    except ValueError as error:
        return bad(str(error))
    event_details = dict(payload)

    protection = get_protection_status(DB)
    if not protection['enabled']:
        return jsonify({
            'error': 'Auto Detection is disabled.',
            'code': 'protection_disabled',
        }), 409
    required_features = {
        'sms': ('sms',),
        'url': ('urls',),
        'call': ('calls',),
        'multiple': ('sms', 'urls', 'calls'),
        'unknown': (),
    }[event_type]
    if any(not protection['features'][feature] for feature in required_features):
        return jsonify({
            'error': 'One or more required Auto Detection features are disabled.',
            'code': 'feature_disabled',
        }), 409
    if not _allow_auto_protection_event():
        return jsonify({
            'error': 'Simulator event rate limit exceeded.',
            'code': 'rate_limited',
            'limit_per_minute': AUTO_PROTECTION_EVENT_LIMIT,
        }), 429

    signals = {}
    try:
        if scenario in ('suspicious_sms', 'repeated_request'):
            signals['message'] = message_detector.analyze(payload['message'])
        elif scenario == 'phishing_url':
            normalized_url, _ = normalize_http_url(payload['url'])
            if not allow_url_analysis():
                return jsonify({
                    'error': 'URL analysis rate limit exceeded.',
                    'code': 'rate_limited',
                }), 429
            payload['url'] = normalized_url
            signals['url'] = url_detector.analyze(normalized_url)
        elif scenario == 'suspicious_call_pattern':
            normalized_phone = normalize_phone_number(payload['phone'])
            signals['phone'] = phone_analyzer.analyze(normalized_phone)
        elif scenario == 'multiple_threat_events':
            normalized_url, _ = normalize_http_url(payload['url'])
            normalized_phone = normalize_phone_number(payload['phone'])
            if not allow_url_analysis():
                return jsonify({
                    'error': 'URL analysis rate limit exceeded.',
                    'code': 'rate_limited',
                }), 429
            payload['url'] = normalized_url
            signals = {
                'message': message_detector.analyze(payload['message']),
                'url': url_detector.analyze(normalized_url),
                'phone': phone_analyzer.analyze(normalized_phone),
            }
    except ValueError as error:
        return bad(str(error))
    except (ArithmeticError, KeyError, OSError, RuntimeError, TypeError) as error:
        logger.warning(
            'Auto Detection detector analysis failed (%s).',
            type(error).__name__,
        )
        signals = {}
        analysis_error = 'An existing detector could not analyze this event.'
    else:
        analysis_error = None

    try:
        risk_result = risk_engine.combine(signals)
    except (ArithmeticError, KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
        logger.warning(
            'Auto Detection risk aggregation failed (%s).',
            type(error).__name__,
        )
        risk_result = {
            'type': 'combined',
            'risk_score': None,
            'risk_level': 'Unknown',
            'classification': 'Risk analysis unavailable',
            'reasons': ['The existing risk engine could not combine the detector results.'],
        }
        analysis_error = 'Risk analysis was unavailable.'
    unavailable = (
        analysis_error is not None
        or scenario == 'unknown_activity'
        or any(
            signal.get('risk_level') == 'Unknown'
            or signal.get('model_status') == 'unavailable'
            for signal in signals.values()
        )
    )
    if unavailable:
        risk_result.update({
            'risk_score': None,
            'risk_level': 'Unknown',
            'classification': 'Activity could not be reliably classified',
        })
        if analysis_error:
            reasons = [analysis_error]
        elif scenario == 'unknown_activity':
            reasons = [
                'No existing detector supports this activity type; it remains unclassified.'
            ]
        else:
            reasons = ['An existing detector model is unavailable; no safe classification was made.']
        risk_result['reasons'] = reasons
    risk_result['signals'] = signals
    risk_result['scenario'] = scenario
    risk_result['simulation'] = True

    score = risk_result.get('risk_score')
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 100:
        score = None
        risk_result.update({
            'risk_score': None,
            'risk_level': 'Unknown',
            'classification': 'Activity could not be reliably classified',
        })
        unavailable = True
    level = risk_result.get('risk_level', 'Unknown')
    severity = (
        'Unknown' if score is None else 'Critical' if score >= 90
        else 'High' if score >= 70 else 'Medium' if score >= 40 else 'Low'
    )
    classification = str(risk_result.get('classification') or 'Analysis complete')
    reasons = risk_result.get('reasons')
    if not isinstance(reasons, list):
        reasons = [str(reasons)] if reasons else []
    analysis = '; '.join(str(reason) for reason in reasons if reason)[:4000]
    recommendation = _auto_protection_action(score)
    risk_result['recommended_action'] = recommendation
    risk_result['severity'] = severity

    preview = {
        'sms': 'Simulated message (content not retained)',
        'url': payload.get('url', 'Simulated URL (destination redacted)'),
        'call': 'Simulated call (number redacted)',
        'multiple': 'Multiple simulated indicators (details not retained)',
        'unknown': 'Unknown simulated activity (details not retained)',
    }[event_type]
    if event_type == 'url':
        preview = safe_url_preview(preview)

    recorded = unified_threat_manager.process_event(
        event_type,
        'Attacker Simulator',
        risk_result,
        preview=preview,
    )
    received_at = save_auto_protection_event(
        DB,
        recorded['event_uuid'],
        scenario,
        event_type,
        'Attacker Simulator',
        score,
        severity,
        classification,
        analysis,
        recommendation,
        recorded['processing_status'],
        event_details=event_details,
    )
    mark_auto_protection_simulator_seen(DB)
    response = {
        'event_id': recorded['event_uuid'],
        'scenario': scenario,
        'event_type': event_type,
        'received_at': received_at,
        'risk_score': score,
        'threat_level': severity,
        'risk_level': level,
        'risk_category': recorded['risk_category'],
        'classification': classification,
        'analysis': analysis,
        'recommended_action': recommendation,
        'processing_status': recorded['processing_status'],
        'simulation': True,
    }
    return jsonify(response), 503 if unavailable else 201


@app.get('/api/auto-protection/history')
def auto_protection_history_api():
    denied = auth_required()
    if denied:
        return denied
    if not _is_loopback_request():
        return jsonify({'error': 'Auto Detection is available only from localhost.'}), 403
    try:
        limit = int(request.args.get('limit', 20))
        offset = int(request.args.get('offset', 0))
    except ValueError:
        return bad("'limit' and 'offset' must be integers.")
    if not 1 <= limit <= 100 or offset < 0:
        return bad("'limit' must be between 1 and 100 and 'offset' must not be negative.")
    items, total = list_auto_protection_events(DB, limit, offset)
    return jsonify({'items': items, 'total': total, 'limit': limit, 'offset': offset})


@app.get('/api/auto-protection/events')
def auto_protection_events_api():
    denied = auth_required()
    if denied:
        return denied
    if not _is_loopback_request():
        return jsonify({'error': 'Auto Detection is available only from localhost.'}), 403
    items, total = list_auto_protection_events(DB, 30)
    return jsonify({
        'items': items,
        'total': total,
        'flagged_total': count_auto_protection_threats(DB),
        'status': _auto_protection_status(),
    })


@app.post('/api/analyze/message')
def message_api():
    body = request.get_json(silent=True) or {}; value = body.get('message')
    if not isinstance(value, str) or not value.strip(): return bad("Provide a non-empty 'message' string.")
    result = message_detector.analyze(value)
    result['record_id'] = save_detection(
        DB, 'message', 'Message analyzed (content not retained)', result
    )
    recorded = unified_threat_manager.process_event(
        'sms', 'web_dashboard', result,
        preview='Message analyzed (content not retained)',
        analysis_record_id=result['record_id'],
    )
    result['event_id'] = recorded['event_id']
    result['event_uuid'] = recorded['event_uuid']
    result['unified_risk_category'] = recorded['risk_category']
    result['notification_id'] = recorded['notification_id']
    result['related_url_events'] = record_embedded_message_links(
        value, 'web_dashboard', None, recorded['event_uuid']
    )
    return jsonify(result)

@app.post('/api/analyze/url')
def url_api():
    body = request.get_json(silent=True) or {}; value = body.get('url')
    if not isinstance(value, str) or not value.strip(): return bad("Provide a non-empty 'url' string.")
    if not allow_url_analysis():
        return jsonify({'error': 'URL analysis rate limit exceeded.',
                        'code': 'rate_limited'}), 429
    try:
        normalized, _ = normalize_http_url(value)
    except ValueError as error:
        return bad(str(error))
    result = url_detector.analyze(normalized)
    try:
        reputation = threat_intelligence.check('url', normalized)
        result = apply_url_reputation(result, result, reputation)
    except ValueError as error:
        return bad(str(error))
    except (OSError, RuntimeError, TimeoutError) as error:
        logger.error('Threat intelligence check failed (%s).', type(error).__name__)
        result['threat_intelligence'] = {
            'indicator_type': 'url',
            'indicator': safe_url_preview(normalized),
            'verdict': 'unknown',
            'risk_score': None,
            'confidence': None,
            'last_checked': datetime.now(timezone.utc).isoformat(),
            'providers': [],
            'conflicting': False,
            'explanation': 'The reputation service was unavailable; the external check did not prove safety.',
        }
    result['record_id'] = save_detection(
        DB, 'url', safe_url_preview(normalized), result
    )
    recorded = unified_threat_manager.process_event(
        'url', 'web_dashboard', result,
        preview=normalized,
        correlation_values={'url': normalized},
        analysis_record_id=result['record_id'],
    )
    result['event_id'] = recorded['event_id']
    result['event_uuid'] = recorded['event_uuid']
    result['unified_risk_category'] = recorded['risk_category']
    result['notification_id'] = recorded['notification_id']
    return jsonify(result)

@app.post('/api/analyze/phone')
def phone_api():
    body = request.get_json(silent=True) or {}; value = body.get('phone')
    if not isinstance(value, str) or not value.strip(): return bad("Provide a non-empty 'phone' string.")
    result = phone_analyzer.analyze(value)
    result['record_id'] = save_detection(
        DB, 'phone', 'Phone pattern analyzed (number redacted)', result
    )
    recorded = unified_threat_manager.process_event(
        'call', 'web_dashboard', result,
        preview='Phone pattern analyzed (number redacted)',
        analysis_record_id=result['record_id'],
    )
    result['event_id'] = recorded['event_id']
    result['event_uuid'] = recorded['event_uuid']
    result['unified_risk_category'] = recorded['risk_category']
    return jsonify(result)

@app.post('/api/analyze/all')
def all_api():
    body = request.get_json(silent=True) or {}; signals = {}
    if 'url' in body and not allow_url_analysis():
        return jsonify({'error': 'URL analysis rate limit exceeded.',
                        'code': 'rate_limited'}), 429
    for key, analyzer in [('message', message_detector.analyze), ('url', url_detector.analyze), ('phone', phone_analyzer.analyze)]:
        if key in body:
            value = body[key]
            if not isinstance(value, str) or not value.strip(): return bad(f"'{key}' must be a non-empty string.")
            if key == 'url':
                try:
                    value, _ = normalize_http_url(value)
                except ValueError as error:
                    return bad(str(error))
            signals[key] = analyzer(value)
    if not signals: return bad("Provide at least one of 'message', 'url', or 'phone'.")
    result = risk_engine.combine(signals); result['signals'] = signals
    history_input = dict(body)
    if 'message' in history_input:
        history_input['message'] = '[content not retained]'
    if 'url' in history_input:
        try:
            history_input['url'] = safe_url_preview(history_input['url'])
        except ValueError as error:
            return bad(str(error))
    if 'phone' in history_input:
        history_input['phone'] = '[number redacted]'
    result['record_id'] = save_detection(
        DB, 'combined', json.dumps(history_input, ensure_ascii=False)[:1000], result
    )
    unified_events = []
    for key, signal in signals.items():
        event_type = {'message': 'sms', 'url': 'url', 'phone': 'call'}[key]
        preview = (
            'Message analyzed (content not retained)' if key == 'message'
            else safe_url_preview(body['url']) if key == 'url'
            else 'Phone pattern analyzed (number redacted)'
        )
        recorded = unified_threat_manager.process_event(
            event_type,
            'web_dashboard',
            signal,
            preview=preview,
            correlation_values=(
                {'url': body['url']} if key == 'url' else None
            ),
            analysis_record_id=result['record_id'],
        )
        unified_events.append({
            'event_id': recorded['event_id'],
            'event_uuid': recorded['event_uuid'],
            'event_type': event_type,
            'risk_category': recorded['risk_category'],
        })
        if key == 'message':
            record_embedded_message_links(
                body['message'], 'web_dashboard', None, recorded['event_uuid']
            )
    result['unified_events'] = unified_events
    return jsonify(result)

@app.get('/api/history')
def history_api():
    try: limit = max(1, min(100, int(request.args.get('limit', 20))))
    except ValueError: return bad("'limit' must be an integer.")
    return jsonify({'items': get_recent_detections(DB, limit)})

@app.post('/api/analyze/call')
def call_api():
    denied = auth_required()
    if denied:
        return denied
    body = request.get_json(silent=True) or {}
    try:
        preview, result = auto_protection.analyze('call', body)
    except ValueError as error:
        return bad(str(error))
    result['record_id'] = save_detection(
        DB, 'call', 'Call analyzed (number redacted)', result
    )
    recorded = unified_threat_manager.process_event(
        'call', 'web_dashboard', result,
        preview='Call analyzed (number redacted)',
        analysis_record_id=result['record_id'],
    )
    result['event_id'] = recorded['event_id']
    result['event_uuid'] = recorded['event_uuid']
    result['unified_risk_category'] = recorded['risk_category']
    return jsonify(result)

@app.get('/api/events')
def events_api():
    denied = auth_required()
    if denied:
        return denied
    try:
        limit = max(1, min(100, int(request.args.get('limit', 20))))
    except ValueError:
        return bad("'limit' must be an integer.")
    device_id = request.args.get('device_id')
    event_type = request.args.get('event_type')
    if event_type not in (None, '', 'call', 'sms', 'url', 'link', 'shared_url'):
        return bad("'event_type' must be call, sms, or url.")
    return jsonify({
        'items': get_recent_threat_events(
            DB, limit, device_id, event_type or None,
            exclude_source='web_dashboard'
        )
    })


def _validate_page_args(default_limit=20):
    try:
        page = int(request.args.get('page', 1))
        limit = int(request.args.get('per_page', request.args.get('limit', default_limit)))
    except ValueError:
        return None, bad("'page' and 'per_page' must be integers.")
    if page < 1:
        return None, bad("'page' must be at least 1.")
    if not 1 <= limit <= 100:
        return None, bad("'per_page' must be between 1 and 100.")
    return (page, limit), None


def _analytics_filter_args():
    today = datetime.now(timezone.utc).date()
    preset = request.args.get('range', '').strip().lower()
    start_value = request.args.get('start_date')
    end_value = request.args.get('end_date')

    if preset and preset not in ('today', '7d', '30d', '90d'):
        return None, bad("'range' must be today, 7d, 30d, or 90d.")
    if start_value or end_value:
        if preset:
            return None, bad("Use 'range' or 'start_date'/'end_date', not both.")
        parsed = []
        for value in (start_value, end_value):
            if not value:
                return None, bad("Custom date ranges require both start_date and end_date.")
            try:
                parsed.append(datetime.strptime(value, '%Y-%m-%d').date())
            except ValueError:
                return None, bad("Analytics date filters must use YYYY-MM-DD.")
        start, end = parsed
        if start > end:
            return None, bad("'start_date' must not be later than 'end_date'.")
    elif preset == 'today':
        start, end = today, today
    elif preset == '7d':
        start, end = today - timedelta(days=6), today
    elif preset == '90d':
        start, end = today - timedelta(days=89), today
    else:
        start, end = today - timedelta(days=29), today

    inclusive_end = end + timedelta(days=1)
    event_type = request.args.get('event_type')
    if event_type in ('', 'all'):
        event_type = None
    if event_type not in (None, 'call', 'sms', 'url'):
        return None, bad("'event_type' must be call, sms, or url.")
    risk_category = request.args.get('risk_category')
    if risk_category in ('', 'all'):
        risk_category = None
    if risk_category not in (None, 'SAFE', 'SUSPICIOUS', 'HIGH_RISK', 'UNKNOWN'):
        return None, bad("'risk_category' must be SAFE, SUSPICIOUS, HIGH_RISK, or UNKNOWN.")
    source = request.args.get('source', '').strip()[:64] or None
    return {
        'start_date': start.isoformat(),
        'end_date': inclusive_end.isoformat(),
        'display_start': start.isoformat(),
        'display_end': end.isoformat(),
        'event_type': event_type,
        'risk_category': risk_category,
        'source': source,
    }, None


def _threat_item(row):
    item = dict(row)
    record_id = item.get('record_id', item.get('id'))
    event_uuid = item.get('event_uuid')
    item['id'] = item.get('event_uuid')
    item['event_uuid'] = event_uuid or f'legacy-{record_id}'
    item['record_id'] = record_id
    item['risk_score'] = item.get('score_value', item.get('risk_score'))
    item['risk_category'] = item.get('risk_category') or {
        'Low': 'SAFE', 'Medium': 'SUSPICIOUS', 'High': 'HIGH_RISK'
    }.get(item.get('risk_level'), 'UNKNOWN')
    item['source_platform'] = item.get('source_platform') or item.get('source')
    item['detection_result'] = item.get('detection_result') or item.get('risk_level')
    item['detection_reason'] = item.get('detection_reason') or ''
    return item


@app.get('/api/analytics/overview')
def advanced_analytics_overview_api():
    denied = auth_required()
    if denied:
        return denied
    filters, error = _analytics_filter_args()
    if error:
        return error
    data = get_advanced_analytics(
        DB, filters['start_date'], filters['end_date'],
        filters['event_type'], filters['risk_category'], filters['source'],
    )
    data['backend_connected'] = True
    data['filters']['display_start'] = filters['display_start']
    data['filters']['display_end'] = filters['display_end']
    return jsonify(data)


@app.get('/api/analytics/threat-distribution')
def advanced_threat_distribution_api():
    denied = auth_required()
    if denied:
        return denied
    filters, error = _analytics_filter_args()
    if error:
        return error
    data = get_advanced_analytics(
        DB, filters['start_date'], filters['end_date'],
        filters['event_type'], filters['risk_category'], filters['source'],
    )
    return jsonify({'threat_distribution': data['threat_distribution'], 'filters': data['filters']})


@app.get('/api/analytics/threat-types')
def advanced_threat_types_api():
    denied = auth_required()
    if denied:
        return denied
    filters, error = _analytics_filter_args()
    if error:
        return error
    data = get_advanced_analytics(
        DB, filters['start_date'], filters['end_date'],
        filters['event_type'], filters['risk_category'], filters['source'],
    )
    return jsonify({'threat_types': data['threat_types'], 'filters': data['filters']})


@app.get('/api/analytics/risk-distribution')
def advanced_risk_distribution_api():
    denied = auth_required()
    if denied:
        return denied
    filters, error = _analytics_filter_args()
    if error:
        return error
    data = get_advanced_analytics(
        DB, filters['start_date'], filters['end_date'],
        filters['event_type'], filters['risk_category'], filters['source'],
    )
    return jsonify({'risk_distribution': data['risk_distribution'], 'filters': data['filters']})


@app.get('/api/analytics/threat-trends')
def advanced_threat_trends_api():
    denied = auth_required()
    if denied:
        return denied
    filters, error = _analytics_filter_args()
    if error:
        return error
    granularity = request.args.get('granularity', 'daily').strip().lower()
    if granularity not in ('daily', 'weekly', 'monthly'):
        return bad("'granularity' must be daily, weekly, or monthly.")
    current = get_advanced_analytics(
        DB, filters['start_date'], filters['end_date'],
        filters['event_type'], filters['risk_category'], filters['source'],
        granularity,
    )

    start = datetime.strptime(filters['display_start'], '%Y-%m-%d').date()
    end = datetime.strptime(filters['display_end'], '%Y-%m-%d').date()
    period_days = (end - start).days + 1
    previous_end = start - timedelta(days=1)
    previous_start = previous_end - timedelta(days=period_days - 1)
    previous = get_advanced_analytics(
        DB, previous_start.isoformat(), (previous_end + timedelta(days=1)).isoformat(),
        filters['event_type'], filters['risk_category'], filters['source'],
        granularity,
    )
    current_threats = sum(item['threats'] for item in current['trend'])
    previous_threats = sum(item['threats'] for item in previous['trend'])
    difference = current_threats - previous_threats
    percent_change = (
        round((difference / previous_threats) * 100, 2)
        if previous_threats else (100.0 if current_threats else 0.0)
    )
    return jsonify({
        'granularity': granularity,
        'current': current['trend'],
        'previous': previous['trend'],
        'current_threats': current_threats,
        'previous_threats': previous_threats,
        'difference': difference,
        'percent_change': percent_change,
        'filters': current['filters'],
    })


@app.get('/api/analytics/top-threats')
def advanced_top_threats_api():
    denied = auth_required()
    if denied:
        return denied
    filters, error = _analytics_filter_args()
    if error:
        return error
    data = get_advanced_analytics(
        DB, filters['start_date'], filters['end_date'],
        filters['event_type'], filters['risk_category'], filters['source'],
    )
    return jsonify({'top_threats': data['top_threats'], 'filters': data['filters']})


@app.get('/api/security/overview')
def security_overview_api():
    denied = auth_required()
    if denied:
        return denied
    summary = get_security_overview(DB)
    summary['analysis_totals'] = summary.pop('analysed')
    summary['counters'] = summary.pop('counts')
    summary['updated_at'] = datetime.now(timezone.utc).isoformat()
    return jsonify(summary)


@app.get('/api/security/analytics')
def security_analytics_api():
    denied = auth_required()
    if denied:
        return denied
    return jsonify(get_security_counts(DB))


@app.get('/api/threats/recent')
def recent_threats_api():
    denied = auth_required()
    if denied:
        return denied
    pagination, error = _validate_page_args()
    if error:
        return error
    page, limit = pagination
    event_type = request.args.get('event_type')
    if event_type in ('', 'all'):
        event_type = None
    if event_type not in (None, 'call', 'sms', 'url'):
        return bad("'event_type' must be call, sms, or url.")
    rows, total = list_unified_threat_events(
        DB, limit, (page - 1) * limit, event_type=event_type
    )
    return jsonify({
        'items': [_threat_item(row) for row in rows],
        'page': page,
        'per_page': limit,
        'total': total,
    })


@app.get('/api/threats')
def threats_api():
    denied = auth_required()
    if denied:
        return denied
    pagination, error = _validate_page_args()
    if error:
        return error
    page, limit = pagination
    event_type = request.args.get('event_type')
    if event_type in ('', 'all'):
        event_type = None
    if event_type not in (None, 'call', 'sms', 'url'):
        return bad("'event_type' must be call, sms, or url.")
    risk_category = request.args.get('risk_category')
    if risk_category in ('', 'all'):
        risk_category = None
    if risk_category not in (None, 'SAFE', 'SUSPICIOUS', 'HIGH_RISK', 'UNKNOWN'):
        return bad("'risk_category' must be SAFE, SUSPICIOUS, HIGH_RISK, or UNKNOWN.")
    search = request.args.get('search', '').strip()[:200] or None
    source = request.args.get('source', '').strip()[:64] or None
    sort_by = request.args.get('sort_by', 'created_at').strip()
    if sort_by not in ('created_at', 'event_type', 'risk_score',
                       'risk_category', 'source', 'event_id'):
        return bad("'sort_by' is invalid.")
    sort_dir = request.args.get('sort_dir', 'desc').strip().lower()
    if sort_dir not in ('asc', 'desc'):
        return bad("'sort_dir' must be asc or desc.")
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    date_filter = request.args.get('date')
    if date_filter:
        if start_date or end_date:
            return bad("Use either 'date' or the 'start_date'/'end_date' range.")
        start_date = date_filter
        end_date = date_filter
    parsed_dates = []
    for value in (start_date, end_date):
        if value is not None:
            try:
                parsed_dates.append(datetime.strptime(value, '%Y-%m-%d').date())
            except (TypeError, ValueError):
                return bad("Threat date filters must use YYYY-MM-DD.")
        else:
            parsed_dates.append(None)
    if parsed_dates[0] and parsed_dates[1] and parsed_dates[0] > parsed_dates[1]:
        return bad("'start_date' must not be later than 'end_date'.")
    start = parsed_dates[0].isoformat() if parsed_dates[0] else None
    end = (parsed_dates[1] + timedelta(days=1)).isoformat() if parsed_dates[1] else None
    rows, total = list_unified_threat_events(
        DB,
        limit,
        (page - 1) * limit,
        event_type=event_type,
        risk_category=risk_category,
        search=search,
        start_date=start,
        end_date=end,
        source=source,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )
    return jsonify({
        'items': [_threat_item(row) for row in rows],
        'page': page,
        'per_page': limit,
        'total': total,
    })


@app.get('/api/threats/<event_identifier>')
def threat_detail_api(event_identifier):
    denied = auth_required()
    if denied:
        return denied
    event = get_threat_event(DB, event_identifier)
    if event is None:
        return jsonify({'error': 'Threat event not found.'}), 404
    report = _threat_item(event)
    report['analysis_report'] = event['analysis_report']
    return jsonify(report)


@app.get('/api/notifications')
def notifications_api():
    denied = auth_required()
    if denied:
        return denied
    pagination, error = _validate_page_args()
    if error:
        return error
    page, limit = pagination
    unread = request.args.get('unread', 'false').lower()
    if unread not in ('true', 'false', '1', '0'):
        return bad("'unread' must be true or false.")
    device_id = request.args.get('device_id')
    items, total = threat_notification_service.history(
        limit,
        (page - 1) * limit,
        unread in ('true', '1'),
        device_id,
    )
    for item in items:
        item['notification_id'] = item['notification_uuid'] or item['id']
        item['short_description'] = item['short_description'] or item['body']
        item['is_read'] = bool(item['read_status'])
    return jsonify({'items': items, 'page': page, 'per_page': limit, 'total': total})


@app.post('/api/notifications/<notification_identifier>/read')
def notification_read_api(notification_identifier):
    denied = auth_required()
    if denied:
        return denied
    if not threat_notification_service.mark_read(notification_identifier):
        return jsonify({'error': 'Notification not found.'}), 404
    return jsonify({'notification_id': notification_identifier, 'is_read': True})


@app.delete('/api/notifications/<notification_identifier>')
def notification_clear_api(notification_identifier):
    denied = auth_required()
    if denied:
        return denied
    if not threat_notification_service.clear(notification_identifier):
        return jsonify({'error': 'Notification not found.'}), 404
    return jsonify({'notification_id': notification_identifier, 'cleared': True})

@app.get('/api/analytics/summary')
def analytics_summary_api():
    denied = auth_required()
    if denied:
        return denied
    return jsonify(get_platform_summary(DB))


@app.get('/api/security/report/pdf')
def security_report_pdf_api():
    denied = auth_required()
    if denied:
        return denied
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    if bool(start_date) != bool(end_date):
        return bad("Provide both 'start_date' and 'end_date'.")
    parsed_dates = []
    for value in (start_date, end_date):
        if value is not None:
            try:
                parsed_dates.append(datetime.strptime(value, '%Y-%m-%d').date())
            except ValueError:
                return bad("Report date filters must use YYYY-MM-DD.")
        else:
            parsed_dates.append(None)
    if parsed_dates[0] and parsed_dates[1] and parsed_dates[0] > parsed_dates[1]:
        return bad("'start_date' must not be later than 'end_date'.")
    start = parsed_dates[0].isoformat() if parsed_dates[0] else None
    end = (
        (parsed_dates[1] + timedelta(days=1)).isoformat()
        if parsed_dates[1] else None
    )
    try:
        service = SecurityReportService(DB)
        pdf = service.build_pdf(start, end)
    except (OSError, RuntimeError, TypeError, ValueError,
            ImportError, sqlite3.DatabaseError) as error:
        logger.exception('Security report generation failed (%s).', type(error).__name__)
        return jsonify({
            'error': 'Security report generation failed.',
            'code': 'report_generation_failed',
        }), 500
    from flask import Response
    return Response(
        pdf,
        status=200,
        mimetype='application/pdf',
        headers={
            'Content-Disposition': 'attachment; filename="sentinel-security-report.pdf"',
            'Cache-Control': 'no-store',
        },
    )

@app.errorhandler(404)
def not_found(_): return jsonify({'error': 'Endpoint not found.'}), 404

@app.errorhandler(413)
def request_too_large(_): return jsonify({'error': 'Request body exceeds the configured size limit.'}), 413


@app.get('/')
def defender_dashboard():
    return send_from_directory(FRONTEND_ROOT, 'index.html')


@app.get('/attacker')
def attacker_simulator_page():
    return send_from_directory(FRONTEND_ROOT, 'attacker.html')


@app.get('/auto-protection')
def auto_protection_dashboard_page():
    return send_from_directory(FRONTEND_ROOT, 'auto-protection.html')


@app.get('/<path:frontend_asset>')
def frontend_asset_page(frontend_asset):
    return send_from_directory(FRONTEND_ROOT, frontend_asset)


if __name__ == '__main__':
    # Debug mode is opt-in; keep it disabled by default.
    debug = os.getenv('FLASK_DEBUG', '0').lower() in {'1', 'true', 'yes'}
    app.run(host=os.getenv('FLASK_HOST', '127.0.0.1'),
            port=int(os.getenv('FLASK_PORT', '5000')), debug=debug)
