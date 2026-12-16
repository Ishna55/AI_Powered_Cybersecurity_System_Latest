import sqlite3, json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from contextlib import contextmanager
import uuid
import secrets

@contextmanager
def connect(path):
    Path(path).parent.mkdir(parents=True,exist_ok=True)
    conn=sqlite3.connect(path)
    conn.row_factory=sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db(path):
    with connect(path) as conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS detections (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, detection_type TEXT NOT NULL,
        input_preview TEXT NOT NULL, risk_score INTEGER NOT NULL, risk_level TEXT NOT NULL, result_json TEXT NOT NULL)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, device_id TEXT NOT NULL UNIQUE,
        platform TEXT NOT NULL, app_version TEXT, push_token TEXT, status TEXT NOT NULL DEFAULT 'active',
        last_seen_at TEXT NOT NULL)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS threat_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, device_id TEXT,
        source TEXT NOT NULL, event_type TEXT NOT NULL, input_preview TEXT NOT NULL,
        risk_score INTEGER NOT NULL, risk_level TEXT NOT NULL, result_json TEXT NOT NULL,
        disposition TEXT NOT NULL DEFAULT 'pending',
        FOREIGN KEY(device_id) REFERENCES devices(device_id))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS threat_notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
        event_id INTEGER, device_id TEXT, title TEXT NOT NULL, body TEXT NOT NULL,
        risk_level TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY(event_id) REFERENCES threat_events(id),
        FOREIGN KEY(device_id) REFERENCES devices(device_id))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS automatic_event_dedup (
        idempotency_key TEXT PRIMARY KEY, created_at TEXT NOT NULL, event_id INTEGER NOT NULL,
        FOREIGN KEY(event_id) REFERENCES threat_events(id))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS protection_consents (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, device_id TEXT NOT NULL,
        call_screening INTEGER NOT NULL DEFAULT 0, sms_analysis INTEGER NOT NULL DEFAULT 0,
        link_scanning INTEGER NOT NULL DEFAULT 0, notification_listener INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY(device_id) REFERENCES devices(device_id))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS protection_settings (
        id INTEGER PRIMARY KEY CHECK(id = 1), enabled INTEGER NOT NULL DEFAULT 0,
        calls_enabled INTEGER NOT NULL DEFAULT 1, sms_enabled INTEGER NOT NULL DEFAULT 1,
        urls_enabled INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS correlated_incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT, incident_uuid TEXT NOT NULL UNIQUE,
        incident_type TEXT NOT NULL, correlation_digest TEXT NOT NULL,
        summary TEXT NOT NULL, event_ids TEXT NOT NULL,
        occurrence_count INTEGER NOT NULL, first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        UNIQUE(incident_type, correlation_digest))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS device_connections (
        device_id TEXT PRIMARY KEY, platform TEXT NOT NULL, status TEXT NOT NULL,
        connected_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
        FOREIGN KEY(device_id) REFERENCES devices(device_id))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS system_metadata (
        key TEXT PRIMARY KEY, value TEXT NOT NULL)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS auto_protection_events (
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
        processing_status TEXT NOT NULL,
        event_details_json TEXT,
        FOREIGN KEY(event_uuid) REFERENCES threat_events(event_uuid))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS threat_intelligence_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id INTEGER,
        indicator_type TEXT NOT NULL,
        normalized_indicator TEXT NOT NULL,
        provider TEXT NOT NULL,
        verdict TEXT NOT NULL,
        confidence REAL,
        status TEXT NOT NULL,
        details_json TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        FOREIGN KEY(event_id) REFERENCES threat_events(id))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS device_security_assessments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        assessment_uuid TEXT NOT NULL UNIQUE,
        device_id TEXT NOT NULL,
        assessed_at TEXT NOT NULL,
        platform_release TEXT,
        sdk_level INTEGER,
        security_patch TEXT,
        app_version TEXT,
        status TEXT NOT NULL,
        apps_reviewed INTEGER NOT NULL DEFAULT 0,
        result_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(device_id) REFERENCES devices(device_id))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS device_security_findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        assessment_id INTEGER NOT NULL,
        device_id TEXT NOT NULL,
        app_name TEXT,
        permissions_json TEXT NOT NULL,
        combination TEXT,
        reason TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        recommended_action TEXT NOT NULL,
        FOREIGN KEY(assessment_id) REFERENCES device_security_assessments(id),
        FOREIGN KEY(device_id) REFERENCES devices(device_id))''')
        conn.execute(
            '''INSERT OR IGNORE INTO system_metadata(key, value)
            VALUES('correlation_salt', ?)''',
            (secrets.token_hex(32),),
        )
        _add_columns(conn, 'threat_events', {
            'event_uuid': 'TEXT',
            'source_platform': 'TEXT',
            'detection_result': 'TEXT',
            'risk_category': 'TEXT',
            'detection_reason': 'TEXT',
            'processing_status': "TEXT NOT NULL DEFAULT 'processed'",
            'score_value': 'REAL',
            'idempotency_key': 'TEXT',
            'analysis_record_id': 'INTEGER',
        })
        _add_columns(conn, 'threat_notifications', {
            'notification_uuid': 'TEXT',
            'event_uuid': 'TEXT',
            'threat_type': 'TEXT',
            'short_description': 'TEXT',
            'recommended_action': 'TEXT',
            'read_status': 'INTEGER NOT NULL DEFAULT 0',
            'deduplication_key': 'TEXT',
        })
        _add_columns(conn, 'auto_protection_events', {
            'event_details_json': 'TEXT',
        })
        conn.execute('''UPDATE threat_events SET source_platform=source
        WHERE source_platform IS NULL''')
        conn.execute('''UPDATE threat_events SET risk_category=CASE
        WHEN risk_level='High' THEN 'HIGH_RISK'
        WHEN risk_level='Medium' THEN 'SUSPICIOUS'
        WHEN risk_level='Low' THEN 'SAFE'
        ELSE 'UNKNOWN' END WHERE risk_category IS NULL''')
        conn.execute('''UPDATE threat_events SET score_value=risk_score
        WHERE score_value IS NULL AND risk_level IN ('High','Medium','Low')''')
        for row in conn.execute(
            'SELECT id FROM threat_events WHERE event_uuid IS NULL'
        ).fetchall():
            conn.execute(
                'UPDATE threat_events SET event_uuid=? WHERE id=?',
                (str(uuid.uuid4()), row['id']),
            )
        conn.execute('''INSERT OR IGNORE INTO protection_settings
        (id, enabled, calls_enabled, sms_enabled, urls_enabled, updated_at)
        VALUES(1, 0, 1, 1, 1, ?)''', (datetime.now(timezone.utc).isoformat(),))
        conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_events_created ON threat_events(created_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_events_device ON threat_events(device_id)')
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_threat_events_uuid ON threat_events(event_uuid)')
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_threat_events_idempotency ON threat_events(idempotency_key) WHERE idempotency_key IS NOT NULL')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_events_type_category ON threat_events(event_type, risk_category, created_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_notifications_event ON threat_notifications(event_id)')
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_notifications_uuid ON threat_notifications(notification_uuid) WHERE notification_uuid IS NOT NULL')
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_notifications_dedup ON threat_notifications(deduplication_key) WHERE deduplication_key IS NOT NULL')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_notifications_read_created ON threat_notifications(read_status, created_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_automatic_event_dedup_created ON automatic_event_dedup(created_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON correlated_incidents(last_seen_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_ti_indicator_provider ON threat_intelligence_checks(indicator_type, normalized_indicator, provider)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_ti_checked_at ON threat_intelligence_checks(checked_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_device_security_device ON device_security_assessments(device_id, assessed_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_device_security_findings_assessment ON device_security_findings(assessment_id)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_auto_protection_events_received ON auto_protection_events(received_at)')


def save_auto_protection_event(path, event_uuid, scenario, event_type, source,
                               risk_score, threat_level, classification, analysis,
                               recommended_action, processing_status,
                               event_details=None):
    received_at = datetime.now(timezone.utc).isoformat()
    details_json = (
        json.dumps(event_details, ensure_ascii=False)
        if event_details is not None else None
    )
    with connect(path) as conn:
        conn.execute(
            '''INSERT INTO auto_protection_events(
            event_uuid, scenario, event_type, source, received_at, risk_score,
            threat_level, classification, analysis, recommended_action,
            processing_status, event_details_json)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)''',
            (event_uuid, scenario, event_type, source, received_at, risk_score,
             threat_level, classification[:500], analysis[:4000],
             recommended_action[:2000], processing_status[:32], details_json),
        )
    return received_at


def list_auto_protection_events(path, limit=20, offset=0):
    limit = max(1, min(100, int(limit)))
    offset = max(0, int(offset))
    with connect(path) as conn:
        rows = conn.execute(
            '''SELECT event_uuid, scenario, event_type, source, received_at,
            risk_score, threat_level, classification, analysis,
            recommended_action, processing_status, event_details_json
            FROM auto_protection_events
            ORDER BY received_at DESC, id DESC LIMIT ? OFFSET ?''',
            (limit, offset),
        ).fetchall()
        total = conn.execute(
            'SELECT COUNT(*) FROM auto_protection_events'
        ).fetchone()[0]
    items = []
    for row in rows:
        item = dict(row)
        details_json = item.pop('event_details_json')
        item['details'] = json.loads(details_json) if details_json else None
        items.append(item)
    return items, total


def count_auto_protection_threats(path):
    with connect(path) as conn:
        return conn.execute(
            '''SELECT COUNT(*) FROM auto_protection_events
            WHERE threat_level IN ('Medium', 'High', 'Critical')'''
        ).fetchone()[0]


def mark_auto_protection_simulator_seen(path):
    seen_at = datetime.now(timezone.utc).isoformat()
    with connect(path) as conn:
        conn.execute(
            '''INSERT INTO system_metadata(key, value)
            VALUES('auto_protection_simulator_last_seen', ?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value''',
            (seen_at,),
        )
    return seen_at


def get_auto_protection_simulator_last_seen(path):
    with connect(path) as conn:
        row = conn.execute(
            '''SELECT value FROM system_metadata
            WHERE key='auto_protection_simulator_last_seen' '''
        ).fetchone()
    return row['value'] if row else None


def _add_columns(conn, table, columns):
    existing = {row['name'] for row in conn.execute(f'PRAGMA table_info({table})')}
    for name, declaration in columns.items():
        if name not in existing:
            conn.execute(f'ALTER TABLE {table} ADD COLUMN {name} {declaration}')


def save_device_security_assessment(path, device_id, assessed_at,
                                    platform_release=None, sdk_level=None,
                                    security_patch=None, app_version=None,
                                    status='Unknown', apps_reviewed=0,
                                    result=None, findings=None):
    now = datetime.now(timezone.utc).isoformat()
    assessment_uuid = str(uuid.uuid4())
    result = result or {}
    findings = findings or []
    with connect(path) as conn:
        cur = conn.execute(
            '''INSERT INTO device_security_assessments(
            assessment_uuid, device_id, assessed_at, platform_release, sdk_level,
            security_patch, app_version, status, apps_reviewed, result_json, created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)''',
            (assessment_uuid, device_id, assessed_at, platform_release, sdk_level,
             security_patch, app_version, status, max(0, int(apps_reviewed)),
             json.dumps(result, ensure_ascii=False), now),
        )
        assessment_id = cur.lastrowid
        for finding in findings[:100]:
            conn.execute(
                '''INSERT INTO device_security_findings(
                assessment_id, device_id, app_name, permissions_json, combination,
                reason, risk_level, recommended_action)
                VALUES(?,?,?,?,?,?,?,?)''',
                (assessment_id, device_id,
                 str(finding.get('app_name') or '')[:200],
                 json.dumps(finding.get('permissions') or [], ensure_ascii=False),
                 str(finding.get('combination') or '')[:500],
                 str(finding.get('reason') or '')[:2000],
                 str(finding.get('risk_level') or 'Unknown')[:32],
                 str(finding.get('recommended_action') or '')[:2000]),
            )
    return assessment_uuid


def get_device_security_assessment(path, device_id):
    with connect(path) as conn:
        row = conn.execute(
            '''SELECT * FROM device_security_assessments
            WHERE device_id=? ORDER BY assessed_at DESC, id DESC LIMIT 1''',
            (device_id,),
        ).fetchone()
        if row is None:
            return None
        assessment = dict(row)
        findings = conn.execute(
            '''SELECT app_name, permissions_json, combination, reason,
            risk_level, recommended_action
            FROM device_security_findings
            WHERE assessment_id=? ORDER BY id''',
            (assessment['id'],),
        ).fetchall()
    assessment['result'] = json.loads(assessment.pop('result_json') or '{}')
    assessment['findings'] = []
    for row in findings:
        item = dict(row)
        item['permissions'] = json.loads(item.pop('permissions_json') or '[]')
        assessment['findings'].append(item)
    return assessment


def get_device_security_findings(path, device_id, limit=100):
    limit = max(1, min(100, int(limit)))
    with connect(path) as conn:
        rows = conn.execute(
            '''SELECT f.app_name, f.permissions_json, f.combination,
            f.reason, f.risk_level, f.recommended_action, a.assessed_at
            FROM device_security_findings f
            JOIN device_security_assessments a ON a.id=f.assessment_id
            WHERE f.device_id=? ORDER BY a.assessed_at DESC, f.id LIMIT ?''',
            (device_id, limit),
        ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        item['permissions'] = json.loads(item.pop('permissions_json') or '[]')
        items.append(item)
    return items


def get_device_security_summary(path):
    with connect(path) as conn:
        devices = conn.execute(
            '''SELECT d.device_id, d.platform, d.status, d.last_seen_at,
            a.assessment_uuid, a.assessed_at, a.status AS assessment_status,
            a.apps_reviewed,
            (SELECT COUNT(*) FROM device_security_findings f
             WHERE f.assessment_id=a.id) AS finding_count
            FROM devices d
            LEFT JOIN device_security_assessments a ON a.id=(
                SELECT id FROM device_security_assessments
                WHERE device_id=d.device_id ORDER BY assessed_at DESC,id DESC LIMIT 1
            )
            WHERE d.platform='web' ORDER BY d.last_seen_at DESC'''
        ).fetchall()
        connected_count = conn.execute(
            "SELECT COUNT(*) FROM devices WHERE platform='web' AND status='active'"
        ).fetchone()[0]
    return {
        'connected_devices': connected_count,
        'devices': [dict(row) for row in devices],
    }


def delete_device_security_assessment(path, device_id):
    with connect(path) as conn:
        ids = [
            row['id'] for row in conn.execute(
                'SELECT id FROM device_security_assessments WHERE device_id=?',
                (device_id,),
            ).fetchall()
        ]
        if not ids:
            return 0
        placeholders = ','.join('?' for _ in ids)
        conn.execute(
            f'DELETE FROM device_security_findings WHERE assessment_id IN ({placeholders})',
            ids,
        )
        cur = conn.execute(
            'DELETE FROM device_security_assessments WHERE device_id=?',
            (device_id,),
        )
    return cur.rowcount


def get_correlation_salt(path):
    with connect(path) as conn:
        row = conn.execute(
            "SELECT value FROM system_metadata WHERE key='correlation_salt'"
        ).fetchone()
    return row['value']


def _redact_sensitive_result(value):
    private_keys = {
        'message', 'text', 'sms', 'sender', 'phone_number', 'normalized_digits',
        'url', 'raw_url', 'content', 'body',
    }
    if isinstance(value, dict):
        return {
            key: _redact_sensitive_result(item)
            for key, item in value.items()
            if key.lower() not in private_keys
        }
    if isinstance(value, list):
        return [_redact_sensitive_result(item) for item in value]
    return value


def save_detection(path,kind,preview,result):
    raw_score = result.get('risk_score')
    legacy_score = (
        int(raw_score) if isinstance(raw_score, (int, float))
        and not isinstance(raw_score, bool)
        else 0
    )
    with connect(path) as conn:
        cur=conn.execute('INSERT INTO detections(created_at,detection_type,input_preview,risk_score,risk_level,result_json) VALUES(?,?,?,?,?,?)',
        (datetime.now(timezone.utc).isoformat(),kind,preview,legacy_score,result.get('risk_level','Unknown'),json.dumps(_redact_sensitive_result(result),ensure_ascii=False)))
        return cur.lastrowid

def get_recent_detections(path,limit=20):
    with connect(path) as conn:
        rows=conn.execute('SELECT id,created_at,detection_type,input_preview,risk_score,risk_level FROM detections ORDER BY id DESC LIMIT ?', (limit,)).fetchall()
    return [dict(row) for row in rows]

def register_device(path, device_id, platform='web', app_version=None, push_token=None):
    now = datetime.now(timezone.utc).isoformat()
    with connect(path) as conn:
        conn.execute('''INSERT INTO devices(created_at, device_id, platform, app_version, push_token, status, last_seen_at)
        VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(device_id) DO UPDATE SET platform=excluded.platform,
        app_version=excluded.app_version, push_token=excluded.push_token,
        status='active', last_seen_at=excluded.last_seen_at''',
        (now, device_id, platform, app_version, push_token, 'active', now))
        conn.execute('''INSERT INTO device_connections
        (device_id, platform, status, connected_at, last_seen_at)
        VALUES(?, ?, 'connected', ?, ?)
        ON CONFLICT(device_id) DO UPDATE SET platform=excluded.platform,
        status='connected', last_seen_at=excluded.last_seen_at''',
        (device_id, platform, now, now))
    return {'device_id': device_id, 'registered': True}


def save_unified_threat_event(path, event_uuid, device_id, source, source_platform,
                              event_type,
                              preview, result, risk_level, risk_category,
                              score_value, detection_result, detection_reason,
                              processing_status='processed', idempotency_key=None,
                              analysis_record_id=None):
    now = datetime.now(timezone.utc).isoformat()
    legacy_score = int(score_value) if score_value is not None else 0
    with connect(path) as conn:
        if idempotency_key:
            if event_type == 'sms':
                cutoff = (
                    datetime.now(timezone.utc) - timedelta(hours=24)
                ).isoformat()
                conn.execute(
                    '''UPDATE threat_events SET idempotency_key=NULL
                    WHERE idempotency_key=? AND event_type='sms' AND created_at<?''',
                    (idempotency_key, cutoff),
                )
            existing = conn.execute(
                'SELECT id, event_uuid FROM threat_events WHERE idempotency_key=?',
                (idempotency_key,),
            ).fetchone()
            if existing:
                return existing['id'], existing['event_uuid'], True

        cur = conn.execute('''INSERT INTO threat_events(
        created_at, device_id, source, source_platform, event_type, input_preview,
        risk_score, score_value, risk_level, risk_category, detection_result,
        detection_reason, result_json, processing_status, event_uuid,
        idempotency_key, analysis_record_id, disposition)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING''',
        (now, device_id, source, source_platform, event_type, preview[:1000],
         legacy_score, score_value, risk_level, risk_category, detection_result,
         detection_reason, json.dumps(result, ensure_ascii=False), processing_status,
         event_uuid, idempotency_key, analysis_record_id, 'pending'))
        if cur.rowcount == 0 and idempotency_key:
            existing = conn.execute(
                'SELECT id, event_uuid FROM threat_events WHERE idempotency_key=?',
                (idempotency_key,),
            ).fetchone()
            if existing:
                return existing['id'], existing['event_uuid'], True
        event_id = cur.lastrowid
        if idempotency_key and event_type == 'sms':
            conn.execute(
                '''INSERT OR IGNORE INTO automatic_event_dedup
                (idempotency_key, created_at, event_id) VALUES(?,?,?)''',
                (idempotency_key, now, event_id),
            )
        return event_id, event_uuid, False


def get_threat_event(path, event_identifier):
    with connect(path) as conn:
        row = conn.execute(
            '''SELECT id, event_uuid, created_at, device_id, source, source_platform,
            event_type, input_preview, risk_score, score_value, risk_level,
            risk_category, detection_result, detection_reason, processing_status,
            result_json, disposition
            FROM threat_events WHERE event_uuid=?''',
            (str(event_identifier),),
        ).fetchone()
        if row is None and str(event_identifier).isdigit():
            row = conn.execute(
                '''SELECT id, event_uuid, created_at, device_id, source, source_platform,
                event_type, input_preview, risk_score, score_value, risk_level,
                risk_category, detection_result, detection_reason, processing_status,
                result_json, disposition
                FROM threat_events WHERE id=?''',
                (int(event_identifier),),
            ).fetchone()
    if row is None:
        return None
    result = dict(row)
    result['record_id'] = result.pop('id')
    result['risk_score'] = result.pop('score_value')
    result['analysis_report'] = json.loads(result.pop('result_json'))
    return result


def list_unified_threat_events(path, limit=20, offset=0, event_type=None,
                               risk_category=None, search=None, start_date=None,
                               end_date=None, source=None, sort_by='created_at',
                               sort_dir='desc'):
    clauses = []
    values = []
    if event_type:
        aliases = {
            'call': ('call', 'incoming_call'),
            'sms': ('sms', 'message', 'incoming_sms'),
            'url': ('url', 'link', 'shared_url'),
        }
        event_types = aliases.get(event_type, (event_type,))
        clauses.append('event_type IN (' + ','.join('?' for _ in event_types) + ')')
        values.extend(event_types)
    if risk_category:
        clauses.append('risk_category=?')
        values.append(risk_category)
    if search:
        term = f'%{search}%'
        clauses.append('''(event_uuid LIKE ? OR event_type LIKE ? OR risk_category LIKE ?
        OR source_platform LIKE ? OR source LIKE ? OR detection_result LIKE ? OR detection_reason LIKE ?)''')
        values.extend([term] * 7)
    if source:
        clauses.append('source=?')
        values.append(source[:64])
    if start_date:
        clauses.append('created_at>=?')
        values.append(start_date)
    if end_date:
        clauses.append('created_at<?')
        values.append(end_date)
    where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
    sort_columns = {
        'created_at': 'created_at',
        'event_type': 'event_type',
        'risk_score': 'COALESCE(score_value,risk_score)',
        'risk_category': 'risk_category',
        'source': 'source_platform',
        'event_id': 'event_uuid',
    }
    order_column = sort_columns.get(sort_by, 'created_at')
    order_direction = 'ASC' if sort_dir.lower() == 'asc' else 'DESC'
    with connect(path) as conn:
        rows = conn.execute(
            f'''SELECT id, event_uuid, created_at, device_id, source, source_platform,
            event_type, input_preview, risk_score, score_value, risk_level,
            risk_category, detection_result, detection_reason, processing_status,
            disposition FROM threat_events{where}
            ORDER BY {order_column} {order_direction}, id DESC LIMIT ? OFFSET ?''',
            (*values, limit, offset),
        ).fetchall()
        total = conn.execute(
            f'SELECT COUNT(*) FROM threat_events{where}', values
        ).fetchone()[0]
    return [dict(row) for row in rows], total


def save_correlated_incident(path, incident_type, correlation_digest, summary,
                             event_uuid, event_id):
    now = datetime.now(timezone.utc).isoformat()
    incident_uuid = str(uuid.uuid4())
    with connect(path) as conn:
        row = conn.execute(
            '''SELECT id, incident_uuid, event_ids, occurrence_count
            FROM correlated_incidents WHERE incident_type=? AND correlation_digest=?''',
            (incident_type, correlation_digest),
        ).fetchone()
        if row is None:
            event_ids = [event_uuid]
            conn.execute(
                '''INSERT INTO correlated_incidents
                (incident_uuid, incident_type, correlation_digest, summary, event_ids,
                occurrence_count, first_seen_at, last_seen_at)
                VALUES(?,?,?,?,?,?,?,?)''',
                (incident_uuid, incident_type, correlation_digest, summary,
                 json.dumps(event_ids), 1, now, now),
            )
            return {'incident_uuid': incident_uuid, 'created': True,
                    'event_count': 1}
        event_ids = json.loads(row['event_ids'])
        if event_uuid in event_ids:
            return {'incident_uuid': row['incident_uuid'], 'created': False,
                    'event_count': row['occurrence_count']}
        event_ids.append(event_uuid)
        count = len(event_ids)
        conn.execute(
            '''UPDATE correlated_incidents SET event_ids=?, occurrence_count=?,
            last_seen_at=? WHERE id=?''',
            (json.dumps(event_ids), count, now, row['id']),
        )
        return {'incident_uuid': row['incident_uuid'], 'created': False,
                'event_count': count}


def save_unified_notification(path, event_id, event_uuid, device_id, threat_type,
                              risk_level, title, description, recommended_action,
                              deduplication_key):
    now = datetime.now(timezone.utc).isoformat()
    notification_uuid = str(uuid.uuid4())
    with connect(path) as conn:
        conn.execute('''INSERT INTO threat_notifications(
        created_at, event_id, event_uuid, device_id, title, body, risk_level,
        delivered, notification_uuid, threat_type, short_description,
        recommended_action, read_status, deduplication_key)
        VALUES(?,?,?,?,?,?,?,0,?,?,?,?,0,?) ON CONFLICT DO NOTHING''',
        (now, event_id, event_uuid, device_id, title, description, risk_level,
         notification_uuid, threat_type, description, recommended_action,
         deduplication_key))
        row = conn.execute(
            'SELECT id, notification_uuid FROM threat_notifications WHERE deduplication_key=?',
            (deduplication_key,),
        ).fetchone()
    return row['id'], row['notification_uuid']


def list_unified_notifications(path, limit=20, offset=0, unread_only=False,
                               device_id=None):
    clauses = []
    values = []
    if unread_only:
        clauses.append('read_status=0')
    if device_id:
        clauses.append('device_id=?')
        values.append(device_id)
    where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
    with connect(path) as conn:
        rows = conn.execute(
            f'''SELECT id, notification_uuid, event_id, event_uuid, device_id,
            created_at, title, body, short_description, threat_type, risk_level,
            recommended_action, read_status FROM threat_notifications{where}
            ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?''',
            (*values, limit, offset),
        ).fetchall()
        total = conn.execute(
            f'SELECT COUNT(*) FROM threat_notifications{where}', values
        ).fetchone()[0]
    return [dict(row) for row in rows], total


def mark_notification_read(path, notification_identifier):
    with connect(path) as conn:
        row = conn.execute(
            'SELECT id FROM threat_notifications WHERE notification_uuid=?',
            (str(notification_identifier),),
        ).fetchone()
        if row is None and str(notification_identifier).isdigit():
            row = conn.execute(
                'SELECT id FROM threat_notifications WHERE id=?',
                (int(notification_identifier),),
            ).fetchone()
        if row is None:
            return False
        conn.execute(
            'UPDATE threat_notifications SET read_status=1 WHERE id=?',
            (row['id'],),
        )
    return True


def clear_notification(path, notification_identifier):
    with connect(path) as conn:
        cur = conn.execute(
            'DELETE FROM threat_notifications WHERE notification_uuid=?',
            (str(notification_identifier),),
        )
        if cur.rowcount == 0 and str(notification_identifier).isdigit():
            cur = conn.execute(
                'DELETE FROM threat_notifications WHERE id=?',
                (int(notification_identifier),),
            )
    return cur.rowcount > 0


def get_advanced_analytics(path, start_date=None, end_date=None,
                           event_type=None, risk_category=None, source=None,
                           granularity='daily'):
    """Aggregate actual threat_events and unlinked legacy detections with filters."""
    clauses = []
    values = []
    if start_date:
        clauses.append('created_at>=?')
        values.append(start_date)
    if end_date:
        clauses.append('created_at<?')
        values.append(end_date)
    if event_type:
        aliases = {
            'call': ('call', 'incoming_call', 'phone'),
            'sms': ('sms', 'message', 'incoming_sms', 'shared_message'),
            'url': ('url', 'link', 'shared_url'),
        }
        types = aliases.get(event_type, (event_type,))
        clauses.append('event_type IN (' + ','.join('?' for _ in types) + ')')
        values.extend(types)
    if risk_category:
        clauses.append('risk_category=?')
        values.append(risk_category)
    if source:
        clauses.append('source=?')
        values.append(source[:64])
    where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''

    union_sql = '''SELECT created_at, event_type, source,
        COALESCE(risk_category,
            CASE risk_level WHEN 'High' THEN 'HIGH_RISK'
                            WHEN 'Medium' THEN 'SUSPICIOUS'
                            WHEN 'Low' THEN 'SAFE'
                            ELSE 'UNKNOWN' END) AS risk_category,
        CASE risk_level WHEN 'High' THEN 'High'
                        WHEN 'Medium' THEN 'Medium'
                        WHEN 'Low' THEN 'Low'
                        ELSE 'Unknown' END AS risk_level,
        COALESCE(score_value, risk_score) AS risk_score
        FROM threat_events
        WHERE 1=1
        UNION ALL
        SELECT d.created_at,
            CASE d.detection_type WHEN 'message' THEN 'sms'
                                  WHEN 'phone' THEN 'call'
                                  ELSE d.detection_type END AS event_type,
            'legacy' AS source,
            CASE d.risk_level WHEN 'High' THEN 'HIGH_RISK'
                              WHEN 'Medium' THEN 'SUSPICIOUS'
                              WHEN 'Low' THEN 'SAFE'
                              ELSE 'UNKNOWN' END AS risk_category,
            d.risk_level AS risk_level,
            d.risk_score AS risk_score
        FROM detections d
        WHERE NOT EXISTS (
            SELECT 1 FROM threat_events e WHERE e.analysis_record_id=d.id
        )'''
    filtered_sql = f'SELECT * FROM ({union_sql}){where}'
    with connect(path) as conn:
        rows = conn.execute(filtered_sql, values).fetchall()
        unread = conn.execute(
            'SELECT COUNT(*) FROM threat_notifications WHERE COALESCE(read_status,0)=0'
        ).fetchone()[0]
        protection = get_protection_status(path)
        provider_rows = conn.execute(
            '''SELECT verdict, status, provider
               FROM threat_intelligence_checks'''
        ).fetchall()

    categories = {'SAFE': 0, 'SUSPICIOUS': 0, 'HIGH_RISK': 0, 'UNKNOWN': 0}
    types = {'call': 0, 'sms': 0, 'url': 0}
    risk_levels = {'Low': 0, 'Medium': 0, 'High': 0, 'Unknown': 0}
    trend = {}
    top = {}
    for row in rows:
        category = row['risk_category'] if row['risk_category'] in categories else 'UNKNOWN'
        categories[category] += 1
        kind = row['event_type']
        if kind in ('call', 'incoming_call', 'phone'):
            types['call'] += 1
        elif kind in ('sms', 'message', 'incoming_sms', 'shared_message'):
            types['sms'] += 1
        elif kind in ('url', 'link', 'shared_url'):
            types['url'] += 1
        level = row['risk_level'] if row['risk_level'] in risk_levels else 'Unknown'
        risk_levels[level] += 1

        created = str(row['created_at'] or '')
        date = created[:10]
        if granularity == 'weekly':
            try:
                parsed = datetime.strptime(date, '%Y-%m-%d').date()
                date = (parsed - timedelta(days=parsed.weekday())).isoformat()
            except ValueError:
                date = 'unknown'
        elif granularity == 'monthly':
            date = date[:7]
        trend.setdefault(date, {'activities': 0, 'threats': 0})
        trend[date]['activities'] += 1
        if category in ('SUSPICIOUS', 'HIGH_RISK'):
            trend[date]['threats'] += 1
        if category in ('SUSPICIOUS', 'HIGH_RISK'):
            label = row['detection_result'] if 'detection_result' in row.keys() else None
            top_key = label or category
            top[top_key] = top.get(top_key, 0) + 1

    provider_malicious = sum(
        1 for row in provider_rows if row['verdict'] in ('malicious', 'high_risk')
    )
    provider_unknown = sum(
        1 for row in provider_rows if row['verdict'] == 'unknown'
    )
    provider_failures = sum(
        1 for row in provider_rows if row['status'] in ('error', 'unavailable')
    )
    provider_names = sorted({row['provider'] for row in provider_rows})
    return {
        'filters': {
            'start_date': start_date,
            'end_date': end_date,
            'event_type': event_type,
            'risk_category': risk_category,
            'source': source,
            'granularity': granularity,
        },
        'overview': {
            'total_events': len(rows),
            'safe': categories['SAFE'],
            'suspicious': categories['SUSPICIOUS'],
            'high_risk': categories['HIGH_RISK'],
            'unknown': categories['UNKNOWN'],
            'calls': types['call'],
            'sms': types['sms'],
            'urls': types['url'],
            'unread_alerts': unread,
            'auto_protection': protection,
        },
        'threat_distribution': categories,
        'threat_types': types,
        'risk_distribution': risk_levels,
        'trend': [{'date': key, **trend[key]} for key in sorted(trend)],
        'top_threats': [
            {'category': key, 'count': value}
            for key, value in sorted(top.items(), key=lambda item: (-item[1], item[0]))[:10]
        ],
        'threat_intelligence': {
            'total_checks': len(provider_rows),
            'malicious_indicators': provider_malicious,
            'unknown_indicators': provider_unknown,
            'provider_failures': provider_failures,
            'providers': provider_names,
        },
    }


def get_security_counts(path):
    with connect(path) as conn:
        event_rows = conn.execute(
            '''SELECT event_type,
            COALESCE(risk_category, CASE risk_level WHEN 'High' THEN 'HIGH_RISK'
                WHEN 'Medium' THEN 'SUSPICIOUS' WHEN 'Low' THEN 'SAFE'
                ELSE 'UNKNOWN' END) AS category,
            COUNT(*) AS count FROM threat_events GROUP BY event_type, category'''
        ).fetchall()
        detection_rows = conn.execute(
            '''SELECT detection_type,
            CASE risk_level WHEN 'High' THEN 'HIGH_RISK'
                WHEN 'Medium' THEN 'SUSPICIOUS' WHEN 'Low' THEN 'SAFE'
                ELSE 'UNKNOWN' END AS category,
            COUNT(*) AS count FROM detections d WHERE NOT EXISTS (
            SELECT 1 FROM threat_events e WHERE e.analysis_record_id=d.id)
            GROUP BY detection_type, category'''
        ).fetchall()
        seven_days_ago = (
            datetime.now(timezone.utc) - timedelta(days=6)
        ).date().isoformat()
        trend_rows = conn.execute(
            '''SELECT day, SUM(count) AS count, SUM(threats) AS threats FROM (
            SELECT substr(created_at,1,10) AS day, COUNT(*) AS count,
            SUM(CASE WHEN risk_category IN ('SUSPICIOUS','HIGH_RISK') THEN 1 ELSE 0 END) AS threats
            FROM threat_events WHERE created_at>=? GROUP BY day
            UNION ALL
            SELECT substr(created_at,1,10) AS day, COUNT(*) AS count,
            SUM(CASE WHEN risk_level IN ('Medium','High') THEN 1 ELSE 0 END) AS threats
            FROM detections d WHERE created_at>=? AND NOT EXISTS (
            SELECT 1 FROM threat_events e WHERE e.analysis_record_id=d.id)
            GROUP BY day
            ) GROUP BY day ORDER BY day''',
            (seven_days_ago, seven_days_ago),
        ).fetchall()
        incident_count = conn.execute(
            'SELECT COUNT(*) FROM correlated_incidents WHERE occurrence_count>=2'
        ).fetchone()[0]
    categories = {'SAFE': 0, 'SUSPICIOUS': 0, 'HIGH_RISK': 0, 'UNKNOWN': 0}
    activity_types = {'call': 0, 'sms': 0, 'url': 0}
    by_risk = {'Low': 0, 'Medium': 0, 'High': 0, 'Unknown': 0}
    for row in event_rows:
        category = row['category'] if row['category'] in categories else 'UNKNOWN'
        categories[category] += row['count']
        kind = row['event_type']
        if kind in ('call', 'incoming_call'):
            activity_types['call'] += row['count']
        elif kind in ('sms', 'message', 'incoming_sms'):
            activity_types['sms'] += row['count']
        elif kind in ('url', 'link', 'shared_url'):
            activity_types['url'] += row['count']
        by_risk[{'SAFE': 'Low', 'SUSPICIOUS': 'Medium',
                 'HIGH_RISK': 'High'}.get(category, 'Unknown')] += row['count']
    for row in detection_rows:
        category = row['category'] if row['category'] in categories else 'UNKNOWN'
        categories[category] += row['count']
        kind = row['detection_type']
        if kind in ('message', 'shared_message'):
            activity_types['sms'] += row['count']
        elif kind == 'url':
            activity_types['url'] += row['count']
        elif kind == 'phone':
            activity_types['call'] += row['count']
        by_risk[{'SAFE': 'Low', 'SUSPICIOUS': 'Medium',
                 'HIGH_RISK': 'High'}.get(category, 'Unknown')] += row['count']
    trends = {row['day']: {'activities': row['count'], 'threats': row['threats']}
              for row in trend_rows}
    for offset in range(7):
        day = (datetime.now(timezone.utc).date() - timedelta(days=6 - offset)).isoformat()
        trends.setdefault(day, {'activities': 0, 'threats': 0})
    return {
        'categories': categories,
        'risk_levels': by_risk,
        'activity_types': activity_types,
        'daily_trends': [{'date': day, **trends[day]} for day in sorted(trends)],
        'incidents': incident_count,
    }


def get_security_overview(path):
    counts = get_security_counts(path)
    protection = get_protection_status(path)
    activities = counts['categories']
    return {
        'protection': protection,
        'analysed': counts['activity_types'],
        'counts': {
            'total_threats': activities['SUSPICIOUS'] + activities['HIGH_RISK'],
            'high_risk': activities['HIGH_RISK'],
            'suspicious': activities['SUSPICIOUS'],
            'safe': activities['SAFE'],
            'unknown': activities['UNKNOWN'],
            'incidents': counts['incidents'],
        },
        'last_seven_days': counts['daily_trends'],
    }

def save_threat_event(path, device_id, source, event_type, preview, result,
                      disposition='pending'):
    now = datetime.now(timezone.utc).isoformat()
    with connect(path) as conn:
        cur = conn.execute('''INSERT INTO threat_events(created_at,device_id,source,event_type,
        input_preview,risk_score,risk_level,result_json,disposition)
        VALUES(?,?,?,?,?,?,?,?,?)''',
        (now, device_id, source, event_type, preview[:1000],
         int(result.get('risk_score', 0)), result.get('risk_level', 'Unknown'),
         json.dumps(result, ensure_ascii=False), disposition))
        event_id = cur.lastrowid
    return event_id

def save_automatic_threat_event(path, device_id, source, event_type, result,
                                idempotency_key, retention_hours=24):
    now = datetime.now(timezone.utc)
    now_text = now.isoformat()
    cutoff = (now - timedelta(hours=retention_hours)).isoformat()
    preview = 'Incoming SMS (content not retained)'
    with connect(path) as conn:
        conn.execute('DELETE FROM automatic_event_dedup WHERE created_at < ?', (cutoff,))
        existing = conn.execute(
            'SELECT event_id FROM automatic_event_dedup WHERE idempotency_key=?',
            (idempotency_key,),
        ).fetchone()
        if existing:
            return existing['event_id'], True

        cur = conn.execute('''INSERT INTO threat_events(created_at,device_id,source,event_type,
        input_preview,risk_score,risk_level,result_json,disposition)
        VALUES(?,?,?,?,?,?,?,?,?)''',
        (now_text, device_id, source, event_type, preview,
         int(result.get('risk_score', 0)), result.get('risk_level', 'Unknown'),
         json.dumps(result, ensure_ascii=False), 'pending'))
        event_id = cur.lastrowid
        conn.execute(
            'INSERT INTO automatic_event_dedup(idempotency_key,created_at,event_id) VALUES(?,?,?)',
            (idempotency_key, now_text, event_id),
        )
    return event_id, False

def get_automatic_event_id(path, idempotency_key, retention_hours=24):
    cutoff = (
        datetime.now(timezone.utc) - timedelta(hours=retention_hours)
    ).isoformat()
    with connect(path) as conn:
        conn.execute('DELETE FROM automatic_event_dedup WHERE created_at < ?', (cutoff,))
        row = conn.execute(
            'SELECT event_id FROM automatic_event_dedup WHERE idempotency_key=?',
            (idempotency_key,),
        ).fetchone()
    return row['event_id'] if row else None

def get_threat_event_result(path, event_id):
    with connect(path) as conn:
        row = conn.execute(
            'SELECT result_json FROM threat_events WHERE id=?', (event_id,)
        ).fetchone()
    return json.loads(row['result_json']) if row else None


def get_threat_intelligence_cache(path, indicator_type, normalized_indicator,
                                   provider):
    now = datetime.now(timezone.utc).isoformat()
    with connect(path) as conn:
        row = conn.execute(
            '''SELECT provider, verdict, confidence, status, details_json,
            checked_at, expires_at
            FROM threat_intelligence_checks
            WHERE indicator_type=? AND normalized_indicator=? AND provider=? AND expires_at>?
            ORDER BY checked_at DESC LIMIT 1''',
            (indicator_type, normalized_indicator, provider, now),
        ).fetchone()
    if row is None:
        return None
    item = dict(row)
    item['details'] = json.loads(item.pop('details_json') or '{}')
    item['cached'] = True
    return item


def save_threat_intelligence_check(path, event_id, indicator_type,
                                   normalized_indicator, provider, verdict,
                                   confidence, status, details, ttl_seconds):
    now = datetime.now(timezone.utc)
    checked_at = now.isoformat()
    expires_at = (now + timedelta(seconds=max(1, int(ttl_seconds)))).isoformat()
    with connect(path) as conn:
        cur = conn.execute(
            '''INSERT INTO threat_intelligence_checks(
            event_id, indicator_type, normalized_indicator, provider, verdict,
            confidence, status, details_json, checked_at, expires_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)''',
            (event_id, indicator_type, normalized_indicator, provider, verdict,
             confidence, status, json.dumps(details, ensure_ascii=False),
             checked_at, expires_at),
        )
    return cur.lastrowid


def get_threat_intelligence_status(path, limit=50):
    limit = max(1, min(100, int(limit)))
    with connect(path) as conn:
        rows = conn.execute(
            '''SELECT indicator_type, normalized_indicator, provider, verdict,
            confidence, status, details_json, checked_at, expires_at
            FROM threat_intelligence_checks
            ORDER BY checked_at DESC LIMIT ?''',
            (limit,),
        ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        item['details'] = json.loads(item.pop('details_json') or '{}')
        items.append(item)
    return items

def get_recent_threat_events(path, limit=20, device_id=None, event_type=None,
                             exclude_source=None):
    limit = max(1, min(100, int(limit)))
    types = ('url', 'link', 'shared_url') if event_type in ('url', 'link', 'shared_url') else (
        (event_type,) if event_type else ()
    )
    clauses = []
    values = []
    if device_id:
        clauses.append('device_id=?')
        values.append(device_id)
    if types:
        clauses.append('event_type IN (' + ','.join('?' for _ in types) + ')')
        values.extend(types)
    if exclude_source:
        clauses.append('source<>?')
        values.append(exclude_source)
    where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
    with connect(path) as conn:
        rows = conn.execute(
            f'''SELECT id,event_uuid,created_at,device_id,source,source_platform,
            event_type,input_preview,
            CASE WHEN risk_category='UNKNOWN' THEN NULL
                ELSE COALESCE(score_value,risk_score) END AS risk_score,
            risk_level,risk_category,processing_status,disposition
            FROM threat_events{where}
            ORDER BY id DESC LIMIT ?''',
            (*values, limit),
        ).fetchall()
    return [dict(row) for row in rows]

def save_notification(path, event_id, device_id, title, body, risk_level):
    now = datetime.now(timezone.utc).isoformat()
    with connect(path) as conn:
        cur = conn.execute('''INSERT INTO threat_notifications(created_at,event_id,device_id,
        title,body,risk_level,delivered) VALUES(?,?,?,?,?,?,0)''',
        (now, event_id, device_id, title, body, risk_level))
        return cur.lastrowid

def get_recent_notifications(path, limit=20, device_id=None):
    limit = max(1, min(100, int(limit)))
    with connect(path) as conn:
        if device_id:
            rows = conn.execute('''SELECT id,created_at,event_id,device_id,title,body,
            risk_level,delivered FROM threat_notifications
            WHERE device_id=? ORDER BY id DESC LIMIT ?''', (device_id, limit)).fetchall()
        else:
            rows = conn.execute('''SELECT id,created_at,event_id,device_id,title,body,
            risk_level,delivered FROM threat_notifications
            ORDER BY id DESC LIMIT ?''', (limit,)).fetchall()
    return [dict(row) for row in rows]

def get_platform_summary(path):
    with connect(path) as conn:
        event_count = conn.execute('SELECT COUNT(*) FROM threat_events').fetchone()[0]
        high_count = conn.execute(
            "SELECT COUNT(*) FROM threat_events WHERE risk_level='High'"
        ).fetchone()[0]
        active_devices = conn.execute(
            "SELECT COUNT(*) FROM devices WHERE status='active'"
        ).fetchone()[0]
        notification_count = conn.execute(
            'SELECT COUNT(*) FROM threat_notifications'
        ).fetchone()[0]
        detection_count = conn.execute(
            '''SELECT COUNT(*) FROM detections d WHERE NOT EXISTS (
            SELECT 1 FROM threat_events e WHERE e.analysis_record_id=d.id)'''
        ).fetchone()[0]
        threats_detected = conn.execute(
            """SELECT COUNT(*) FROM (
            SELECT risk_level FROM detections d WHERE NOT EXISTS (
                SELECT 1 FROM threat_events e WHERE e.analysis_record_id=d.id)
            UNION ALL
            SELECT risk_level FROM threat_events
            ) WHERE risk_level IN ('Medium', 'High')"""
        ).fetchone()[0]
        source_rows = conn.execute(
            'SELECT source,COUNT(*) AS count FROM threat_events '
            'GROUP BY source ORDER BY count DESC'
        ).fetchall()
        type_rows = conn.execute(
            'SELECT event_type,COUNT(*) AS count FROM threat_events '
            'GROUP BY event_type ORDER BY count DESC'
        ).fetchall()
        url_summary = conn.execute('''SELECT COUNT(*) AS analyses,
        COALESCE(SUM(CASE WHEN risk_level IN ('Medium', 'High') THEN 1 ELSE 0 END), 0)
            AS suspicious,
        COALESCE(SUM(CASE WHEN risk_level='High' THEN 1 ELSE 0 END), 0) AS high_risk,
        MAX(created_at) AS last_analysis
        FROM (
            SELECT created_at,risk_level FROM detections d WHERE detection_type='url'
                AND NOT EXISTS (SELECT 1 FROM threat_events e WHERE e.analysis_record_id=d.id)
            UNION ALL
            SELECT created_at,risk_level FROM detections d
                WHERE detection_type='combined'
                AND json_type(result_json, '$.signals.url') IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM threat_events e WHERE e.analysis_record_id=d.id)
            UNION ALL
            SELECT created_at,risk_level FROM threat_events
                WHERE event_type IN ('url','link','shared_url')
        )''').fetchone()
    return {
        'events': event_count,
        'analysed_activities': detection_count + event_count,
        'threats_detected': threats_detected,
        'high_risk_events': high_count,
        'active_devices': active_devices,
        'notifications': notification_count,
        'sources': [dict(row) for row in source_rows],
        'event_types': [dict(row) for row in type_rows],
        'url_analyses': url_summary['analyses'],
        'suspicious_urls': url_summary['suspicious'],
        'high_risk_urls': url_summary['high_risk'],
        'last_url_analysis_at': url_summary['last_analysis'],
    }

def get_protection_status(path):
    with connect(path) as conn:
        row = conn.execute(
            '''SELECT enabled, calls_enabled, sms_enabled, urls_enabled, updated_at
            FROM protection_settings WHERE id=1'''
        ).fetchone()
    return {
        'enabled': bool(row['enabled']),
        'features': {
            'calls': bool(row['calls_enabled']),
            'sms': bool(row['sms_enabled']),
            'urls': bool(row['urls_enabled']),
        },
        'updated_at': row['updated_at'],
    }

def set_protection_status(path, enabled, features=None):
    features = features or {}
    updated_at = datetime.now(timezone.utc).isoformat()
    with connect(path) as conn:
        current = conn.execute(
            '''SELECT calls_enabled, sms_enabled, urls_enabled
            FROM protection_settings WHERE id=1'''
        ).fetchone()
        calls = features.get('calls', bool(current['calls_enabled']))
        sms = features.get('sms', bool(current['sms_enabled']))
        urls = features.get('urls', bool(current['urls_enabled']))
        conn.execute(
            '''UPDATE protection_settings
            SET enabled=?, calls_enabled=?, sms_enabled=?, urls_enabled=?, updated_at=?
            WHERE id=1''',
            (int(enabled), int(calls), int(sms), int(urls), updated_at),
        )
    return get_protection_status(path)
