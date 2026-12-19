"""Atomic schema upgrade and bounded automatic triage inside the sqlite writer."""

import json

from ..core.threat_policy import feed, initial_state, VERSION, policy_info
from ..services.errors import ServiceError

ALERT_LIMIT = 1000


def migrate_schema(conn, schema):
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    statements = ['BEGIN IMMEDIATE;']
    legacy_alerts = 'alerts' in tables and 'job_id' not in {row[1] for row in conn.execute('PRAGMA table_info(alerts)')}
    legacy_reports = 'reports' in tables and 'format' not in {row[1] for row in conn.execute('PRAGMA table_info(reports)')}
    if 'detections' in tables and 'automatic_alert_id' not in {row[1] for row in conn.execute('PRAGMA table_info(detections)')}:
        statements.append('ALTER TABLE detections ADD COLUMN automatic_alert_id TEXT REFERENCES alerts(id) ON DELETE SET NULL;')
    if legacy_alerts:
        # No pre-v3 table refers to alerts. Add the new FK after rename below
        # (otherwise SQLite would redirect its target to the temporary table).
        if 'automatic_alert_id' not in {row[1] for row in conn.execute('PRAGMA table_info(detections)')}:
            statements.pop()
        statements += ['ALTER TABLE alerts RENAME TO alerts_legacy;', 'DROP INDEX IF EXISTS alerts_state_time;']
    upgrade_reports = 'reports' in tables and conn.execute('PRAGMA user_version').fetchone()[0] < 4
    if upgrade_reports:
        statements += ['ALTER TABLE reports RENAME TO reports_legacy;', 'DROP INDEX IF EXISTS reports_job;']
    # Existing detections need their new FK before schema creates its index.
    if legacy_alerts:
        statements.append('ALTER TABLE detections ADD COLUMN automatic_alert_id TEXT REFERENCES alerts(id) ON DELETE SET NULL;')
    statements.append(schema)
    if legacy_alerts:
        statements.append("""INSERT INTO alerts(id,detection_id,job_id,mode,origin,status,severity,title,note,created_at,updated_at,
            class_id,predicted_label,sample_count,first_source_row,last_source_row,last_observed_at,evidence_status,
            basis,policy_severity,evidence_json,severity_overridden)
            SELECT a.id,a.detection_id,d.job_id,a.mode,a.origin,a.status,a.severity,a.title,a.note,a.created_at,a.updated_at,
            d.class_id,d.predicted_label,1,d.source_row,d.source_row,d.timestamp,'valid','single_prediction',a.severity,'{}',1
            FROM alerts_legacy a JOIN detections d ON d.id=a.detection_id;
            DROP TABLE alerts_legacy;""")
    if upgrade_reports:
        old_format = "'csv'" if legacy_reports else "format"
        statements.append(f"""INSERT INTO reports(id,job_id,path,bytes,created_at,status,scope,metadata_json,format)
            SELECT id,job_id,path,bytes,created_at,status,scope,metadata_json,{old_format} FROM reports_legacy;
            DROP TABLE reports_legacy;""")
    statements += ['PRAGMA user_version=5;', 'COMMIT;']
    try:
        conn.executescript('\n'.join(statements))
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise


def audit(conn, alert_id, action, timestamp, *, old_status=None, new_status=None,
          old_severity=None, new_severity=None, note=''):
    conn.execute('INSERT INTO alert_actions(alert_id,action,old_status,new_status,old_severity,new_severity,note,timestamp) VALUES (?,?,?,?,?,?,?,?)',
                 (alert_id, action, old_status, new_status, old_severity, new_severity, note[:1000], timestamp))
    conn.execute('DELETE FROM alert_actions WHERE alert_id=? AND id NOT IN (SELECT id FROM alert_actions WHERE alert_id=? ORDER BY id DESC LIMIT 20)', (alert_id, alert_id))


def apply_policy(conn, job, records, data, timestamp, encode):
    row = conn.execute('SELECT state_json FROM threat_state WHERE job_id=?', (job['id'],)).fetchone()
    state = json.loads(row[0]) if row else initial_state(job['kind'])
    if state['version'] != VERSION:
        raise ServiceError('policy_version', 'An active job has an incompatible alert policy state', 503)
    changes = feed(state, records)
    summary = data.get('summary') or {}
    ids = []
    for item in changes:
        event = item['event']
        old = conn.execute('SELECT * FROM alerts WHERE id=?', (event['id'],)).fetchone()
        ruled = event.get('origin') == 'rule_based'
        evidence = {**event, 'policy': policy_info(), 'model_checksum': data['model_checksum'],
                    'feature_schema_checksum': data['feature_schema_checksum'], 'mode': job['mode'],
                    'input_provenance': summary.get('provenance', 'offline_user_file'),
                    'source_id': summary.get('source_id'), 'network_scope_bssid': summary.get('network_scope_bssid'),
                    'attack_confirmed': False, 'independent_evaluation_performed': False,
                    'detection_source': 'address_rule' if ruled else 'classifier_window',
                    'aggregation_scope': 'Session and classifier category; no inferred sender/device identity'}
        raw = encode(evidence)
        if len(raw.encode('utf8')) > 16 * 1024:
            raise ServiceError('alert_evidence_limit', 'Bounded alert evidence exceeded 16 KiB', 507)
        if old is None:
            if conn.execute('SELECT count(*) FROM alerts').fetchone()[0] >= ALERT_LIMIT:
                raise ServiceError('alert_quota', 'At most 1000 retained alerts; analysis stopped instead of silently losing alerts', 507)
            # detection_id is UNIQUE: one detection cannot anchor two alerts.
            # Two rules can fire on the same frame, and the model alert may
            # already own it, so the anchor is optional rather than assumed.
            anchor = conn.execute(
                'SELECT id FROM detections WHERE job_id=? AND source_row=? AND automatic_alert_id IS NULL',
                (job['id'], event['first_source_row'])).fetchone()
            conn.execute("""INSERT INTO alerts(id,detection_id,job_id,mode,origin,status,severity,title,note,created_at,updated_at,
                class_id,predicted_label,sample_count,first_source_row,last_source_row,last_observed_at,evidence_status,
                policy_version,basis,policy_severity,evidence_json)
                VALUES (?,?,?,?,'automatic_policy','open',?,?,?,?,?,?,?,?,?,?,?,'provisional',?,?,?,?)""",
                (event['id'], anchor[0] if anchor else None, job['id'], job['mode'], event['policy_severity'],
                 (f"{event.get('rule_id') or 'Identity rule'} · {event.get('first_ssid') or event.get('first_bssid') or ''}".strip(' ·')
                  if ruled else event['predicted_label'].title()+' prediction cluster'),
                 ('Deterministic address-relationship rule; still not a confirmed attack.'
                  if ruled else 'Policy-generated triage; not a confirmed attack.'),
                 timestamp, timestamp, event['class_id'], event['predicted_label'], event['sample_count'],
                 event['first_source_row'], event['last_source_row'], event['last_observed_at'], VERSION,
                 event['basis'], event['policy_severity'], raw))
            audit(conn, event['id'], 'policy_created', timestamp, new_status='open', new_severity=event['policy_severity'])
        else:
            severity = old['severity'] if old['severity_overridden'] else event['policy_severity']
            conn.execute('UPDATE alerts SET sample_count=?,last_source_row=?,last_observed_at=?,policy_severity=?,severity=?,evidence_json=?,updated_at=? WHERE id=?',
                         (event['sample_count'], event['last_source_row'], event['last_observed_at'], event['policy_severity'], severity, raw, timestamp, event['id']))
            if event['policy_severity'] != old['policy_severity']:
                audit(conn, event['id'], 'policy_priority_changed', timestamp,
                      old_severity=old['policy_severity'], new_severity=event['policy_severity'])
        conn.executemany('UPDATE detections SET automatic_alert_id=? WHERE job_id=? AND source_row=?',
                         [(event['id'], job['id'], number) for number in item['members']])
        ids.append(event['id'])
    conn.execute('INSERT INTO threat_state VALUES (?,?) ON CONFLICT(job_id) DO UPDATE SET state_json=excluded.state_json',
                 (job['id'], encode(state)))
    return {'count': len(ids), 'ids': ids[:3], 'policy_version': VERSION}
