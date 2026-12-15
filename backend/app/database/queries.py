"""Whitelisted, parameterized and paginated reads; no client SQL or paths."""

import json

from ..services.errors import ServiceError, missing
from .store import detection_record, job_record
from ..services.defense import recommendations


def page(conn, table, where, params, select, order, data, convert=dict):
    limit, offset = data.get("limit", 50), data.get("offset", 0)
    if type(limit) is not int or not 1 <= limit <= 200 or type(offset) is not int or not 0 <= offset <= 1_000_000:
        raise ServiceError("pagination", "Pagination must use limit 1–200 and offset 0–1000000", 422)
    clause = " AND ".join(where) if where else "1=1"
    total = conn.execute(f"SELECT count(*) FROM {table} WHERE {clause}", params).fetchone()[0]
    rows = conn.execute(f"SELECT {select} FROM {table} WHERE {clause} ORDER BY {order} LIMIT ? OFFSET ?",
                        [*params, limit, offset])
    return {"items": [convert(row) for row in rows], "total": total, "limit": limit, "offset": offset}


def file_record(row, kind, *, private=False):
    if row is None:
        raise missing(kind)
    value = dict(row)
    value["metadata"] = json.loads(value.pop("metadata_json"))
    if not private: value.pop("path", None)
    return value


def alert_record(row, full=False):
    if row is None: raise missing('Alert')
    value = dict(row)
    value['evidence'] = json.loads(value.pop('evidence_json'))
    value['detection_source'] = 'AI · LightGBM' if value['origin']=='automatic_policy' else 'Manual review · LightGBM'
    value['verification'] = 'unverified'
    evidence = value['evidence']
    anchor_score = value.pop('anchor_score', None)
    value['prediction_score'] = (evidence['score_sum'] / value['sample_count'] if 'score_sum' in evidence
                                 else evidence.get('score_mean', anchor_score))
    value['source_row'] = value['first_source_row']
    value['results_provisional'] = value['evidence_status'] == 'provisional'
    value['severity_overridden'] = bool(value['severity_overridden'])
    value['new_activity_after_review'] = value['status'] == 'resolved' and value['sample_count'] > value['reviewed_count']
    if full:
        value['recommendations'] = recommendations(value['class_id'])
    else:
        # Listing 200 alerts must not serialize 200 full sample/policy payloads.
        value['evidence'] = {key:evidence[key] for key in ('attack_confirmed','input_provenance','peak_window_count','score_min','coverage_min') if key in evidence}
    return value


def search(where, params, value, columns):
    if not value or not value.strip(): return
    if len(value) > 128: raise ServiceError('search_limit', 'Search is limited to 128 characters', 422)
    literal = value.strip().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
    where.append('('+' OR '.join(column+" LIKE ? ESCAPE '\\'" for column in columns)+')')
    params.extend(['%'+literal+'%']*len(columns))


def filter_time(where, params, data, column):
    for key, sign in (("from_time", ">="), ("to_time", "<=")):
        if data.get(key):
            where.append(f"{column} {sign} ?")
            params.append(data[key])


def query(conn, operation, data):
    if operation == 'approved_aps':
        row = conn.execute('SELECT value_json FROM approved_aps WHERE id=1').fetchone()
        return json.loads(row[0]) if row else {'items':[]}
    if operation == 'observations':
        key = data['job_id']
        rows = conn.execute("""SELECT id,source_row,predicted_label FROM detections
                               WHERE job_id=? ORDER BY source_row LIMIT 20000""", (key,)).fetchall()
        alerts = conn.execute("""SELECT created_at FROM alerts WHERE job_id=? AND evidence_status='valid'
                                 AND origin='automatic_policy' ORDER BY created_at LIMIT 1000""", (key,))
        return rows, [r[0] for r in alerts]
    if operation == 'alert_boundary':
        row = conn.execute("SELECT count(*) AS total,COALESCE(max(rowid),0) AS max_rowid FROM alerts WHERE job_id=? AND evidence_status='valid'", (data['job_id'],)).fetchone()
        return dict(row)
    if operation in ('sources', 'source_private'):
        if operation == 'source_private':
            row = conn.execute('SELECT * FROM replay_sources WHERE id=?', (data['id'],)).fetchone()
            return file_record(row, 'Recorded capture', private=True)
        return page(conn, 'replay_sources', [], [], '*', 'created_at DESC,id DESC', data,
                    lambda row: file_record(row, 'Recorded capture'))
    if operation == "job":
        return job_record(conn.execute("SELECT * FROM analysis_jobs WHERE id=?", (data["id"],)).fetchone())
    if operation == "jobs":
        where, params = [], []
        for key in ("status", "mode"):
            if data.get(key) is not None:
                where.append(f"{key}=?")
                params.append(data[key])
        return page(conn, "analysis_jobs", where, params, "*", "created_at DESC,id DESC", data, job_record)
    if operation in ("session", "sessions"):
        table = "analysis_sessions s JOIN analysis_jobs j ON j.session_id=s.id"
        select = "s.*,j.id AS job_id,j.status,j.kind,j.retained_rows"
        if operation == "session":
            row = conn.execute(f"SELECT {select} FROM {table} WHERE s.id=?", (data["id"],)).fetchone()
            if row is None: raise missing("Analysis session")
            return dict(row)
        where, params = [], []
        if data.get("mode"):
            where.append("s.mode=?")
            params.append(data["mode"])
        return page(conn, table, where, params, select, "s.created_at DESC,s.id DESC", data)
    if operation in ("detections", "detection"):
        table = """detections d JOIN analysis_jobs j ON j.id=d.job_id
            LEFT JOIN alerts manual ON manual.detection_id=d.id AND manual.origin='manual_review'
            LEFT JOIN alerts a ON a.id=COALESCE(manual.id,d.automatic_alert_id)"""
        select = "d.*,j.status AS job_status,a.id AS alert_id,a.severity AS alert_severity,a.status AS alert_status"
        if operation == "detection":
            row = conn.execute(f"SELECT {select} FROM {table} WHERE d.id=?", (data["id"],)).fetchone()
            if row is None: raise missing("Detection")
            return detection_record(row)
        # History displays the public job name. The job is already joined for status and search.
        if data.get("include_filename"):
            select += ",j.filename"
        where = [] if data.get("include_provisional") else ["j.status='complete'"]
        params = []
        if data.get('expected_class_id') is not None:
            where.append('d.expected_class_id=?')
            params.append(data['expected_class_id'])
        comparison = data.get('comparison')
        if comparison:
            where.append({
                'correct': 'd.class_id=d.expected_class_id',
                'wrong': 'd.class_id<>d.expected_class_id',
                'fp': 'd.expected_class_id=0 AND d.class_id>0',
                'fn': 'd.expected_class_id>0 AND d.class_id=0',
                'flood_miss': 'd.expected_class_id=1 AND d.class_id=0',
            }[comparison])
        for key, column in (("job_id", "d.job_id"), ("class_id", "d.class_id"), ("mode", "d.mode"), ("status", "d.status"), ("severity", "a.severity")):
            if data.get(key) is not None:
                where.append(f"{column}=?")
                params.append(data[key])
        filter_time(where, params, data, "d.timestamp")
        search(where, params, data.get('q'), ('j.filename','d.predicted_label','d.job_id','CAST(d.source_row AS TEXT)'))
        order = "d.id ASC" if data.get("ascending") else "d.id DESC"
        return page(conn, table, where, params, select, order, data, detection_record)
    if operation in ("alerts", "alert"):
        table = 'alerts a JOIN analysis_jobs j ON j.id=a.job_id LEFT JOIN detections anchor ON anchor.id=a.detection_id'
        select = 'a.*,j.filename,anchor.prediction_score AS anchor_score,j.status AS job_status'
        if operation == "alert":
            row = conn.execute(f"SELECT {select} FROM {table} WHERE a.id=?", (data["id"],)).fetchone()
            result = alert_record(row, full=True)
            result['actions'] = [dict(item) for item in conn.execute('SELECT * FROM alert_actions WHERE alert_id=? ORDER BY id DESC LIMIT 20', (data['id'],))]
            return result
        where, params = [], []
        for key in ("status", "severity", "mode", "origin", "evidence_status", "job_id", "class_id"):
            if data.get(key) is not None:
                where.append(f"a.{key}=?")
                params.append(data[key])
        if data.get('max_rowid') is not None:
            where.append('a.rowid<=?'); params.append(data['max_rowid'])
        filter_time(where, params, data, "a.updated_at")
        search(where, params, data.get('q'), ('a.title','a.note','a.id','a.predicted_label','j.filename'))
        order = 'a.created_at ASC,a.id ASC' if data.get('ascending') else 'a.updated_at DESC,a.id DESC'
        full = data.get('with_evidence', False)
        return page(conn, table, where, params, select, order, data, lambda row: alert_record(row, full=full))
    if operation in ("reports", "report", "report_private"):
        if operation != "reports":
            row = conn.execute("SELECT * FROM reports WHERE id=?", (data["id"],)).fetchone()
            return file_record(row, 'Report', private=operation == "report_private")
        where, params = [], []
        for key in ('job_id','format','scope'):
            if data.get(key):
                where.append(key+'=?'); params.append(data[key])
        return page(conn, "reports", where, params, "*", "created_at DESC,id DESC", data,
                    lambda row: file_record(row, 'Report'))
    if operation == "report_paths":
        return [row[0] for row in conn.execute("SELECT path FROM reports LIMIT 200")]
    if operation == "settings":
        row = conn.execute("SELECT value_json FROM settings WHERE id=1").fetchone()
        return json.loads(row[0]) if row else None
    if operation == "dashboard":
        return dashboard(conn)
    raise ServiceError("database_operation", "Unknown internal read operation", 500)


def dashboard(conn):
    # Stream potentially large summaries while retaining only the most recent 300 chart points.
    rows = conn.execute("""SELECT mode,finished_at,summary_json,retained_rows FROM analysis_jobs
                           WHERE status='complete' ORDER BY finished_at DESC LIMIT 1000""")
    totals = {"samples": 0, "predicted_samples": 0, "insufficient_samples": 0, "low_confidence_samples": 0, "retained_detections": 0}
    classes = {"normal": 0, "flooding": 0, "impersonation": 0, "injection": 0}
    timeline = []
    inference_ms = 0.0
    modes = {"offline": 0, "replay": 0, "live": 0}
    for row in rows:
        summary = json.loads(row["summary_json"])
        for key in ("samples", "predicted_samples", "insufficient_samples", "low_confidence_samples"):
            totals[key] += summary.get(key, 0)
        totals["retained_detections"] += row["retained_rows"]
        counts = summary.get("class_counts", {})
        for key in classes:
            classes[key] += counts.get(key, 0)
        modes[row["mode"]] += 1
        inference_ms += summary.get("inference_time_ms", 0)
        if len(timeline) < 300:
            timeline.append({"timestamp": row["finished_at"], "mode": row["mode"], "samples": summary.get("samples", 0)})

    # One aggregate supplies the status breakdown and the two alert counters.
    alerts = attention = 0
    by_mode = {mode: {'open': 0, 'investigating': 0, 'resolved': 0} for mode in modes}
    for alert in conn.execute("""SELECT mode, status, count(*) AS n,
                                       sum(sample_count > reviewed_count) AS new_activity
                                FROM alerts WHERE evidence_status != 'invalidated'
                                GROUP BY mode, status"""):
        status, count = alert['status'], alert['n']
        by_mode[alert['mode']][status] = count
        if status == 'resolved':
            attention += alert['new_activity']
        else:
            alerts += count
            attention += count
    active = conn.execute("SELECT count(*) FROM analysis_jobs WHERE status IN ('queued','running')").fetchone()[0]
    return {**totals, "scope": "retained_completed_sessions", "completed_sessions": sum(modes.values()),
            "sessions_by_mode": modes, "class_counts": classes, "active_jobs": active, "active_alerts": alerts,
            'alerts_requiring_attention': attention, 'alerts_by_mode': by_mode,
            "threat_predictions": sum(value for key, value in classes.items() if key != "normal"),
            "inference_ms_per_predicted_sample": inference_ms / totals["predicted_samples"] if totals["predicted_samples"] else None,
            "timeline": list(reversed(timeline)), "packet_rate": None, "live_monitoring": "idle",
            "score_semantics": "Uncalibrated classifier scores; predictions are not confirmed attacks"}
