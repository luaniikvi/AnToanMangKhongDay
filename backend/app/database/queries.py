"""Whitelisted, parameterized and paginated reads; no client SQL or paths."""

import json

from ..services.errors import ServiceError, missing
from .store import detection_record, job_record
from ..services.defense import recommendations


SESSION_LIST = """(SELECT j.id,j.filename,j.mode,j.status,j.created_at,j.kind,j.retained_rows,
    json_extract(j.summary_json,'$.network.retained.packets') AS retained_packets,
    json_extract(j.summary_json,'$.wireless_samples') AS wireless_samples,
    (SELECT name FROM analysis_sessions WHERE id=j.session_id) AS name,
    json_extract(j.summary_json,'$.analysis_mode') AS analysis_mode,
    EXISTS(SELECT 1 FROM awid_vectors v WHERE v.job_id=j.id) AS has_vectors,
    json_extract(j.summary_json,'$.network.packets') AS network_packets,
    COALESCE(json_extract(j.summary_json,'$.capture_started_at'),j.started_at,j.created_at) AS session_at,
    COALESCE(json_extract(j.summary_json,'$.samples'),
             json_extract(j.progress_json,'$.processed_samples'),j.retained_rows) AS samples,
    COALESCE((SELECT group_concat(DISTINCT n.ssid) FROM capture_networks n
              WHERE n.job_id=j.id AND (json_extract(j.summary_json,'$.network_scope_bssid') IS NULL
                  OR n.bssid=json_extract(j.summary_json,'$.network_scope_bssid'))),
             direct.ssid) AS ssid
    FROM analysis_jobs j LEFT JOIN (
        SELECT d.job_id,group_concat(DISTINCT f.ssid) AS ssid
        FROM frame_networks f CROSS JOIN detections d ON d.id=f.detection_id
        JOIN analysis_jobs owner ON owner.id=d.job_id
        WHERE f.ssid IS NOT NULL AND (json_extract(owner.summary_json,'$.network_scope_bssid') IS NULL
            OR f.bssid=json_extract(owner.summary_json,'$.network_scope_bssid'))
        GROUP BY d.job_id
    ) direct ON direct.job_id=j.id)"""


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
    value['verification'] = 'unverified'
    evidence = value['evidence']
    anchored = value['origin'] == 'automatic_policy' and value.get('basis') != 'address_rule'
    # An address rule carries no classifier score; reporting one would invent a
    # number the row never had. The label is the rule, not the model.
    value['detection_source'] = ('AI · LightGBM' if anchored else
                                 'Manual review · LightGBM' if value['origin'] == 'manual_review' else
                                 'Quy tắc danh tính Wi-Fi')
    anchor_score = value.pop('anchor_score', None)
    if anchored:
        value['prediction_score'] = (evidence['score_sum'] / value['sample_count'] if 'score_sum' in evidence
                                     else evidence.get('score_mean', anchor_score))
    else:
        value['prediction_score'] = None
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


def search(where, params, value, columns, *, ssid=None):
    if not value or not value.strip(): return
    if len(value) > 128: raise ServiceError('search_limit', 'Search is limited to 128 characters', 422)
    literal = value.strip().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
    conditions = [column + " LIKE ? ESCAPE '\\'" for column in columns]
    params.extend(['%'+literal+'%']*len(columns))
    if ssid:
        conditions.append(f"instr(wifi_casefold({ssid}), ?) > 0")
        params.append(value.strip().casefold())
    where.append('(' + ' OR '.join(conditions) + ')')


def filter_time(where, params, data, column):
    for key, sign in (("from_time", ">="), ("to_time", "<=")):
        if data.get(key):
            where.append(f"{column} {sign} ?")
            params.append(data[key])


def query(conn, operation, data):
    if operation == "wireless_observation":
        from ..core.frame_view import saved_frame
        row = conn.execute("SELECT metadata FROM wireless_observations WHERE detection_id=?", (data["id"],)).fetchone()
        return saved_frame(row) if row else {}
    if operation == "analysis_vectors":
        from .network import vectors
        return vectors(conn, data)
    if operation == "network_page":
        from .network import network_page
        return network_page(conn, data)
    if operation == "network_config":
        row = conn.execute("SELECT body FROM network_config WHERE id=1").fetchone()
        return json.loads(row[0]) if row else {}
    if data.get('q') and operation in ('detections', 'alerts', 'jobs'):
        # SQLite LIKE folds ASCII only. Allow Vietnamese SSIDs to match across case.
        conn.create_function('wifi_casefold', 1, lambda name: name.casefold() if name else '', deterministic=True)
    if operation == "pending_delete":
        row = conn.execute("SELECT * FROM session_deletion WHERE slot=1").fetchone()
        return dict(token=row["token"], plan=json.loads(row["plan_json"]), committed=row["committed"]) if row else None
    if operation == 'capture_ssid':
        row = conn.execute('SELECT ssid FROM capture_networks WHERE job_id=? AND bssid=?',
                           (data['id'], data['bssid'])).fetchone()
        return row[0] if row else None
    if operation == 'recording_names':
        return [row[0] for row in conn.execute("""SELECT filename FROM replay_sources
                                                UNION SELECT filename FROM analysis_jobs WHERE mode IN ('live','replay')""")]
    if operation == 'approved_aps':
        row = conn.execute('SELECT value_json FROM approved_aps WHERE id=1').fetchone()
        return json.loads(row[0]) if row else {'items':[]}
    if operation == 'observations':
        key = data['job_id']
        rows = conn.execute("""SELECT d.id,d.source_row,d.predicted_label,d.source_timestamp,w.metadata
                               FROM detections d LEFT JOIN wireless_observations w ON w.detection_id=d.id
                               WHERE d.job_id=? ORDER BY d.source_row LIMIT 20000""", (key,)).fetchall()
        alerts = conn.execute("""SELECT created_at FROM alerts WHERE job_id=? AND evidence_status='valid'
                                 AND origin='automatic_policy' ORDER BY created_at LIMIT 1000""", (key,))
        return rows, [r[0] for r in alerts]
    if operation == "report_stats":
        key = data["job_id"]
        names = conn.execute(f"SELECT ssid FROM {SESSION_LIST} WHERE id=?", (key,)).fetchone()
        addresses = conn.execute("""SELECT DISTINCT f.bssid FROM detections d
            JOIN frame_networks f ON f.detection_id=d.id WHERE d.job_id=? AND f.bssid IS NOT NULL
            UNION SELECT bssid FROM capture_networks WHERE job_id=? ORDER BY 1 LIMIT 7""", (key, key))
        scores = conn.execute("""SELECT predicted_label, count(prediction_score) AS n,
            avg(prediction_score) AS score, avg(feature_coverage) AS coverage, count(*) AS rows
            FROM detections WHERE job_id=? GROUP BY predicted_label""", (key,))
        priorities = conn.execute("""SELECT severity, status, count(*) AS n FROM alerts
            WHERE job_id=? AND rowid<=? AND evidence_status='valid' GROUP BY severity,status""",
            (key, data["max_rowid"]))
        original = conn.execute("""SELECT json_extract(s.metadata_json,'$.capture_started_at') AS started,
            json_extract(s.metadata_json,'$.network_scope_bssid') AS bssid,
            json_extract(live.summary_json,'$.capture_start_diagnostics.current_channel') AS channel
            FROM analysis_jobs j JOIN replay_sources s ON s.id=json_extract(j.summary_json,'$.source_id')
            LEFT JOIN analysis_jobs live ON live.id=json_extract(s.metadata_json,'$.capture_job_id')
            WHERE j.id=? AND j.mode='replay' AND s.provenance='application_live_capture'""", (key,)).fetchone()
        return dict(original=dict(original) if original else {}, ssid=names["ssid"], addresses=[r[0] for r in addresses],
                    scores={r["predicted_label"]: dict(r) for r in scores},
                    priorities=[dict(r) for r in priorities])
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
        if data.get("session_list"):
            # Only read the columns needed for browsing. Resolve names within each
            # capture, preferring its target BSSID over other visible networks.
            table = SESSION_LIST
            if data.get("network_only"):
                where.append("(analysis_mode IN ('network','hybrid') OR network_packets>0)")
            search(where, params, data.get('q'), (
                'id', 'filename', 'name', "strftime('%d/%m/%Y %H:%M:%S',session_at,'localtime')",
                "strftime('%Y-%m-%d %H:%M:%S',session_at,'localtime')", 'mode', 'status',
            ), ssid="COALESCE(ssid,'Không xác định')")
            return page(conn, table, where, params, "*", "created_at DESC,id DESC", data)
        search(where, params, data.get('q'), ('filename',))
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
        ssid = None
        fields = ['j.filename', 'd.predicted_label', 'd.job_id', 'CAST(d.source_row AS TEXT)']
        if data.get("include_filename") or data.get("report_detail"):
            table += """ JOIN analysis_sessions s ON s.id=j.session_id
                         LEFT JOIN frame_networks f ON f.detection_id=d.id
                         LEFT JOIN capture_networks n ON n.job_id=d.job_id AND n.bssid=f.bssid"""
            fields.append("s.name")
            select += ",j.filename,s.name AS session_name,COALESCE(f.ssid,n.ssid) AS ssid,d.timestamp AS detected_at"
            if data.get("report_detail"):
                table += " LEFT JOIN wireless_observations w ON w.detection_id=d.id"
                select += ",f.bssid,w.metadata"
            ssid = "COALESCE(f.ssid,n.ssid)"
        where = [] if data.get("include_provisional") else ["j.status='complete'"]
        params = []
        if data.get("flagged"):
            where.append("d.class_id IN (1,2,3) AND d.predicted_label IS NOT NULL")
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
        search(where, params, data.get('q'), fields, ssid=ssid)
        order = "d.id ASC" if data.get("ascending") else "d.id DESC"
        if data.get("include_filename"):
            order = "d.timestamp ASC,d.id ASC" if data.get("ascending") else "d.timestamp DESC,d.id DESC"
        if data.get("report_detail"):
            # Keyset paging keeps long exports linear and releases the WAL between batches.
            where.append("d.id>?")
            params.append(data["after_id"])
            rows = conn.execute(f"SELECT {select} FROM {table} WHERE {' AND '.join(where)} ORDER BY d.id LIMIT 500", params)
            return [detection_record(row) for row in rows]
        return page(conn, table, where, params, select, order, data, detection_record)
    if operation in ("alerts", "alert"):
        table = 'alerts a JOIN analysis_jobs j ON j.id=a.job_id LEFT JOIN detections anchor ON anchor.id=a.detection_id'
        select = 'a.*,j.filename,anchor.prediction_score AS anchor_score,j.status AS job_status'
        table += """ LEFT JOIN frame_networks f ON f.detection_id=anchor.id
                     LEFT JOIN capture_networks n ON n.job_id=a.job_id
                     AND n.bssid=COALESCE(f.bssid,json_extract(a.evidence_json,'$.first_bssid'))"""
        detected = "COALESCE(anchor.timestamp,json_extract(a.evidence_json,'$.first_observed_at'),a.last_observed_at)"
        ssid = "COALESCE(f.ssid,json_extract(a.evidence_json,'$.first_ssid'),n.ssid)"
        select += f",{ssid} AS ssid,{detected} AS detected_at"
        if data.get("report_detail"):
            select += ",COALESCE(f.bssid,json_extract(a.evidence_json,'$.first_bssid')) AS bssid"
        if operation == "alert":
            row = conn.execute(f"SELECT {select} FROM {table} WHERE a.id=?", (data["id"],)).fetchone()
            result = alert_record(row, full=True)
            # Only actual memberships, never every row between the two endpoints.
            links = "job_id=? AND (id=? OR automatic_alert_id=?)"
            args = (result["job_id"], result["detection_id"], result["id"])
            result["retained_evidence"] = conn.execute(
                f"SELECT count(*) FROM detections WHERE {links}", args).fetchone()[0]
            result["linked_samples"] = [dict(r) for r in conn.execute(
                f"SELECT id,job_id,source_row FROM detections WHERE {links} ORDER BY source_row LIMIT 100", args)]
            result["network_packets"] = conn.execute(
                "SELECT json_extract(summary_json,'$.network.packets') FROM analysis_jobs WHERE id=?",
                (result["job_id"],)).fetchone()[0]
            result['actions'] = [dict(item) for item in conn.execute('SELECT * FROM alert_actions WHERE alert_id=? ORDER BY id DESC LIMIT 20', (data['id'],))]
            return result
        where, params = [], []
        for key in ("status", "severity", "mode", "origin", "evidence_status", "job_id", "class_id"):
            if data.get(key) is not None:
                where.append(f"a.{key}=?")
                params.append(data[key])
        if data.get('attention'):
            where += ["a.evidence_status != 'invalidated'", "(a.status != 'resolved' OR a.sample_count > a.reviewed_count)"]
        if data.get('max_rowid') is not None:
            where.append('a.rowid<=?'); params.append(data['max_rowid'])
        filter_time(where, params, data, detected if data.get("by_detection") else "a.updated_at")
        search(where, params, data.get('q'), ('a.title','a.note','a.id','a.job_id','a.predicted_label','j.filename'), ssid=ssid)
        order = 'a.created_at ASC,a.id ASC' if data.get('ascending') else 'a.updated_at DESC,a.id DESC'
        if data.get('by_detection'):
            order = 'detected_at ASC,a.id ASC' if data.get('ascending') else 'detected_at DESC,a.id DESC'
        full = data.get('with_evidence', False)
        return page(conn, table, where, params, select, order, data, lambda row: alert_record(row, full=full))
    if operation in ("reports", "report", "report_private"):
        table = f"(SELECT r.*,s.ssid FROM reports r LEFT JOIN {SESSION_LIST} s ON s.id=r.job_id)"
        if operation != "reports":
            row = conn.execute(f"SELECT * FROM {table} WHERE id=?", (data["id"],)).fetchone()
            return file_record(row, 'Report', private=operation == "report_private")
        where, params = [], []
        for key in ('job_id','format','scope'):
            if data.get(key):
                where.append(key+'=?'); params.append(data[key])
        return page(conn, table, where, params, "*", "created_at DESC,id DESC", data,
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
    incomplete = set()
    timeline = []
    inference_ms = 0.0
    modes = {"offline": 0, "replay": 0, "live": 0}
    for row in rows:
        summary = json.loads(row["summary_json"] or "{}") or {}
        for key in ("samples", "predicted_samples", "insufficient_samples", "low_confidence_samples"):
            if type(summary.get(key)) is int and summary[key] >= 0:
                totals[key] += summary[key]
            else:
                incomplete.add(key)
        totals["retained_detections"] += row["retained_rows"]
        counts = summary.get("class_counts") or {}
        for key in classes:
            if type(counts.get(key)) is int and counts[key] >= 0:
                classes[key] += counts[key]
            else:
                incomplete.add("class_counts")
                if key != "normal":
                    incomplete.add("threat_predictions")
        modes[row["mode"]] += 1
        inference_ms += summary.get("inference_time_ms") or 0
        if len(timeline) < 300:
            timeline.append({"timestamp": row["finished_at"], "mode": row["mode"], "samples": summary.get("samples")})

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
    retained_flagged = conn.execute("""SELECT count(*) FROM detections d JOIN analysis_jobs j ON j.id=d.job_id
        WHERE j.status='complete' AND d.class_id IN (1,2,3) AND d.predicted_label IS NOT NULL""").fetchone()[0]
    active = conn.execute("SELECT count(*) FROM analysis_jobs WHERE status IN ('queued','running')").fetchone()[0]
    # Keep the original numeric fields for older clients. The desktop suppresses partial totals.
    return {**totals, "incomplete_counts": sorted(incomplete), "retained_flagged": retained_flagged,
            "scope": "retained_completed_sessions", "completed_sessions": sum(modes.values()),
            "sessions_by_mode": modes, "class_counts": classes, "active_jobs": active, "active_alerts": alerts,
            'alerts_requiring_attention': attention, 'alerts_by_mode': by_mode,
            "threat_predictions": sum(value for key, value in classes.items() if key != "normal"),
            "inference_ms_per_predicted_sample": inference_ms / totals["predicted_samples"] if totals["predicted_samples"] else None,
            "timeline": list(reversed(timeline)), "packet_rate": None, "live_monitoring": "idle",
            "score_semantics": "Uncalibrated classifier scores; predictions are not confirmed attacks"}
