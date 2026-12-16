CREATE TABLE IF NOT EXISTS analysis_sessions (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, mode TEXT NOT NULL CHECK(mode IN ('offline','replay','live')),
    created_at TEXT NOT NULL, finished_at TEXT
);
CREATE TABLE IF NOT EXISTS analysis_jobs (
    id TEXT PRIMARY KEY, session_id TEXT NOT NULL UNIQUE REFERENCES analysis_sessions(id),
    mode TEXT NOT NULL CHECK(mode IN ('offline','replay','live')),
    kind TEXT NOT NULL CHECK(kind IN ('csv','pcap','pcapng')),
    filename TEXT NOT NULL, source_bytes INTEGER NOT NULL, source_sha256 TEXT,
    input_path TEXT, csv_layout TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued','running','complete','failed','cancelled')),
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
    summary_json TEXT NOT NULL DEFAULT '{}', progress_json TEXT NOT NULL DEFAULT '{}',
    error_json TEXT, settings_json TEXT NOT NULL DEFAULT '{}', retained_rows INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS jobs_time ON analysis_jobs(created_at DESC,id);
CREATE INDEX IF NOT EXISTS jobs_status ON analysis_jobs(status,created_at);
CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    source_row INTEGER NOT NULL, source_timestamp TEXT, timestamp TEXT NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('offline','replay','live')),
    class_id INTEGER CHECK(class_id BETWEEN 0 AND 3), predicted_label TEXT,
    prediction_score REAL CHECK(prediction_score BETWEEN 0 AND 1),
    status TEXT NOT NULL CHECK(status IN ('predicted','low_confidence','insufficient_data')),
    available_features INTEGER NOT NULL CHECK(available_features BETWEEN 0 AND 75),
    feature_coverage REAL NOT NULL CHECK(feature_coverage BETWEEN 0 AND 1),
    expected_class_id INTEGER, class_probabilities TEXT,
    model_checksum TEXT NOT NULL, feature_schema_checksum TEXT NOT NULL,
    automatic_alert_id TEXT REFERENCES alerts(id) ON DELETE SET NULL,
    UNIQUE(job_id,source_row)
);
CREATE INDEX IF NOT EXISTS detections_time ON detections(timestamp DESC,id DESC);
CREATE INDEX IF NOT EXISTS detections_job ON detections(job_id,id);
CREATE INDEX IF NOT EXISTS detections_class_time ON detections(class_id,timestamp DESC);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY, detection_id INTEGER UNIQUE REFERENCES detections(id) ON DELETE SET NULL,
    job_id TEXT NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    mode TEXT NOT NULL CHECK(mode IN ('offline','replay','live')), origin TEXT NOT NULL CHECK(origin IN ('manual_review','automatic_policy')),
    status TEXT NOT NULL CHECK(status IN ('open','investigating','resolved')),
    severity TEXT NOT NULL CHECK(severity IN ('low','medium','high')),
    title TEXT NOT NULL, note TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    class_id INTEGER NOT NULL CHECK(class_id BETWEEN 1 AND 3), predicted_label TEXT NOT NULL,
    sample_count INTEGER NOT NULL CHECK(sample_count>=1), first_source_row INTEGER NOT NULL, last_source_row INTEGER NOT NULL,
    last_observed_at TEXT NOT NULL, evidence_status TEXT NOT NULL CHECK(evidence_status IN ('provisional','valid','invalidated')),
    invalidation_reason TEXT, policy_version TEXT, basis TEXT NOT NULL,
    policy_severity TEXT NOT NULL CHECK(policy_severity IN ('low','medium','high')),
    evidence_json TEXT NOT NULL DEFAULT '{}', reviewed_count INTEGER NOT NULL DEFAULT 0,
    severity_overridden INTEGER NOT NULL DEFAULT 0 CHECK(severity_overridden IN (0,1))
);
CREATE INDEX IF NOT EXISTS alerts_state_time ON alerts(status,updated_at DESC);
CREATE INDEX IF NOT EXISTS alerts_job ON alerts(job_id,class_id);
CREATE INDEX IF NOT EXISTS alerts_evidence ON alerts(evidence_status,mode,updated_at DESC);
CREATE INDEX IF NOT EXISTS detections_alert ON detections(automatic_alert_id);
CREATE TABLE IF NOT EXISTS threat_state (
    job_id TEXT PRIMARY KEY REFERENCES analysis_jobs(id) ON DELETE CASCADE, state_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    action TEXT NOT NULL, old_status TEXT, new_status TEXT, old_severity TEXT, new_severity TEXT,
    note TEXT NOT NULL, timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alert_actions_alert ON alert_actions(alert_id,id DESC);
CREATE TABLE IF NOT EXISTS model_metadata (
    checksum TEXT PRIMARY KEY, info_json TEXT NOT NULL, loaded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK(id=1), value_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approved_aps (id INTEGER PRIMARY KEY CHECK(id=1), value_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    path TEXT NOT NULL, bytes INTEGER NOT NULL, created_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('building','ready')),
    scope TEXT NOT NULL CHECK(scope IN ('retained_detections','threat_events')), metadata_json TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'csv' CHECK(format IN ('csv','pdf','xlsx'))
);
CREATE INDEX IF NOT EXISTS reports_job ON reports(job_id,created_at DESC);
CREATE TABLE IF NOT EXISTS replay_sources (
    id TEXT PRIMARY KEY, filename TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('pcap','pcapng')),
    path TEXT NOT NULL UNIQUE, bytes INTEGER NOT NULL, sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL, provenance TEXT NOT NULL CHECK(provenance IN ('user_provided_capture','application_live_capture')),
    metadata_json TEXT NOT NULL
);

-- Capture identity is scoped to one analysis, never shared across recordings.
CREATE TABLE IF NOT EXISTS frame_networks (
    detection_id INTEGER PRIMARY KEY REFERENCES detections(id) ON DELETE CASCADE,
    bssid TEXT, ssid TEXT
);
CREATE INDEX IF NOT EXISTS named_frames ON frame_networks(ssid,bssid) WHERE ssid IS NOT NULL;
CREATE TABLE IF NOT EXISTS capture_networks (
    job_id TEXT NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    bssid TEXT NOT NULL, ssid TEXT, PRIMARY KEY(job_id,bssid)
) WITHOUT ROWID;

-- Single durable filesystem transaction. The writer flips committed in the same
-- transaction that removes sessions. Recovery can then restore or purge staged files.
CREATE TABLE IF NOT EXISTS session_deletion (
    slot INTEGER PRIMARY KEY CHECK(slot=1), token TEXT NOT NULL,
    plan_json TEXT NOT NULL, committed INTEGER NOT NULL DEFAULT 0
);

-- v5. One compressed block of the exact ordered AWID inputs per inference batch.
CREATE TABLE IF NOT EXISTS wireless_observations (
    detection_id INTEGER PRIMARY KEY REFERENCES detections(id) ON DELETE CASCADE,
    metadata BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS awid_vectors (
    job_id TEXT NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    last_row INTEGER NOT NULL, block BLOB NOT NULL, PRIMARY KEY(job_id,last_row)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS network_records (
    job_id TEXT NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('packets','flows','dns','arp','events','incidents','predictions','links','devices')),
    seq INTEGER NOT NULL, body TEXT NOT NULL CHECK(json_valid(body)),
    PRIMARY KEY(job_id,kind,seq)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS network_flow ON network_records(job_id,kind,json_extract(body,'$.flow_id'))
    WHERE kind IN ('packets','dns','events','predictions');
CREATE INDEX IF NOT EXISTS network_event_time ON network_records(job_id,kind,json_extract(body,'$.timestamp'))
    WHERE kind='events';
CREATE TABLE IF NOT EXISTS network_config (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL);
