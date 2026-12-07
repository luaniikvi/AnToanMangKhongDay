"""Phase 6 CONTRACTS only, never observed attacks or efficacy ground truth.

Synthetic prediction records isolate policy/storage rules. File and capture-pipe
integration uses the actual original estimator and TShark, with explicitly
constructed PCAP bytes; it never opens an adapter or seeds production telemetry.
"""

from copy import deepcopy
from contextlib import closing
import csv
import io
import json
from pathlib import Path
import re
import sqlite3
import struct
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.app.core.inference import artifact_checksums
from backend.app.core.threat_policy import feed, initial_state, policy_info
from backend.app.database.store import Store, APP_ID, now
from backend.app.main import create_app
from backend.app.server_config import ServerConfig
from backend.app.services.errors import ServiceError
from backend.app.services import pdf_report
from backend.app.services.reports import spreadsheet_text
from backend.app.database import threats
from capture_fixtures import wifi_frames
from test_phase3_api import BASE, client, wait_job
from test_phase5_streaming import install_contract_pump, live_options, wait as wait_stream, upload_source

ROOT = Path(__file__).resolve().parents[1]


def contract_records(count=3, *, first=1, class_id=1, score=.95, coverage=.8, status='predicted', start=100.):
    labels = {0:'normal',1:'flooding',2:'impersonation',3:'injection',None:None}
    return [{'source_row':index, 'source_timestamp':str(start+(index-first)*.01), 'timestamp':now(),
             'mode':'offline', 'class_id':class_id, 'predicted_label':labels[class_id],
             'prediction_score':score, 'status':status, 'available_features':int(75*coverage),
             'feature_coverage':coverage, 'expected_class_id':None, 'class_probabilities':None}
            for index in range(first,first+count)]


def contract_capture(count=30):
    frame = wifi_frames()[1]
    return struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,127)+b''.join(
        struct.pack('<IIII',100+index//100,index%100*10000,len(frame),len(frame))+frame for index in range(count))


def create_job(db, *, kind='pcap', mode='offline'):
    key=uuid4().hex
    db.write('create_job',{'id':key,'filename':'CONTRACT-policy.'+kind,'kind':kind,'mode':mode,
                         'source_bytes':1,'input_path':None,'csv_layout':'awid','settings':{}})
    assert db.write('start',{'id':key})
    return key


def append(db,key,records):
    return db.write('append_batch',{'id':key,'records':records,'progress':{},
        'model_checksum':'c'*64,'feature_schema_checksum':'d'*64})


def complete(db,key,count=3,status='complete'):
    db.write('finish',{'id':key,'status':status,'summary':{'mode':'offline','samples':count},
                      'error':None if status=='complete' else {'code':'CONTRACT_LATE_FAILURE'}})


@pytest.mark.parametrize('options',[
    {'class_id':0},{'class_id':None,'score':None,'coverage':0,'status':'insufficient_data'},
    {'status':'low_confidence'},{'score':.799},{'coverage':.199},
])
def test_policy_never_alerts_without_qualifying_evidence(options):
    state=initial_state('pcap')
    assert feed(state,contract_records(30,**options))==[]
    assert state['counts']['events_created']==0


def test_policy_threshold_deduplication_priority_and_bounded_evidence():
    state=initial_state('pcap')
    assert feed(state,contract_records(2))==[]
    changed=feed(state,contract_records(1,first=3,start=100.02))
    assert len(changed)==1 and changed[0]['event']['sample_count']==3
    identity=changed[0]['event']['id']
    changed=feed(state,contract_records(57,first=4,start=100.03))
    event=changed[0]['event']
    assert event['id']==identity and event['sample_count']==60 and event['policy_severity']=='high'
    assert len(event['samples'])==12 and event['samples'][0]['source_row']==1
    assert feed(state,contract_records(60))==[]
    assert state['counts']['eligible']==60 and state['counts']['events_created']==1
    assert len(json.dumps(state))<16*1024


def test_source_windows_gap_and_category_separation_are_not_processing_speed():
    state=initial_state('pcap')
    first=feed(state,contract_records(3))[0]['event']['id']
    continued=feed(state,contract_records(3,first=4,start=110.))[0]['event']['id']
    assert first==continued
    next_event=feed(state,contract_records(3,first=7,start=150.))[0]['event']['id']
    assert next_event!=first
    other=feed(state,contract_records(3,first=10,class_id=2,start=151.))[0]['event']
    assert other['class_id']==2 and other['id'] not in (first,next_event)
    separate=feed(initial_state('pcap'),contract_records(3))[0]['event']['id']
    assert separate!=first


@pytest.mark.parametrize('score,coverage',[(.85,.8),(.95,.3)])
def test_count_alone_does_not_establish_high_priority(score,coverage):
    event=feed(initial_state('pcap'),contract_records(60,score=score,coverage=coverage))[0]['event']
    assert event['policy_severity']=='medium'


def test_csv_uses_rows_without_fake_timestamps_or_high_rate_claim():
    records=contract_records(60)
    for row in records: row['source_timestamp']=None
    event=feed(initial_state('csv'),records)[0]['event']
    assert event['basis']=='source_rows' and event['policy_severity']=='medium'
    assert event['first_source_timestamp'] is None
    assert feed(initial_state('csv'),[records[0],{**records[1],'source_row':101},{**records[2],'source_row':201}])==[]


def test_invalid_or_backwards_capture_clock_is_never_silently_retimed():
    state=initial_state('pcap')
    values=contract_records(4)
    values[1]['source_timestamp']='nan'
    values[2]['source_timestamp']='99'
    values[3]['source_timestamp']=None
    assert feed(state,values)==[]
    assert state['counts']['invalid_source_time']==2
    assert state['counts']['nonmonotonic_source_time']==1


def test_pending_threshold_survives_batch_boundaries_but_not_source_windows():
    state=initial_state('pcap')
    assert feed(state,contract_records(2,start=109.97))==[]
    assert feed(state,contract_records(2,first=3,start=110.))==[]
    event=feed(state,contract_records(1,first=5,start=110.02))[0]
    assert event['members']==[3,4,5]


def test_db_atomic_membership_finalize_invalidate_and_history(client):
    db=client.app.state.runtime.db
    key=create_job(db)
    result=append(db,key,contract_records(3))
    assert result['alert_changes']['count']==1 and result['retained_rows']==3
    event=client.get('/api/alerts').json()['items'][0]
    assert event['evidence_status']=='provisional' and event['sample_count']==3
    assert client.get('/api/history').json()['total']==0
    running=client.get('/api/history',params={'include_provisional':True}).json()['items']
    assert all(row['alert_id']==event['id'] for row in running)
    with pytest.raises(ServiceError): append(db,key,contract_records(3))  # duplicate details roll back policy too
    assert client.get('/api/alerts/'+event['id']).json()['sample_count']==3
    complete(db,key)
    assert client.get('/api/alerts/'+event['id']).json()['evidence_status']=='valid'
    assert client.get('/api/history',params={'severity':'low'}).json()['total']==3
    assert client.post('/api/alerts',json={'detection_id':running[0]['id'],'severity':'low','title':'CONTRACT','note':'CONTRACT'}).status_code==409
    failed=create_job(db)
    append(db,failed,contract_records(3))
    complete(db,failed,status='failed')
    invalid=client.get('/api/alerts',params={'evidence_status':'invalidated'}).json()['items'][0]
    assert invalid['invalidation_reason']=='CONTRACT_LATE_FAILURE' and invalid['detection_id'] is None
    assert invalid['evidence']['attack_confirmed'] is False
    assert client.get('/api/history',params={'job_id':failed}).json()['total']==0


def test_policy_continues_after_detail_retention_and_failure_does_not_fake_success(tmp_path):
    app=create_app(ServerConfig(runtime_dir=tmp_path,max_detections_per_job=1))
    with TestClient(app,base_url=BASE) as c:
        db=app.state.runtime.db;key=create_job(db)
        append(db,key,contract_records(3))
        append(db,key,contract_records(20,first=4,start=100.03))
        complete(db,key,23)
        event=c.get('/api/alerts').json()['items'][0]
        assert event['sample_count']==23 and event['severity']=='medium'
        assert c.get('/api/history').json()['total']==1
        assert c.delete('/api/analysis/jobs/'+key).status_code==409
        assert c.patch('/api/alerts/'+event['id'],json={'status':'resolved'}).status_code==200
        assert c.delete('/api/analysis/jobs/'+key).status_code==200


def test_review_state_priority_override_new_activity_and_bounded_audit(client):
    db=client.app.state.runtime.db;key=create_job(db)
    append(db,key,contract_records(3))
    event=client.get('/api/alerts').json()['items'][0];url='/api/alerts/'+event['id']
    assert client.patch(url,json={'status':'investigating','note':'CONTRACT triage'}).status_code==200
    assert client.patch(url,json={'status':'resolved','severity':'low'}).status_code==200
    # Explicitly changing medium->low creates a reviewer override.
    append(db,key,contract_records(7,first=4,start=100.03))
    assert client.patch(url,json={'severity':'low'}).status_code==200
    append(db,key,contract_records(50,first=11,start=100.1))
    value=client.get(url).json()
    assert value['status']=='resolved' and value['new_activity_after_review']
    assert value['severity']=='low' and value['policy_severity']=='high' and value['severity_overridden']
    assert client.patch(url,json={'status':'investigating'}).status_code==409
    value=client.patch(url,json={'status':'open','use_policy_severity':True}).json()
    assert value['severity']=='high' and not value['severity_overridden']
    for index in range(24):
        assert client.patch(url,json={'note':'CONTRACT note '+str(index)}).status_code==200
    assert len(client.get(url).json()['actions'])==20
    assert client.patch(url,json={'use_policy_severity':True,'severity':'medium'}).status_code==422


def test_review_acknowledges_only_observations_actually_shown(client):
    db=client.app.state.runtime.db;key=create_job(db)
    append(db,key,contract_records(3))
    event=client.get('/api/alerts').json()['items'][0];url='/api/alerts/'+event['id']
    append(db,key,contract_records(3,first=4,start=100.03))
    value=client.patch(url,json={'status':'resolved','reviewed_sample_count':3}).json()
    assert value['sample_count']==6 and value['reviewed_count']==3 and value['new_activity_after_review']
    assert client.get('/api/dashboard/stats').json()['alerts_requiring_attention']==1
    assert client.patch(url,json={'status':'resolved','reviewed_sample_count':7}).status_code==409


def test_alert_quota_rolls_back_new_event_and_its_evidence_atomically(client,monkeypatch):
    monkeypatch.setattr(threats,'ALERT_LIMIT',1)  # Bounded contract limit only.
    db=client.app.state.runtime.db;key=create_job(db)
    append(db,key,contract_records(3))
    with pytest.raises(ServiceError) as caught:
        append(db,key,contract_records(3,first=4,class_id=2,start=100.03))
    assert caught.value.code=='alert_quota'
    assert client.get('/api/alerts').json()['total']==1
    assert client.get('/api/history',params={'include_provisional':True}).json()['total']==3
    complete(db,key)
    assert client.get('/api/analysis/jobs/'+key).json()['summary']['threat_policy']['events_created']==1


def test_search_filters_pagination_and_literal_metacharacters(client):
    db=client.app.state.runtime.db
    for category in (1,2,3):
        key=create_job(db,mode='replay' if category==2 else 'offline')
        append(db,key,contract_records(3,class_id=category));complete(db,key)
    assert client.get('/api/alerts',params={'q':'flooding'}).json()['total']==1
    assert client.get('/api/alerts',params={'q':"%' OR 1=1 --"}).json()['total']==0
    assert client.get('/api/alerts',params={'q':'%'}).json()['total']==0
    assert client.get('/api/alerts',params={'mode':'replay','origin':'automatic_policy','evidence_status':'valid'}).json()['total']==1
    first=client.get('/api/alerts',params={'limit':1}).json()
    second=client.get('/api/alerts',params={'limit':1,'offset':1}).json()
    assert first['total']==3 and first['items'][0]['id']!=second['items'][0]['id']
    assert client.get('/api/history',params={'q':'Injection'}).json()['total']==3
    assert client.get('/api/alerts',params={'q':'x'*129}).status_code==422
    assert client.get('/api/alerts',params={'from_time':'2026-01-01T00:00:00'}).status_code==422
    assert client.get('/api/alerts',params={'from_time':'2026-02-01T00:00:00Z','to_time':'2026-01-01T00:00:00Z'}).status_code==422


def test_reports_csv_pdf_provenance_escaping_and_scope(client):
    db=client.app.state.runtime.db;key=create_job(db)
    append(db,key,contract_records(12));complete(db,key,12)
    event=client.get('/api/alerts').json()['items'][0]
    client.patch('/api/alerts/'+event['id'],json={'note':'=HYPERLINK("unsafe") - CONTRACT only'})
    report=client.post('/api/reports',json={'job_id':key,'scope':'threat_events'}).json()
    download=client.get('/api/reports/'+report['id']+'/download')
    rows=list(csv.DictReader(io.StringIO(download.text)))
    assert len(rows)==1 and rows[0]['note'].startswith("'=")
    assert rows[0]['mode']=='offline' and json.loads(rows[0]['evidence'])['attack_confirmed'] is False
    assert report['metadata']['scope_items_included']==1 and report['format']=='csv'
    response=client.post('/api/reports',json={'job_id':key,'scope':'threat_events','format':'pdf'})
    assert response.status_code==201,response.text
    pdf=response.json();body=client.get('/api/reports/'+pdf['id']+'/download')
    assert body.content.startswith(b'%PDF-') and 'application/pdf' in body.headers['content-type']
    assert pdf['metadata']['pages']==2 and pdf['metadata']['mode']=='offline'
    assert client.get('/api/reports',params={'format':'pdf'}).json()['total']==1
    assert client.post('/api/reports',json={'job_id':key,'format':'pdf'}).status_code==422
    assert client.delete('/api/reports/'+pdf['id']).status_code==200
    assert client.get('/api/reports/'+pdf['id']).status_code==404


@pytest.mark.parametrize('prefix',['=','+','-','@','  =','\t=','\r=','\n='])
def test_spreadsheet_cells_are_not_executable_formulas(prefix):
    assert spreadsheet_text(prefix+'CONTRACT').startswith("'")


def test_pdf_capability_error_leaves_no_partial_or_registered_report(client,monkeypatch):
    db=client.app.state.runtime.db;key=create_job(db)
    append(db,key,contract_records(3));complete(db,key)
    monkeypatch.setattr(pdf_report,'font_files',lambda:None)
    assert not client.get('/api/reports/capabilities').json()['pdf']
    response=client.post('/api/reports',json={'job_id':key,'scope':'threat_events','format':'pdf'})
    assert response.status_code==503 and response.json()['error']['code']=='pdf_unavailable'
    assert client.get('/api/reports').json()['total']==0
    assert not list(client.app.state.runtime.storage.reports.iterdir())


def test_pdf_summary_limit_and_pdf_byte_quota_are_explicit(client,monkeypatch,tmp_path):
    monkeypatch.setattr(pdf_report,'PDF_EVENT_LIMIT',1)
    db=client.app.state.runtime.db;key=create_job(db)
    append(db,key,contract_records(3))
    append(db,key,contract_records(3,first=4,class_id=2,start=100.03))
    complete(db,key,6)
    response=client.post('/api/reports',json={'job_id':key,'scope':'threat_events','format':'pdf'})
    assert response.status_code==201,response.text
    metadata=response.json()['metadata']
    assert metadata['scope_items_included']==1 and metadata['scope_items_total']==2
    assert not metadata['all_scope_items_included'] and metadata['pages']==2
    assert client.delete('/api/reports/'+response.json()['id']).status_code==200
    from dataclasses import replace
    report_service=client.app.state.runtime.reports
    report_service.config=replace(report_service.config,report_storage_bytes=1024)
    response=client.post('/api/reports',json={'job_id':key,'scope':'threat_events','format':'pdf'})
    assert response.status_code==507
    assert not list(report_service.storage.reports.glob('*.part'))
    assert client.get('/api/reports').json()['total']==0
    assert not list(report_service.storage.reports.iterdir())


def test_real_model_tshark_offline_replay_and_contract_live_use_same_policy(client):
    before=artifact_checksums()
    body=contract_capture(30)
    response=client.post('/api/analyze/pcap?filename=CONTRACT-triage.pcap',content=body,headers={'Content-Type':'application/octet-stream'})
    assert response.status_code==202,response.text
    key=response.json()['id'];job=wait_job(client,key)
    assert job['status']=='complete',job
    observed=client.get('/api/history',params={'job_id':key}).json()['items']
    eligible=[row for row in observed if row['class_id'] in (1,2,3) and row['status']=='predicted' and row['prediction_score']>=.8 and row['feature_coverage']>=.2]
    assert len(eligible)>=3  # actual model outputs; these labels are NOT ground truth
    automatic=client.get('/api/alerts',params={'job_id':key}).json()['items']
    assert sum(event['sample_count'] for event in automatic)==len(eligible)
    source=upload_source(client,body,'CONTRACT-triage.pcap')
    started=client.post('/api/replay/start',json={'source_id':source['id'],'speed':16.}).json()
    assert wait_stream(client,'replay')['status']=='complete'
    replay=client.get('/api/alerts',params={'job_id':started['id']}).json()['items']
    assert replay and all(event['mode']=='replay' and event['evidence_status']=='valid' for event in replay)
    diagnostic,pumps=install_contract_pump(client,body)
    live=client.post('/api/capture/start',json=live_options()).json()
    assert wait_stream(client,'live')['status']=='complete'
    live_events=client.get('/api/alerts',params={'job_id':live['id']}).json()['items']
    assert live_events and all(event['mode']=='live' for event in live_events)
    assert diagnostic.restored==1 and all(not thread.is_alive() for thread in pumps[0].readers)
    assert artifact_checksums()==before


def test_recovery_invalidates_provisional_events_without_replaying_them(tmp_path):
    cfg=ServerConfig(runtime_dir=tmp_path)
    first=Store(cfg);first.start()
    key=create_job(first);append(first,key,contract_records(3));first.close()
    with TestClient(create_app(cfg),base_url=BASE) as c:
        event=c.get('/api/alerts').json()['items'][0]
        assert event['evidence_status']=='invalidated' and event['invalidation_reason']=='server_interrupted'
        assert event['detection_id'] is None and c.get('/api/history').json()['total']==0
        assert c.get('/api/dashboard/stats').json()['active_alerts']==0


@pytest.mark.parametrize('version',[1,2])
def test_actual_legacy_alert_report_migration_preserves_content(tmp_path,version):
    schema=(ROOT/'backend/app/database/schema.sql').read_text()
    schema=schema.replace('    automatic_alert_id TEXT REFERENCES alerts(id) ON DELETE SET NULL,\n','')
    old_alerts="""CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,detection_id INTEGER NOT NULL UNIQUE REFERENCES detections(id) ON DELETE CASCADE,
        mode TEXT NOT NULL,origin TEXT NOT NULL CHECK(origin='manual_review'),status TEXT NOT NULL,severity TEXT NOT NULL,
        title TEXT NOT NULL,note TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL
    );"""
    schema=re.sub(r'CREATE TABLE IF NOT EXISTS alerts \(.*?\n\);',old_alerts,schema,flags=re.S)
    for table in ('threat_state','alert_actions'):
        schema=re.sub(r'CREATE TABLE IF NOT EXISTS '+table+r' \(.*?\n\);','',schema,flags=re.S)
    schema='\n'.join(line for line in schema.splitlines() if not any(name in line for name in ('alerts_job ON','alerts_evidence ON','detections_alert ON','alert_actions_alert ON')))
    schema=schema.replace("scope IN ('retained_detections','threat_events')","scope='retained_detections'")
    schema=schema.replace(",\n    format TEXT NOT NULL DEFAULT 'csv' CHECK(format IN ('csv','pdf'))",'')
    dbfile=tmp_path/'sentinel.sqlite3';key=uuid4().hex;alert=uuid4().hex;report=uuid4().hex
    filename=tmp_path/'reports'/('.sentinel-report-'+report+'.csv');filename.parent.mkdir();filename.write_bytes(b'CONTRACT legacy report')
    with closing(sqlite3.connect(dbfile)) as conn:
        conn.executescript(schema)
        conn.execute(f'PRAGMA application_id={APP_ID}');conn.execute(f'PRAGMA user_version={version}')
        conn.execute('INSERT INTO analysis_sessions VALUES (?,?,?,?,?)',(key,'CONTRACT legacy','offline',now(),now()))
        conn.execute("INSERT INTO analysis_jobs(id,session_id,mode,kind,filename,source_bytes,csv_layout,status,created_at,finished_at,retained_rows) VALUES (?,?, 'offline','csv','CONTRACT.csv',1,'awid','complete',?,?,1)",(key,key,now(),now()))
        conn.execute("INSERT INTO detections(job_id,source_row,timestamp,mode,class_id,predicted_label,prediction_score,status,available_features,feature_coverage,model_checksum,feature_schema_checksum) VALUES (?,1,?,'offline',1,'flooding',.95,'predicted',75,1,?,?)",(key,now(),'c'*64,'d'*64))
        conn.execute("INSERT INTO alerts VALUES (?,1,'offline','manual_review','investigating','medium','CONTRACT legacy','Ghi chú kiểm thử',?,?)",(alert,now(),now()))
        conn.execute("INSERT INTO reports VALUES (?,?,?,?,?,'ready','retained_detections',?)",(report,key,str(filename),filename.stat().st_size,now(),'{"CONTRACT":true}'))
        conn.commit()
    db=Store(ServerConfig(runtime_dir=tmp_path));db.start()
    try:
        value=db.read('alert',{'id':alert})
        assert value['note']=='Ghi chú kiểm thử' and value['status']=='investigating' and value['origin']=='manual_review'
        assert value['job_id']==key and value['prediction_score']==.95
        assert db.read('report',{'id':report})['format']=='csv'
        assert filename.read_bytes()==b'CONTRACT legacy report'
    finally: db.close()
    with closing(sqlite3.connect(dbfile)) as conn:
        assert conn.execute('PRAGMA user_version').fetchone()[0]==3
        assert not conn.execute('PRAGMA foreign_key_check').fetchall()
