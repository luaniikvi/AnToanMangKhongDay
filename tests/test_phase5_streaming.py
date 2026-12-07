"""Phase 5 CONTRACT tests, not network capture/attack/independent efficacy.

Replay/extraction use the original estimator and actual TShark. Capture-pipe
tests replace only Dumpcap/driver with explicitly constructed in-memory PCAP;
they NEVER open a network adapter or demonstrate hardware compatibility.
"""

from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import queue
import sqlite3
import struct
import threading
import time

from fastapi.testclient import TestClient
import pytest

from backend.app.core.inference import artifact_checksums
from backend.app.core.live_capture import CapturedPacket, DumpcapPump, PacketQueue
from backend.app.database.store import APP_ID, Store
from backend.app.main import create_app
from backend.app.server_config import ServerConfig
from capture_fixtures import pcap_bytes, pcapng_bytes, wifi_frames

BASE='http://127.0.0.1:8000'


def wait(client, mode, timeout=35):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        state=client.get('/api/capture/status' if mode=='live' else '/api/replay/status').json()
        if not state['active']: return state
        time.sleep(.02)
    raise AssertionError(f'CONTRACT {mode} worker failed to stop')


@pytest.fixture
def client(tmp_path):
    app=create_app(ServerConfig(runtime_dir=tmp_path,event_interval=.01))
    before=artifact_checksums()
    with TestClient(app,base_url=BASE) as c: yield c
    assert artifact_checksums()==before
    assert not app.state.runtime.db._thread.is_alive()
    assert not app.state.runtime.jobs._thread.is_alive()
    assert app.state.runtime.streaming._thread is None or not app.state.runtime.streaming._thread.is_alive()
    assert not app.state.runtime.jobs.stats()['stream_active']


def upload_source(client, body=None, filename='CONTRACT.pcap'):
    response=client.post('/api/replay/sources',params={'filename':filename},content=pcap_bytes() if body is None else body,
                         headers={'Content-Type':'application/octet-stream'})
    assert response.status_code==201,response.text
    return response.json()


class ContractChild:
    def __init__(self, body):
        self.stdout=io.BytesIO(body);self.stderr=io.BytesIO(b'CONTRACT process only; NOT captured traffic')
        self.code=0
    def poll(self): return self.code
    def wait(self,timeout=None): return self.code
    def terminate(self): self.code=-1
    def kill(self): self.code=-9


class ContractDiagnostics:
    def __init__(self, blocked=False): self.blocked=blocked;self.restored=0
    def capabilities(self,key,refresh=False,cancel=None):
        return {'id':key,'name':'CONTRACT-NOT-A-REAL-INTERFACE','tools':{'dumpcap':'CONTRACT-NOT-EXECUTED'},
            'blockers':[{'code':'npcap_dot11_disabled','message':'CONTRACT disabled raw 802.11'}] if self.blocked else [],
            'monitor_mode':'supported','capture_verified':False,'current_mode':'managed'}
    def restore(self,evidence):
        self.restored+=1
        return {'status':'prior_mode_confirmed','CONTRACT_ONLY':True}


def install_contract_pump(client, body=None):
    rt=client.app.state.runtime
    diagnostic=ContractDiagnostics()
    rt.streaming.diagnostics=diagnostic
    instances=[]
    def factory(args,config,**kwargs):
        assert args[0]=='CONTRACT-NOT-EXECUTED' and '-w' in args and '-I' in args
        assert args[args.index('-f')+1]=='wlan host 02:00:00:00:00:01'
        pump=DumpcapPump(args,config,popen=lambda *a,**kw:ContractChild(pcap_bytes() if body is None else body),**kwargs)
        instances.append(pump)
        return pump
    rt.streaming.pump_factory=factory
    return diagnostic,instances


def live_options(**extra):
    return {'interface_id':'a'*24,'network_bssid':'02:00:00:00:00:01','authorized':True,'monitor_mode_ack':True,
            'duration_seconds':10,**extra}


def test_packet_queue_bounds_and_precise_application_drop_count():
    q=PacketQueue(2,10)
    one=CapturedPacket(1,b'123456','1',6,0.)
    assert q.offer(one) and not q.offer(one)
    assert q.stats()['bytes']==6 and q.stats()['dropped_packets']==1
    assert q.get()==one
    assert q.offer(one)
    assert q.stats()['peak_bytes']<=10 and q.stats()['peak_items']<=2


@pytest.mark.parametrize('body,code',[(pcap_bytes([b'\0'*64],link=1),'wrong_link_type'),(b'bad','capture_truncated_stream')])
def test_capture_pipe_refuses_incompatible_bytes_without_inference(body,code):
    pump=DumpcapPump(['CONTRACT'],ServerConfig(),popen=lambda *a,**kw:ContractChild(body))
    pump.start();assert pump.done.wait(2);pump.stop()
    assert pump.error.code==code and pump.captured==0
    assert not any(t.is_alive() for t in pump.readers)


def test_capture_pipe_complete_records_and_bounded_drop_metrics():
    cfg=ServerConfig(stream_queue_items=2)
    pump=DumpcapPump(['CONTRACT'],cfg,popen=lambda *a,**kw:ContractChild(pcap_bytes()))
    pump.start();assert pump.done.wait(2);pump.stop()
    assert pump.error is None and pump.captured==5
    assert pump.queue.stats()['dropped_packets']==3
    assert pump.evidence()['kernel_drops'] is None
    assert pump.queue.get().index==1


@pytest.mark.parametrize('kind,body',[('pcap',pcap_bytes()),('pcapng',pcapng_bytes())])
def test_replay_real_tool_and_model_with_contract_sources(client,kind,body):
    source=upload_source(client,body,f'CONTRACT.{kind}')
    assert source['provenance']=='user_provided_capture' and 'path' not in source
    assert source['sha256']==hashlib.sha256(body).hexdigest()
    assert not source['metadata']['decoded_80211_verified']
    response=client.post('/api/replay/start',json={'source_id':source['id'],'speed':16.0})
    assert response.status_code==202,response.text
    state=wait(client,'replay')
    assert state['status']=='complete',state
    assert state['capture_verified'] is False and state['processed_samples']==5
    assert state['summary']['mode']=='replay' and state['summary']['original_timing_preserved']
    rows=client.get('/api/detections',params={'job_id':response.json()['id'],'limit':20}).json()
    assert rows['total']==5 and all(x['mode']=='replay' and not x['results_provisional'] for x in rows['items'])
    assert all(x['source_timestamp'] is not None for x in rows['items'])
    assert client.get('/api/capture/status').json()['capture_verified'] is False
    assert client.get('/api/alerts').json()['total']==0
    assert client.get('/api/dashboard/stats').json()['sessions_by_mode']['replay']==1
    report=client.post('/api/reports',json={'job_id':response.json()['id']})
    assert report.status_code==201
    downloaded=client.get('/api/reports/'+report.json()['id']+'/download')
    assert b'replay,' in downloaded.content


def test_live_contract_pipeline_and_recorded_source_are_labeled(client):
    diagnostic,pumps=install_contract_pump(client)
    response=client.post('/api/capture/start',json=live_options(record_capture=True,frequency_mhz=2412))
    assert response.status_code==202,response.text
    state=wait(client,'live')
    assert state['status']=='complete',state
    assert state['capture_verified'] and state['processed_samples']==5
    assert diagnostic.restored==1 and all(not x.is_alive() for x in pumps[0].readers)
    job=client.get(response.json()['job_url']).json()
    assert job['mode']=='live' and job['summary']['live_capture_performed']
    assert client.get('/api/history',params={'mode':'live'}).json()['total']==5
    source=client.get('/api/replay/sources').json()['items'][0]
    assert source['provenance']=='application_live_capture'
    assert source['metadata']['capture_job_id']==job['id']
    assert client.get('/api/alerts').json()['total']==0
    assert not list(client.app.state.runtime.storage.captures.glob('*.part'))


@pytest.mark.parametrize('body,extra,expected',[
    (pcap_bytes([b'\0'*64],link=1),{},'wrong_link_type'),
    (pcap_bytes(),{'frequency_mhz':2462},'wrong_channel'),
])
def test_live_contract_error_is_not_success_or_normal(client,body,extra,expected):
    diagnostic,pumps=install_contract_pump(client,body)
    response=client.post('/api/capture/start',json=live_options(**extra))
    assert response.status_code==202
    state=wait(client,'live')
    assert state['status']=='failed' and state['error']['code']==expected,state
    assert client.get('/api/history').json()['total']==0
    assert not client.app.state.runtime.jobs.stats()['stream_active']
    assert diagnostic.restored==1


def test_reported_hardware_blocker_never_launches_capture(client):
    client.app.state.runtime.streaming.diagnostics=ContractDiagnostics(blocked=True)
    def forbidden(*a,**kw): raise AssertionError('Capture must not launch with known blocker')
    client.app.state.runtime.streaming.pump_factory=forbidden
    response=client.post('/api/capture/start',json=live_options())
    assert response.status_code==202
    state=wait(client,'live')
    assert not state['active'] and not state['capture_verified'] and state['status']=='blocked'
    assert state['error']['code']=='npcap_dot11_disabled'


@pytest.mark.parametrize('extra',[{'authorized':False},{'monitor_mode_ack':False},{'network_bssid':'ff:ff:ff:ff:ff:ff'},
    {'network_bssid':'02:00:00:00:00:01;whoami'},{'interface_id':'rpcap://host/x'},{'duration_seconds':10000}])
def test_start_requires_explicit_valid_network_scope(client,extra):
    assert client.post('/api/capture/start',json=live_options(**extra)).status_code==422
    assert not client.get('/api/capture/status').json()['active']


def test_replay_stop_exclusive_admission_source_pin_and_cleanup(client):
    source=upload_source(client)
    started=client.post('/api/replay/start',json={'source_id':source['id'],'speed':.25})
    assert started.status_code==202
    assert client.delete('/api/replay/sources/'+source['id']).status_code==409
    assert client.put('/api/settings',json={'confidence_threshold':.6,'batch_size':512,'theme':'dark','page_size':50}).status_code==409
    assert client.post('/api/analyze/csv?filename=CONTRACT.csv',content=b'1,2,3',headers={'Content-Type':'text/csv'}).status_code==409
    assert client.post('/api/replay/stop',json={'session_id':'0'*32}).status_code==409
    response=client.post('/api/replay/stop',json={'session_id':started.json()['id']})
    assert response.status_code==202
    state=wait(client,'replay')
    assert state['status']=='cancelled' and client.get('/api/history').json()['total']==0
    assert client.delete('/api/replay/sources/'+source['id']).status_code==200
    assert client.get('/api/replay/sources').json()['total']==0
    assert not list(client.app.state.runtime.storage.captures.iterdir())


def test_replay_source_validation_identity_and_quota(client):
    for body in (b'not a pcap',pcap_bytes([b'\0'*64],link=1)):
        response=client.post('/api/replay/sources?filename=CONTRACT.pcap',content=body,headers={'Content-Type':'application/octet-stream'})
        assert response.status_code==422
    assert client.get('/api/replay/sources').json()['total']==0
    source=upload_source(client)
    private=client.app.state.runtime.db.read('source_private',{'id':source['id']})
    Path(private['path']).write_bytes(b'CONTRACT modified input')
    response=client.post('/api/replay/start',json={'source_id':source['id']})
    assert response.status_code==409 and response.json()['error']['code']=='input_changed'
    assert not client.app.state.runtime.jobs.stats()['stream_active']


def test_database_v1_upgrade_preserves_legacy_data(tmp_path):
    cfg=ServerConfig(runtime_dir=tmp_path)
    old_schema=(Path('backend/app/database/schema.sql').read_text()).split('CREATE TABLE IF NOT EXISTS replay_sources')[0]
    conn=sqlite3.connect(tmp_path/'sentinel.sqlite3')
    try:
        conn.executescript(old_schema)
        conn.execute(f'PRAGMA application_id={APP_ID}');conn.execute('PRAGMA user_version=1')
        conn.execute('INSERT INTO settings VALUES(1,?)',(json.dumps({'CONTRACT':'preserved'}),));conn.commit()
    finally:conn.close()
    db=Store(cfg);db.start()
    try:
        assert db.read('settings')['CONTRACT']=='preserved'
        assert db.read('sources')['total']==0
    finally:db.close()


def test_stop_during_tool_preflight_never_activates_adapter(client,monkeypatch):
    diagnostic,_=install_contract_pump(client)
    entered=threading.Event();released=threading.Event()
    original=client.app.state.runtime.streaming.tool.probe
    def held(*args,**kwargs):
        entered.set()
        assert released.wait(5)
        return original(*args,**kwargs)
    monkeypatch.setattr(client.app.state.runtime.streaming.tool,'probe',held)
    def forbidden(*a,**kw):raise AssertionError('Stop during preflight must prevent capture activation')
    client.app.state.runtime.streaming.pump_factory=forbidden
    response=client.post('/api/capture/start',json=live_options())
    assert entered.wait(3)
    stopped=client.post('/api/capture/stop',json={'session_id':response.json()['id']})
    assert stopped.status_code==202
    released.set()
    state=wait(client,'live')
    assert state['status']=='cancelled' and not state['capture_verified']
    assert diagnostic.restored==0  # No adapter activation occurred.


def test_live_recording_and_scratch_share_capture_quota(client):
    rt=client.app.state.runtime
    diagnostic,pumps=install_contract_pump(client)
    rt.storage.config=replace(rt.storage.config,capture_storage_bytes=1024)
    response=client.post('/api/capture/start',json=live_options(record_capture=True))
    state=wait(client,'live')
    assert response.status_code==202 and state['status']=='failed'
    assert state['error']['code']=='upload_quota'
    assert not pumps and not list(rt.storage.captures.iterdir())


def test_restore_failure_reports_fault_and_does_not_claim_normal_cleanup(client):
    diagnostic,_=install_contract_pump(client)
    diagnostic.restore=lambda evidence:{'status':'manual_restore_required','CONTRACT_ONLY':True}
    response=client.post('/api/capture/start',json=live_options())
    state=wait(client,'live')
    assert state['status']=='failed' and state['error']['code']=='adapter_restore_required'
    assert 'capture_error' not in state and 'capture_error' not in state['summary']
    assert client.get('/api/health').json()['status']=='degraded'
    assert client.get('/api/history').json()['total']==0
    assert client.post('/api/replay/start',json={'source_id':'0'*32}).status_code==503


@pytest.mark.parametrize('body,code',[(b'bad','capture_truncated_stream'),(pcap_bytes([b'\0'*64],link=1),'wrong_link_type')])
def test_capture_error_survives_a_second_restoration_failure(client,body,code):
    # Controlled pipe bytes/driver double, never a physical capture.
    diagnostic,pumps=install_contract_pump(client,body)
    restore_calls=[]
    def restore(evidence):
        restore_calls.append(evidence)
        return {'status':'manual_restore_required','CONTRACT_ONLY':True}
    diagnostic.restore=restore
    response=client.post('/api/capture/start',json=live_options())
    assert response.status_code==202
    state=wait(client,'live')
    assert state['status']=='failed' and state['error']['code']=='adapter_restore_required'
    assert state['capture_error']['code']==code
    assert state['summary']['capture_error']==state['capture_error']
    stored=client.get('/api/analysis/jobs/'+response.json()['id']).json()
    assert stored['summary']['capture_error']==state['capture_error']
    assert state['last_prediction'] is None and not state['capture_verified']
    assert len(restore_calls)==1 and all(not t.is_alive() for t in pumps[0].readers)


def test_source_restart_keeps_registered_capture_and_removes_only_owned_orphan(tmp_path):
    cfg=ServerConfig(runtime_dir=tmp_path)
    with TestClient(create_app(cfg),base_url=BASE) as c:
        source=upload_source(c)
    orphan=tmp_path/'captures'/('.sentinel-recording-'+'f'*32+'.pcap')
    orphan.write_bytes(b'CONTRACT orphan from interrupted registration')
    user_file=tmp_path/'captures'/'user-note.txt';user_file.write_text('CONTRACT preserve unknown file')
    with TestClient(create_app(cfg),base_url=BASE) as c:
        assert c.get('/api/replay/sources').json()['items'][0]['id']==source['id']
        assert not orphan.exists() and user_file.exists()


def test_replay_late_invalid_frame_discards_provisional_results(client):
    frames=wifi_frames()[:2]+[b'\0'*6]
    source=upload_source(client,pcap_bytes(frames))
    response=client.post('/api/replay/start',json={'source_id':source['id'],'speed':16.0})
    state=wait(client,'replay')
    assert state['status']=='failed' and state['error']['code']=='not_80211'
    assert client.get('/api/history',params={'job_id':response.json()['id'],'include_provisional':True}).json()['total']==0


def test_replay_timestamp_regression_is_an_error_not_retimed(client):
    data=bytearray(pcap_bytes(wifi_frames()[:2]))
    first_length=len(wifi_frames()[0])
    struct.pack_into('<I',data,24+16+first_length,0)
    source=upload_source(client,bytes(data))
    client.post('/api/replay/start',json={'source_id':source['id'],'speed':16.0})
    state=wait(client,'replay')
    assert state['status']=='failed' and state['error']['code']=='replay_time'
    assert client.get('/api/history').json()['total']==0


def test_replay_rate_updates_to_zero_while_waiting_for_source_time(client):
    source=upload_source(client)
    response=client.post('/api/replay/start',json={'source_id':source['id'],'speed':.25})
    deadline=time.monotonic()+15
    zero_window_seen=False
    while time.monotonic()<deadline:
        state=client.get('/api/replay/status').json()
        if state['processed_samples']>0 and state['packet_rate']==0:
            zero_window_seen=True;break
        time.sleep(.05)
    assert zero_window_seen,'A quiet Replay interval must not keep displaying a stale nonzero packet rate'
    client.post('/api/replay/stop',json={'session_id':response.json()['id']})
    assert wait(client,'replay')['status']=='cancelled'


def test_read_only_capability_queries_do_not_enable_monitor_mode(monkeypatch):
    from backend.app.services import capture_diagnostics as module
    calls=[]
    def read(args,**kwargs):
        calls.append(args)
        output={'-D':r'1. \Device\NPF_{11111111-1111-1111-1111-111111111111} (CONTRACT Wi-Fi)',
                '-L':'  IEEE802_11_RADIO (Radiotap)', 'modes':'managed, monitor', 'mode':'managed', 'channel':'6'}[args[-1]]
        return {'ok':True,'output':output}
    monkeypatch.setattr(module,'command',read)
    monkeypatch.setattr(module,'npcap_state',lambda *a,**kw:{'applicable':True,'dot11_support':True,'admin_only':False,'service_running':True,'dll_present':True,'registry_present':True})
    diagnostics=module.CaptureDiagnostics(ServerConfig())
    diagnostics.tools=lambda:{'tshark':'CONTRACT-TSHARK','dumpcap':'CONTRACT-DUMPCAP','wlanhelper':'CONTRACT-HELPER'}
    entry=diagnostics.interfaces()['items'][0]
    result=diagnostics.capabilities(entry['id'])
    assert result['monitor_mode']=='supported' and result['raw_link_type_reported']
    assert not result['capture_verified'] and not result['blockers']
    assert all('-I' not in args and '-w' not in args and args[-1] not in ('monitor','managed') for args in calls)


def test_start_has_cancellable_id_during_slow_capability_checks(client):
    diagnostic,_=install_contract_pump(client)
    entered=threading.Event();released=threading.Event()
    original=diagnostic.capabilities
    def held(*args,**kwargs):
        entered.set();assert released.wait(5)
        return original(*args,**kwargs)
    diagnostic.capabilities=held
    def forbidden(*a,**kw):raise AssertionError('A cancelled capability preflight cannot activate hardware')
    client.app.state.runtime.streaming.pump_factory=forbidden
    response=client.post('/api/capture/start',json=live_options())
    assert response.status_code==202 and entered.wait(3)
    assert client.get('/api/capture/status').json()['session_id']==response.json()['id']
    assert client.post('/api/capture/stop',json={'session_id':response.json()['id']}).status_code==202
    released.set()
    state=wait(client,'live')
    assert state['status']=='cancelled' and not state['capture_verified']


def test_silent_capture_reports_no_traffic_without_guessing_channel(client):
    rt=client.app.state.runtime
    diagnostic,_=install_contract_pump(client)
    rt.streaming.config=replace(rt.streaming.config,live_no_traffic_seconds=.1)
    released=threading.Event()
    class SilentPipe:
        def __init__(self):self.header=io.BytesIO(pcap_bytes()[:24])
        def read(self,size):
            part=self.header.read(size)
            if part:return part
            released.wait(3);return b''
        def close(self):self.header.close()
    class SilentChild(ContractChild):
        def __init__(self):super().__init__(b'');self.stdout=SilentPipe();self.code=None
        def terminate(self):self.code=-1;released.set()
        def wait(self,timeout=None):return self.code
    pumps=[]
    def factory(args,config,**kwargs):
        p=DumpcapPump(args,config,popen=lambda *a,**kw:SilentChild(),**kwargs);pumps.append(p);return p
    rt.streaming.pump_factory=factory
    client.post('/api/capture/start',json=live_options())
    state=wait(client,'live')
    assert state['status']=='failed' and state['error']['code']=='no_observed_traffic'
    assert not state['capture_verified'] and state['last_prediction'] is None
    assert diagnostic.restored==1 and not any(t.is_alive() for t in pumps[0].readers)
