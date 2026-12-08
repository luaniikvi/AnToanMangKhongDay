"""Final-audit CONTRACT regressions; no physical adapter/capture or efficacy.

Driver/process/USB fixtures below are deliberately controlled software tests.
No registry, driver, Windows adapter or external network is changed.
"""

from dataclasses import replace
import io
import os
import threading

from fastapi.testclient import TestClient
import pytest

from backend.app.core.live_capture import DumpcapPump
from backend.app.main import create_app
from backend.app.server_config import ServerConfig
from backend.app.services import capture_diagnostics as diagnostic_module
from test_phase5_streaming import ContractDiagnostics, ContractChild, live_options, wait
from capture_fixtures import pcap_bytes


@pytest.mark.skipif(os.name != 'nt', reason='Windows tool search paths')
@pytest.mark.parametrize('tool', ['tshark', 'dumpcap'])
def test_tool_discovery_skips_unreadable_optional_volume(monkeypatch, tool):
    # CONTRACT: reproduce WinError 1005 on the old D: location without changing drives.
    from pathlib import Path
    from backend.app.core import tshark as tshark_module
    monkeypatch.delenv('WIFI_SENTINEL_TSHARK', raising=False)
    monkeypatch.setattr(tshark_module.shutil, 'which', lambda name: None)
    def is_file(path):
        if str(path).startswith('D:'):
            raise OSError(1005, 'Unrecognized file system')
        return str(path) == rf'C:\Program Files\Wireshark\{tool}.exe'
    monkeypatch.setattr(Path, 'is_file', is_file)
    if tool == 'tshark':
        result = tshark_module.find_tshark()
    else:
        monkeypatch.setattr(diagnostic_module, 'find_tshark', lambda path: None)
        result = diagnostic_module.CaptureDiagnostics(ServerConfig()).tools()['dumpcap']
    assert str(result) == rf'C:\Program Files\Wireshark\{tool}.exe'


@pytest.fixture
def diagnostic_contract(monkeypatch):
    state={'index':1,'raw':False,'names':[], 'calls':[]}
    def command(args,**kwargs):
        state['calls'].append(args)
        guid=f'{state["index"]:08x}-1111-1111-1111-111111111111'
        name='\\Device\\NPF_{'+guid+'}'
        state['names'].append(name)
        output={'-D':f'1. {name} (CONTRACT USB adapter)', '-L':'  IEEE802_11_RADIO (Radiotap)',
                'modes':'managed, monitor','mode':'managed','channel':'6'}[args[-1]]
        return {'ok':True,'output':output}
    monkeypatch.setattr(diagnostic_module,'command',command)
    monkeypatch.setattr(diagnostic_module,'npcap_state',lambda *a,**kw:
        {'applicable':True,'dot11_support':state['raw'],'admin_only':False,
         'service_running':True,'dll_present':True,'registry_present':True})
    diagnostic=diagnostic_module.CaptureDiagnostics(ServerConfig())
    diagnostic.tools=lambda:{'tshark':'CONTRACT-TSHARK','dumpcap':'CONTRACT-DUMPCAP','wlanhelper':'CONTRACT-HELPER'}
    return diagnostic,state


def test_refresh_interfaces_invalidates_old_driver_diagnostics(diagnostic_contract):
    diagnostic,state=diagnostic_contract
    key=diagnostic.interfaces()['items'][0]['id']
    first=diagnostic.capabilities(key)
    assert first['npcap']['dot11_support'] is False
    state['raw']=True
    diagnostic.interfaces(refresh=True)
    refreshed=diagnostic.capabilities(key)
    assert refreshed['npcap']['dot11_support'] is True
    assert not any(item['code']=='npcap_dot11_disabled' for item in refreshed['blockers'])


def test_repeated_usb_hotplug_keeps_capability_cache_bounded(diagnostic_contract):
    diagnostic,state=diagnostic_contract
    state['raw']=True
    retired=None
    for index in range(1,42):
        state['index']=index
        key=diagnostic.interfaces(refresh=True)['items'][0]['id']
        diagnostic.capabilities(key)
        if retired is None: retired=key
    assert len(diagnostic._capabilities)<=32
    assert retired not in diagnostic._capabilities
    assert all('-I' not in args and '-w' not in args for args in state['calls'])


@pytest.fixture
def client(tmp_path):
    app=create_app(ServerConfig(runtime_dir=tmp_path,event_interval=.01))
    with TestClient(app,base_url='http://127.0.0.1:8000') as client:
        yield client
    assert not app.state.runtime.db._thread.is_alive()
    assert not app.state.runtime.jobs._thread.is_alive()
    assert app.state.runtime.streaming._thread is None or not app.state.runtime.streaming._thread.is_alive()


def test_storage_failure_before_capture_never_restores_adapter(client):
    rt=client.app.state.runtime
    diagnostic=ContractDiagnostics();rt.streaming.diagnostics=diagnostic
    rt.storage.config=replace(rt.storage.config,capture_storage_bytes=1024)
    launched=[]
    def forbidden(*args,**kwargs): launched.append(True);raise AssertionError('No capture can be admitted')
    rt.streaming.pump_factory=forbidden
    response=client.post('/api/capture/start',json=live_options(record_capture=True))
    assert response.status_code==202
    state=wait(client,'live')
    assert state['error']['code']=='upload_quota' and not launched
    assert diagnostic.restored==0
    assert state['adapter_restoration']['status']=='not_activated'
    assert not state['capture_verified'] and not state['summary']['live_capture_performed']


def test_failed_process_spawn_never_restores_adapter(client):
    rt=client.app.state.runtime
    diagnostic=ContractDiagnostics();rt.streaming.diagnostics=diagnostic
    def spawn(*args,**kwargs): raise OSError('CONTRACT executable disappeared before spawn')
    rt.streaming.pump_factory=lambda args,config,**kwargs:DumpcapPump(args,config,popen=spawn,**kwargs)
    response=client.post('/api/capture/start',json=live_options())
    assert response.status_code==202
    state=wait(client,'live')
    assert state['error']['code']=='capture_start'
    assert diagnostic.restored==0 and state['adapter_restoration']['status']=='not_activated'
    assert client.get('/api/history').json()['total']==0


def test_usb_removed_child_error_never_looks_like_success(client):
    rt=client.app.state.runtime
    class SelectedUSB(ContractDiagnostics):
        def __init__(self): super().__init__();self.selected=[];self.restored_names=[]
        def capabilities(self,key,**kwargs):
            self.selected.append(key)
            return {**super().capabilities(key,**kwargs),'name':'CONTRACT-USB-ONLY'}
        def restore(self,evidence):
            self.restored_names.append(evidence['name'])
            return super().restore(evidence)
    diagnostic=SelectedUSB();rt.streaming.diagnostics=diagnostic
    children=[]
    def factory(args,config,**kwargs):
        assert args[args.index('-i')+1]=='CONTRACT-USB-ONLY'
        child=ContractChild(pcap_bytes())
        child.stderr=io.BytesIO(b'CONTRACT: selected USB adapter removed')
        child.code=1
        pump=DumpcapPump(args,config,popen=lambda *a,**kw:child,**kwargs)
        children.append(pump)
        return pump
    rt.streaming.pump_factory=factory
    response=client.post('/api/capture/start',json=live_options(interface_id='b'*24))
    assert response.status_code==202
    state=wait(client,'live')
    assert state['status']=='failed' and state['error']['code']=='capture_process_failed'
    assert diagnostic.selected==['b'*24] and diagnostic.restored_names==['CONTRACT-USB-ONLY']
    assert all(not reader.is_alive() for reader in children[0].readers)
    assert client.get('/api/history').json()['total']==0
    assert client.get('/api/health').json()['jobs']['stream_active'] is False


def test_restore_changes_only_the_explicit_selected_guid(monkeypatch):
    calls=[];mode=['monitor']
    usb_guid='bbbbbbbb-1111-1111-1111-111111111111'
    def command(args,**kwargs):
        calls.append(args)
        assert args[1]==usb_guid
        if len(args)==4: mode[0]=args[3]
        return {'ok':True,'output':mode[0]}
    monkeypatch.setattr(diagnostic_module,'command',command)
    result=diagnostic_module.CaptureDiagnostics(ServerConfig()).restore(
        {'tools':{'wlanhelper':'CONTRACT-HELPER'},'restoration_guid':usb_guid,'current_mode':'managed'})
    assert result['status']=='restored' and len(calls)==3
    assert calls[1]==['CONTRACT-HELPER',usb_guid,'mode','managed']


def test_refresh_during_slow_probe_cannot_cache_retired_adapter(diagnostic_contract,monkeypatch):
    diagnostic,state=diagnostic_contract
    state['raw']=True
    key=diagnostic.interfaces()['items'][0]['id']
    entered=threading.Event();release=threading.Event();errors=[]
    original=diagnostic_module.command
    def held(args,**kwargs):
        if args[-1]=='modes' and args[1].startswith('00000001'):
            entered.set()
            if not release.wait(5): raise AssertionError('CONTRACT probe was not released')
        return original(args,**kwargs)
    monkeypatch.setattr(diagnostic_module,'command',held)
    def probe():
        try: diagnostic.capabilities(key)
        except Exception as exc: errors.append(exc)
    worker=threading.Thread(target=probe)
    worker.start()
    try:
        assert entered.wait(5)
        state['index']=2
        current=diagnostic.interfaces(refresh=True)['items'][0]['id']
    finally:
        release.set();worker.join(5)
    assert not worker.is_alive() and not errors
    assert key not in diagnostic._capabilities and current!=key
    assert diagnostic.capabilities(current)['id']==current


def test_capture_without_monitor_request_does_not_set_adapter_mode(client):
    rt=client.app.state.runtime
    diagnostic=ContractDiagnostics();rt.streaming.diagnostics=diagnostic
    def factory(args,config,**kwargs):
        assert '-I' not in args
        return DumpcapPump(args,config,popen=lambda *a,**kw:ContractChild(pcap_bytes()),**kwargs)
    rt.streaming.pump_factory=factory
    response=client.post('/api/capture/start',json=live_options(monitor_mode=False))
    assert response.status_code==202
    state=wait(client,'live')
    assert state['status']=='complete' and state['processed_samples']==5
    assert diagnostic.restored==0 and state['adapter_restoration']['status']=='not_requested'


def test_artifact_load_measurement_is_once_and_metadata_matches_model():
    from backend.app.core.inference import InferenceEngine, artifact_checksums
    before=artifact_checksums()
    engine=InferenceEngine().load()
    info=engine.model_info()
    measured=info['artifact_load_time_ms']
    assert measured is not None and measured>0 and info['artifact_load_count']==1
    for _ in range(3):
        assert engine.load() is engine and engine.model_info()['artifact_load_time_ms']==measured
    assert engine.model_info()['artifact_load_count']==1
    assert engine._model.booster_.num_trees()==info['recorded_training_metadata']['total_trees']==1000
    assert engine._model.booster_.current_iteration()==info['recorded_training_metadata']['total_iterations']==250
    assert info['schema']['count']==info['recorded_training_metadata']['num_features']==75
    assert artifact_checksums()==before
