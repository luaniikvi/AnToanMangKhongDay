"""Finalization CONTRACT tests. No traffic capture or independent efficacy."""

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from backend.app.api.guard import LocalGuard
from backend.app.core.latency import Measurements, PipelineLatency
from backend.app.main import create_app
from backend.app.server_config import ServerConfig
from backend.app.services.errors import ServiceError
from backend.app.services.storage import file_bytes
from test_phase3_api import contract_csv
from test_phase5_streaming import upload_source, wait
from capture_fixtures import pcap_bytes, wifi_frames

ROOT = Path(__file__).resolve().parents[1]


def test_latency_bounded_quantiles_and_invalid_evidence():
    measurements = Measurements(maximum=3)
    for value in (1,2,3,4,5,-1,float('nan')): measurements.add(value)
    actual=measurements.describe()
    assert actual['samples']==5 and actual['mean_ms']==3
    assert actual['recent_samples']==3 and actual['recent_median_ms']==4 and actual['recent_p95_ms']==5
    assert actual['invalid_measurements']==2 and list(measurements.values)==[3,4,5]
    profile=PipelineLatency()
    profile.observe([100,100.1],100.3,100.4,[99.9,100.05])
    evidence=profile.describe('replay')
    assert evidence['prediction_ready']['mean_ms']==pytest.approx(250)
    assert evidence['persisted_result']['mean_ms']==pytest.approx(350)
    assert evidence['replay_schedule_lag']['mean_ms']==pytest.approx(75)
    assert 'Replay scheduler' in evidence['observation_boundary']
    assert 'Dumpcap' in profile.describe('live')['observation_boundary']
    with pytest.raises(ValueError): profile.observe([1],2,3,[])


@pytest.mark.parametrize('host', ['evil.example:8000','127.0.0.1:8001','127.0.0.1','user@127.0.0.1:8000',
                                  '127.0.0.1:8000/path','127.0.0.1:8000?x','127.0.0.1:bad','[::1]:8001'])
def test_guard_rejects_ambiguous_local_targets(host):
    assert not LocalGuard(None,ServerConfig()).allowed_host(host)


@pytest.mark.parametrize('host', ['127.0.0.1:8000','localhost:8000','[::1]:8000'])
def test_guard_exact_local_port(host):
    assert LocalGuard(None,ServerConfig()).allowed_host(host)


def test_duplicate_headers_rejected_without_entering_application():
    async def run(extra, expected):
        entered=[]; messages=[]
        async def app(*args): entered.append(True)
        async def receive(): return {'type':'http.request','body':b''}
        async def send(message): messages.append(message)
        await LocalGuard(app,ServerConfig())({'type':'http','method':'POST','path':'/api/settings',
              'headers':[(b'host',b'127.0.0.1:8000'),*extra]},receive,send)
        assert not entered and messages[0]['status']==expected
        headers=dict(messages[0]['headers'])
        assert headers[b'x-frame-options']==b'DENY' and headers[b'cache-control']==b'no-store'
    asyncio.run(run([(b'host',b'localhost:8000')],403))
    asyncio.run(run([(b'origin',b'http://127.0.0.1:8000'),(b'origin',b'http://evil.example')],403))
    asyncio.run(run([(b'content-length',b'0'),(b'content-length',b'0')],400))


def test_api_security_headers_errors_and_replay_latency(tmp_path):
    with TestClient(create_app(ServerConfig(runtime_dir=tmp_path)),base_url='http://127.0.0.1:8000') as client:
        result=client.get('/api/health')
        assert result.json()['phase']==7 and result.headers['cache-control']=='no-store'
        for headers in ({'Origin':'http://localhost:9999'},{'Sec-Fetch-Site':'cross-site'}):
            denied=client.get('/api/health',headers=headers)
            assert denied.status_code==403 and denied.headers['x-frame-options']=='DENY'
        source=upload_source(client,pcap_bytes(frames=wifi_frames()*3))
        response=client.post('/api/replay/start',json={'source_id':source['id'],'speed':16})
        assert response.status_code==202,response.text
        state=wait(client,'replay')
        assert state['status']=='complete' and state['processed_samples']==15
        latency=state['latency']
        assert latency['prediction_ready']['samples']==15
        assert latency['persisted_result']['samples']==15
        assert latency['prediction_ready']['invalid_measurements']==0
        assert latency['persisted_result']['mean_ms']>=latency['prediction_ready']['mean_ms']
        job=client.get('/api/analysis/jobs/'+state['session_id']).json()
        assert job['summary']['latency']==latency


@pytest.mark.skipif(os.name!='nt',reason='Windows directory junction contract')
def test_windows_junction_is_not_followed(tmp_path):
    target=tmp_path/'CONTRACT-target'; target.mkdir()
    (target/'sentinel.txt').write_text('CONTRACT must remain',encoding='utf8')
    link=tmp_path/'CONTRACT-junction'
    # PowerShell receives paths as parameters, not interpolated shell source.
    command='param($linkPath,$targetPath) New-Item -ItemType Junction -Path $linkPath -Target $targetPath | Out-Null'
    script=tmp_path/'junction.ps1'; script.write_text(command,encoding='utf8')
    completed=subprocess.run(['powershell.exe','-NoProfile','-File',str(script),str(link),str(target)],
                             capture_output=True,text=True,timeout=15,check=False)
    assert completed.returncode==0,completed.stderr
    assert link.is_junction()
    try:
        with pytest.raises(ServiceError,match='junction'): file_bytes(link)
        with pytest.raises(ServiceError): file_bytes(tmp_path)
    finally:
        # Removes only the verified junction entry; never a recursive target delete.
        link.rmdir()
    assert (target/'sentinel.txt').read_text(encoding='utf8')=='CONTRACT must remain'


def test_evaluation_cli_missing_input_and_contract_labels(tmp_path):
    from scripts.evaluate_input import main
    missing=tmp_path/'missing.json'
    assert main([str(tmp_path/'absent.csv'),'--output',str(missing)])==2
    report=json.loads(missing.read_text(encoding='utf8'))
    assert report['status']=='not_run' and report['metrics'] is None and report['artifacts_unchanged']
    data=tmp_path/'CONTRACT-labeled.csv';data.write_bytes(contract_csv(8,labeled=True))
    output=tmp_path/'CONTRACT-evaluation.json'
    assert main([str(data),'--scope','contract','--chunk-rows','3','--output',str(output)])==0
    report=json.loads(output.read_text(encoding='utf8'))
    assert report['metrics']['labeled_rows']==8 and report['metrics']['evaluated_rows']==8
    assert report['efficacy_evidence']=='contract_only_no_efficacy_claim' and not report['independence_verified']
    assert main([str(data),'--scope','contract','--output',str(output)])==2
    assert json.loads(output.read_text(encoding='utf8'))==report


@pytest.mark.skipif(os.name!='nt',reason='Windows batch launcher')
def test_start_batch_from_other_working_directory(tmp_path):
    result=subprocess.run(['cmd.exe','/d','/c',str(ROOT/'start.bat'),'--help'],cwd=tmp_path,
                          capture_output=True,text=True,timeout=20,check=False)
    assert result.returncode==0,result.stderr
    assert '--no-browser' in result.stdout and '--runtime-dir' in result.stdout
    isolated=tmp_path/'CONTRACT folder with spaces';isolated.mkdir()
    launcher=isolated/'start.bat';launcher.write_bytes((ROOT/'start.bat').read_bytes())
    result=subprocess.run(['cmd.exe','/d','/c',str(launcher),'--no-browser'],cwd=tmp_path,
                          capture_output=True,text=True,timeout=15,check=False)
    assert result.returncode==1 and 'No automatic install' in result.stdout


def test_launcher_handled_keyboard_interrupt_has_no_traceback(tmp_path, monkeypatch, capsys):
    import scripts.serve as launcher
    import uvicorn
    class ContractServer:
        def __init__(self,config): pass
        def run(self): raise KeyboardInterrupt  # CONTRACT signal path; not a network server.
    monkeypatch.setattr(uvicorn,'Server',ContractServer)
    monkeypatch.setattr(sys,'argv',['serve.py','--no-browser','--runtime-dir',str(tmp_path)])
    launcher.main()
    captured=capsys.readouterr()
    assert 'Server stopped by Ctrl+C.' in captured.out and 'Traceback' not in captured.err
