"""Local AWID samples test reproducibility only. Rule inputs below are unit contracts."""
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from backend.app.main import create_app
from backend.app.server_config import ServerConfig
from backend.app.core.inference import artifact_checksums
from test_phase3_api import submit, wait_job, BASE

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def client(tmp_path):
    before = artifact_checksums()
    with TestClient(create_app(ServerConfig(runtime_dir=tmp_path)), base_url=BASE) as c:
        yield c
    assert before == artifact_checksums()


@pytest.mark.parametrize("name", ["01-Nap-file/06.csv","02-Doi-chieu/06-nhan-goc.csv"])
def test_demo_explain_and_errors(client, name):
    path = ROOT/'work/demo-offline'/name
    if not path.exists():
        pytest.skip('Local AWID demo not available')
    job = submit(client, path.read_bytes(), path.name)
    info = wait_job(client, job, 90)
    assert info['status']=='complete'
    def query(**kw):
        response = client.get('/api/detections', params=dict(job_id=job,limit=150,**kw))
        assert response.status_code==200
        return response.json()
    rows = query()['items']
    metrics = info['summary']['metrics']
    assert len(rows)==100
    if name.startswith('01'):
        assert metrics is None and query(comparison='correct')['total']==0
    else:
        from sklearn.metrics import confusion_matrix, f1_score
        y = [r['expected_class_id'] for r in rows]
        p = [r['class_id'] for r in rows]
        assert metrics['confusion_matrix_true_rows_predicted_columns']==confusion_matrix(y,p).tolist()
        for avg in ('macro','weighted'):
            assert metrics[avg+'_f1']==pytest.approx(f1_score(y,p,average=avg))
        for condition,field in [('correct','correct'),('wrong','incorrect'),('fp','false_positive'),('fn','false_negative')]:
            assert query(comparison=condition)['total']==metrics[field]
        misses = query(comparison='flood_miss')
        assert misses['total'] and misses==query(expected_class_id=1,class_id=0)
        rows = misses['items'][:1] + rows
    for r in [rows[0]] + [next(r for r in rows if r['class_id']==i) for i in range(4)]:
        response = client.get(f"/api/detections/{r['id']}/explanation")
        assert response.status_code==200, response.text
        data = response.json()
        assert data['detection']['class_probabilities']==r['class_probabilities']
        e = data['explanation']
        assert len(e['features'])==75 and any(f['value'] is None for f in e['features'])
        assert len(e['classes'])==4
        for v in e['classes'].values():
            assert v['base']+sum(v['contributions'])==pytest.approx(v['raw'],abs=1e-7)
    alerts = client.get('/api/alerts',params={'job_id':job}).json()['items']
    if alerts:
        assert client.delete('/api/analysis/jobs/'+job).status_code==409
        for a in alerts:
            assert client.patch('/api/alerts/'+a['id'],json={'status':'resolved',
                                'note':'Isolated test cleanup','reviewed_sample_count':a['sample_count']}).is_success
    assert client.delete('/api/analysis/jobs/'+job).is_success
    assert client.get(f"/api/detections/{r['id']}/explanation").status_code==404
    assert not client.app.state.runtime.jobs.evidence.rows


def test_real_file_inspector(client):
    path = ROOT/'work/offline-samples/Network_Join_Nokia_Mobile.pcap'
    if not path.exists():
        pytest.skip('Local public Wi-Fi capture not available')
    response = client.post('/api/analyze/pcap',params={'filename':path.name},
                           headers={'Content-Type':'application/octet-stream'},content=path.read_bytes())
    assert response.status_code==202,response.text
    job = response.json()['id']
    info = wait_job(client,job,120)
    assert info['status']=='complete', info['error']
    url = f'/api/analysis/jobs/{job}/wireless'
    data = client.get(url,params={'section':'aps'}).json()
    assert data['observed']==info['summary']['samples']
    assert data['items'] and data['device_count'] and 'flag_count' not in data
    assert client.get(url,params={'section':'rules'}).status_code==422
    assert '/api/wireless/approved' not in client.app.openapi()['paths']
    assert client.get('/api/wireless/approved').status_code==404
    assert client.put('/api/wireless/approved',json={'items':[]}).status_code==404
    ap = data['items'][0]
    frames = client.get(url,params={'kind':'Management','q':ap['bssid']}).json()
    assert frames['total'] and len(frames['items'])<=100
    first = frames['items'][0]
    view = client.get(f"/api/detections/{first['id']}/explanation").json()
    assert view['frame']['frame.number']==first['source_row']
    assert view['frame']['wlan.bssid']==ap['bssid']
    assert view['explanation'] and view['detection']['expected_class_id'] is None


@pytest.fixture
def optional_review(monkeypatch):
    monkeypatch.setattr('backend.app.core.wireless.ENABLE_AP_REVIEW', True)


def test_rule_contract_and_profiles(optional_review, client):
    # Unit contract only. No generated network traffic or persisted alerts.
    from backend.app.core.ap_rules import compare
    url = '/api/wireless/approved'
    profile = dict(ssid='CONTRACT',bssid='02:00:00:00:00:01',channels=[1],security='MFPR=1')
    other = dict(profile,bssid='02:00:00:00:00:02')
    assert client.put(url,json={'items':[profile,profile]}).status_code==422
    assert client.put(url,json={'items':[dict(profile,bssid='ff:ff:ff:ff:ff:ff')]}).status_code==422
    assert client.put(url,json={'items':[profile,other]}).is_success
    profiles = client.get(url).json()['items']
    ap = dict(ssid='CONTRACT',bssid=other['bssid'],channel='1',security='',source_row=1)
    assert not list(compare(profiles,ap,'unit'))
    flags = list(compare(profiles,dict(ap,channel='6',security='MFPR=0'),'unit'))
    assert {f['rule'] for f in flags}=={'CHANNEL','SECURITY_MFPR'}
    assert all(f['origin']=='Rule-based Detection' and f['verification']=='Cần xác minh' for f in flags)
    assert list(compare([profile],ap,'unit'))[0]['rule']=='BSSID'
    assert not list(compare([],ap,'unit'))
    assert client.get('/api/alerts').json()['total']==0
    assert client.put(url,json={'items':[]}).is_success


def test_missing_and_eviction(client):
    from test_phase3_api import contract_csv
    for missing in (True,False):
        key=submit(client,contract_csv(1,missing=missing))
        assert wait_job(client,key,60)['status']=='complete'
        r=client.get('/api/detections',params={'job_id':key}).json()['items'][0]
        if not missing:
            client.app.state.runtime.jobs.evidence.discard(key)
        data=client.get(f"/api/detections/{r['id']}/explanation").json()
        assert data['explanation'] is None and data['notice']
