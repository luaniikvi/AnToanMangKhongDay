"""Real loopback Uvicorn/HTTP/WebSocket resource probe on CONTRACT files.

No attack traffic, capture, training or independent efficacy benchmark. The
private child control pipe permits graceful test shutdown without a production
shutdown API. Runtime and all generated files remain under project work/.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import URLError
from urllib.request import Request, ProxyHandler, build_opener

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from verify_phase1 import directory_bytes


def hashes():
    result = {}
    for name in ("wifi_ids_lgbm.pkl", "model_features.pkl"):
        digest = hashlib.sha256()
        with (ROOT / "saved_models" / name).open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""): digest.update(block)
        result[name] = digest.hexdigest()
    return result


def actual_policy_hint(message, job_id):
    return (message.get('type')=='alerts.changed' and message.get('mode')=='replay'
            and message.get('data',{}).get('job_id')==job_id
            and message.get('data',{}).get('count',0)>0)


def child_server(args):
    # A test helper, not a publicly accessible shutdown route.
    for key in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
        os.environ[key] = "2"
    import uvicorn
    from backend.app.main import create_app
    from backend.app.server_config import ServerConfig
    cfg = ServerConfig(runtime_dir=args.runtime_dir, port=args.port)
    server = uvicorn.Server(uvicorn.Config(create_app(cfg), host="127.0.0.1", port=cfg.port, workers=1, reload=False,
        loop="asyncio", http="h11", ws="websockets-sansio", ws_max_size=4096, ws_max_queue=8,
        ws_per_message_deflate=False, limit_concurrency=32, proxy_headers=False, access_log=False, log_level="warning"))

    def control():
        if args.stop_file:
            # Private filesystem control for owned browser-QA children only.
            while not server.should_exit:
                if args.stop_file.is_file():
                    server.should_exit=True
                    return
                time.sleep(.1)
        elif sys.stdin.readline().strip() == "stop": server.should_exit = True
    threading.Thread(target=control, daemon=True).start()
    server.run()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract", action="store_true")
    parser.add_argument("--frontend", action="store_true", help="Also verify Phase 4 assets/insights over real HTTP")
    parser.add_argument('--streaming', action='store_true', help='Phase 5 CONTRACT Replay over real HTTP/model/TShark; NEVER starts network capture')
    parser.add_argument('--threats', action='store_true', help='Phase 6 real prediction aggregation, lifecycle and CSV/PDF export; CONTRACT files only')
    parser.add_argument('--finalize', action='store_true', help='Phase 7: 24000-row CSV, measured Replay latency and three start/complete cycles')
    parser.add_argument('--audit', action='store_true', help='Final audit: also measure startup, artifact load and per-stage/idle resources')
    parser.add_argument("--output", type=Path)
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument('--stop-file',type=Path,help=argparse.SUPPRESS)
    parser.add_argument("--port", type=int, default=8000, help=argparse.SUPPRESS)
    parser.add_argument("--runtime-dir", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        child_server(args)
        return
    if not args.contract:
        parser.error("Use --contract explicitly; constructed files do not demonstrate security efficacy")
    if args.audit: args.finalize = True
    if args.finalize:
        args.frontend = args.streaming = args.threats = True
    if args.threats and not args.streaming:
        parser.error('--threats requires --streaming for the recorded-source contract workload')
    phase = 'audit' if args.audit else 'phase7' if args.finalize else 'phase6' if args.threats else 'phase5' if args.streaming else "phase4" if args.frontend else "phase3"
    args.output = args.output or ROOT / "work" / f"{phase}_resources.json"
    root = ROOT / "work" / f"{phase}-probes"
    root.mkdir(parents=True, exist_ok=True)
    workspace = Path(tempfile.mkdtemp(prefix="contract-", dir=root))
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    opener = build_opener(ProxyHandler({}))
    env = os.environ.copy()
    env.update(TEMP=str(workspace), TMP=str(workspace), PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    before = hashes()
    stopped = threading.Event()
    process = psutil.Process()
    samples = {"server_tree_peak": 0, "probe_and_server_peak": 0, "processes": {}}
    log_path = workspace / "server.log"
    server = None
    child = None
    latencies, jobs, event_types = [], [], []
    graceful = False
    error = None
    tool_install_path = None
    frontend = None
    streaming = None
    threat_verification = None
    replay_cycles = []
    stage = ['startup']
    stage_samples = {}
    startup_ms = None
    measured_model_info = None
    csv_rows = 24000 if args.finalize else 2500
    started = time.monotonic()
    parent_cpu_before = process.cpu_times()

    def sample():
        previous_cpu = 0.
        previous_at = time.monotonic()
        while not stopped.is_set():
            tree = 0
            if child is not None:
                try: members = [child, *child.children(recursive=True)]
                except psutil.NoSuchProcess: members = []
                for item in members:
                    try:
                        rss, cpu = item.memory_info().rss, item.cpu_times()
                        tree += rss
                        previous = samples["processes"].setdefault(item.pid, {"pid": item.pid, "name": item.name(), "peak_rss": 0, "sampled_cpu_seconds": 0})
                        previous["peak_rss"] = max(previous["peak_rss"], rss)
                        previous["sampled_cpu_seconds"] = max(previous["sampled_cpu_seconds"], cpu.user + cpu.system)
                    except (psutil.NoSuchProcess, psutil.AccessDenied): pass
            samples["server_tree_peak"] = max(samples["server_tree_peak"], tree)
            samples["probe_and_server_peak"] = max(samples["probe_and_server_peak"], tree + process.memory_info().rss)
            measured_at = time.monotonic()
            total_cpu = sum(item['sampled_cpu_seconds'] for item in samples['processes'].values())
            bucket = stage_samples.setdefault(stage[0], {'samples':0,'seconds':0.,'peak_server_tree_rss_bytes':0,
                                                        'last_server_tree_rss_bytes':0,'observed_cpu_seconds':0.})
            bucket['samples'] += 1
            bucket['seconds'] += measured_at-previous_at
            bucket['peak_server_tree_rss_bytes'] = max(bucket['peak_server_tree_rss_bytes'],tree)
            bucket['last_server_tree_rss_bytes'] = tree
            bucket['observed_cpu_seconds'] += max(0.,total_cpu-previous_cpu)
            previous_at,previous_cpu = measured_at,total_cpu
            stopped.wait(.02)

    def request(path, body=None, method=None):
        headers = {"Content-Type": "application/octet-stream"} if isinstance(body, bytes) else {}
        if isinstance(body, dict):
            body = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = Request(base + path, data=body, headers=headers, method=method)
        with opener.open(req, timeout=5) as response:
            return json.load(response)

    def idle_tree_rss():
        total=0
        for member in [child,*child.children(recursive=True)]:
            try: total+=member.memory_info().rss
            except psutil.NoSuchProcess: pass
        return total

    def observe_idle(label):
        stage[0]=label
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            t=time.monotonic()
            request('/api/health')
            latencies.append((time.monotonic()-t)*1000)
            time.sleep(.2)

    watcher = threading.Thread(target=sample, daemon=True)
    watcher.start()
    health = None
    try:
        with log_path.open("xb") as log:
            launch_started=time.monotonic()
            server = subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "--child",
                "--runtime-dir", str(workspace / "runtime"), "--port", str(port)], cwd=ROOT, env=env,
                stdin=subprocess.PIPE, stdout=log, stderr=log, text=True, encoding="utf8", shell=False,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            child = psutil.Process(server.pid)
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                if server.poll() is not None: raise RuntimeError("Server exited during startup; see server.log")
                try:
                    health = request("/api/health")
                    startup_ms=(time.monotonic()-launch_started)*1000
                    break
                except (URLError, TimeoutError): time.sleep(.1)
            else: raise RuntimeError("Server startup exceeded 45 seconds")
            measured_model_info=request('/api/model/info')
            if args.audit: observe_idle('idle_before')
            stage[0]='frontend'
            if args.frontend:
                assets = []
                static = ROOT / "backend" / "app" / "static"
                paths = ["/", *("/static/" + p.relative_to(static).as_posix() for p in static.rglob("*") if p.is_file())]
                for path in paths:
                    with opener.open(base + path, timeout=5) as response:
                        body = response.read(1024 * 1024)
                        assert "script-src 'self'" in response.headers["Content-Security-Policy"]
                        expected = (static / "index.html") if path == "/" else static / path.removeprefix("/static/")
                        assert body == expected.read_bytes()
                        assets.append({"path": path, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()})
                insights = request("/api/model/insights")
                assert len(insights["features"]) == 75
                for image in insights["visuals"]:
                    with opener.open(base + image["url"], timeout=5) as response:
                        assert hashlib.sha256(response.read()).hexdigest() == image["sha256"]
                frontend = {"assets_served": assets, "static_directory_bytes": directory_bytes(static),
                            "verified_mapping_count": len(insights["features"]), "plots_verified": len(insights["visuals"]),
                            "scope": "HTTP delivery, not browser rendering; browser QA recorded separately"}
            from websockets.sync.client import connect
            sys.path.insert(0, str(ROOT / "tests"))
            from capture_fixtures import pcap_bytes, pcapng_bytes, wifi_frames
            frames = wifi_frames() * 100
            csv_body = ((",".join(str(i % 2) for i in range(154)) + "\n") * csv_rows).encode()
            inputs = [("csv", "CONTRACT.csv", csv_body), ("pcap", "CONTRACT.pcap", pcap_bytes(frames)),
                      ("pcap", "CONTRACT.pcapng", pcapng_bytes(frames))]
            with connect(f"ws://127.0.0.1:{port}/ws/events", origin=base, open_timeout=5, proxy=None) as ws:
                event_types.append(json.loads(ws.recv(timeout=5))["type"])
                for kind, name, body in inputs:
                    stage[0]='csv' if kind=='csv' else name.rsplit('.',1)[-1]
                    accepted_at = time.monotonic()
                    submitted = request(f"/api/analyze/{kind}?filename={name}", body)
                    deadline = time.monotonic() + 45
                    while time.monotonic() < deadline:
                        t = time.monotonic()
                        health = request("/api/health")
                        latencies.append((time.monotonic() - t) * 1000)
                        result = request(submitted["job_url"])
                        if result["status"] in {"complete", "failed", "cancelled"}:
                            if kind == "pcap" and result["status"] == "complete":
                                tool_install_path = Path(result["summary"]["compatibility"]["tshark"]["path"]).parent
                            jobs.append({"kind": result["kind"], "status": result["status"], "samples": result["summary"].get("samples"),
                                         "retained_rows": result["retained_rows"], "source_sha256": result["source_sha256"],
                                         'analysis_elapsed_seconds':result['summary'].get('elapsed_seconds'),
                                         'model_inference_time_ms':result['summary'].get('inference_time_ms'),
                                         'analysis_samples_per_second':result['summary']['samples']/result['summary']['elapsed_seconds'] if result['summary'].get('elapsed_seconds') else None,
                                         "submit_to_terminal_ms":(time.monotonic()-accepted_at)*1000})
                            if result["status"] != "complete": raise RuntimeError(f"Contract analysis failed: {result.get('error')}")
                            assert result["summary"]["samples"] == (csv_rows if kind == "csv" else 500)
                            assert result["source_sha256"] == hashlib.sha256(body).hexdigest()
                            break
                        time.sleep(.1)
                    else: raise RuntimeError("Analysis timed out")
                    event_types.append(json.loads(ws.recv(timeout=5))["type"])
                report_job = submitted['id']
                if args.streaming:
                    stage[0]='replay_1'
                    import struct
                    data = bytearray(pcap_bytes(frames))
                    position = 24
                    for index, frame in enumerate(frames):
                        struct.pack_into('<II', data, position, 1_700_000_000+index//100, (index%100)*10000)
                        position += 16+len(frame)
                    deadline = time.monotonic()+5
                    while request('/api/health')['jobs']['admitted_uploads_and_jobs']:
                        if time.monotonic()>deadline: raise RuntimeError('Offline cleanup did not release admission')
                        time.sleep(.02)
                    source = request('/api/replay/sources?filename=CONTRACT-Replay.pcap', bytes(data))
                    replay_started = time.monotonic()
                    replay = request('/api/replay/start', {'source_id': source['id'], 'speed':2.0})
                    deadline = time.monotonic()+45
                    active_seen = False
                    rate_samples = []
                    replay_alert_hint = None
                    stream_event = False
                    first_hint_ms = None
                    while time.monotonic()<deadline:
                        t = time.monotonic()
                        health = request('/api/health')
                        latencies.append((time.monotonic()-t)*1000)
                        state = request('/api/replay/status')
                        if args.threats:
                            # Drain while Replay is active so coalesced hints
                            # cannot be mistaken for older job-finalization hints.
                            for _ in range(8):
                                try: message=json.loads(ws.recv(timeout=.001))
                                except TimeoutError: break
                                event_types.append(message['type'])
                                if message.get('type')=='stream.updated' and message.get('mode')=='replay': stream_event=True
                                if actual_policy_hint(message,replay['id']):
                                    replay_alert_hint=message
                                    if first_hint_ms is None: first_hint_ms=(time.monotonic()-replay_started)*1000
                        active_seen |= state['active']
                        if state['packet_rate'] is not None: rate_samples.append(state['packet_rate'])
                        if not state['active']:
                            assert state['status']=='complete', state.get('error')
                            assert state['processed_samples']==500 and not state['capture_verified']
                            break
                        time.sleep(.1)
                    else: raise RuntimeError('CONTRACT Replay timed out')
                    assert not request('/api/capture/status')['capture_verified']
                    stored = request('/api/history?mode=replay&limit=1')
                    assert stored['total']==500 and stored['items'][0]['mode']=='replay'
                    for _ in range(0 if stream_event else 32):
                        message = json.loads(ws.recv(timeout=5))
                        event_types.append(message['type'])
                        if message['type']=='stream.updated':
                            stream_event = True
                            break
                    assert stream_event
                    streaming = {'scope':'500 constructed PCAP frames with 10 ms source spacing; real Replay scheduler/model/TShark, not observed traffic',
                        'mode':'replay','status':state['status'],'samples':state['processed_samples'],'source_sha256':source['sha256'],
                        'active_seen':active_seen,'rate_values_observed':rate_samples[-20:],'stream_event_observed':stream_event,
                        'measured_latency':state.get('latency'), 'request_to_first_policy_hint_ms':first_hint_ms,
                        'latency_scope':'Application Replay release to prediction/storage; policy hint time includes startup, evidence accumulation, publication and client polling. Not radio/attack-onset latency.',
                        'source_provenance':source['provenance'],'live_capture_verified':False,'hardware_capture_acceptance':'PENDING; see separate read-only hardware evidence'}
                    replay_cycles.append({'cycle':1,'samples':state['processed_samples'],'latency':state.get('latency'),
                                          'elapsed_seconds':time.monotonic()-replay_started,'server_idle_tree_rss_bytes':idle_tree_rss()})
                    report_job = replay['id']
                if args.threats:
                    stage[0]='reports_and_review'
                    policy = request('/api/threat-policy')
                    assert policy['implemented'] and policy['policy']['minimum_samples']==3
                    alerts = request('/api/alerts?job_id='+report_job)
                    assert alerts['total']>0
                    alert = request('/api/alerts/'+alerts['items'][0]['id'])
                    assert alert['origin']=='automatic_policy' and alert['mode']=='replay' and alert['evidence_status']=='valid'
                    assert not alert['evidence']['attack_confirmed']
                    assert alert['recommendations']['actions'] and alert['sample_count']>=3
                    review = request('/api/alerts/'+alert['id'], {'status':'investigating','note':'CONTRACT probe review, not observed attack evidence'}, method='PATCH')
                    assert review['status']=='investigating'
                    events_csv = request('/api/reports', {'job_id':report_job,'scope':'threat_events','format':'csv'})
                    events_pdf = request('/api/reports', {'job_id':report_job,'scope':'threat_events','format':'pdf'})
                    for exported in (events_csv,events_pdf):
                        with opener.open(base+'/api/reports/'+exported['id']+'/download',timeout=10) as download:
                            content=download.read(8*1024*1024)
                        assert len(content)==exported['bytes']
                        if exported['format']=='pdf': assert content.startswith(b'%PDF-')
                    threat_event = replay_alert_hint is not None
                    deadline = time.monotonic()+8
                    while not threat_event and time.monotonic()<deadline:
                        try: message=json.loads(ws.recv(timeout=2))
                        except TimeoutError: continue
                        event_types.append(message['type'])
                        if actual_policy_hint(message,report_job):
                            replay_alert_hint=message;threat_event=True;break
                    assert threat_event
                    threat_verification = {'scope':'Actual classifier outputs on constructed Replay frames; not attacks or efficacy',
                        'policy_version':policy['policy']['version'],'mode':'replay','automatic_events':alerts['total'],
                        'example_event_samples':alert['sample_count'],'evidence_status':alert['evidence_status'],
                        'review_status':review['status'],'csv_bytes':events_csv['bytes'],'pdf_bytes':events_pdf['bytes'],
                        'pdf_pages':events_pdf['metadata']['pages'],'websocket_alert_hint_observed':threat_event,
                        'observed_alert_hint':{key:replay_alert_hint[key] for key in ('type','mode','data')},
                        'source_id':alert['evidence'].get('source_id'),'source_sha256':source['sha256'],'attack_confirmed':False}
                report = request("/api/reports", {"job_id": report_job})
                if args.streaming: assert report['metadata']['mode']=='replay'
                downloaded = 0
                with opener.open(base + f"/api/reports/{report['id']}/download", timeout=5) as response:
                    for block in iter(lambda: response.read(65536), b""): downloaded += len(block)
                assert downloaded == report["bytes"]
                dashboard = request("/api/dashboard/stats")
                if args.finalize:
                    for cycle in (2,3):
                        stage[0]='replay_'+str(cycle)
                        cycle_started=time.monotonic()
                        running=request('/api/replay/start',{'source_id':source['id'],'speed':2.0})
                        deadline=time.monotonic()+45
                        while time.monotonic()<deadline:
                            t=time.monotonic();health=request('/api/health')
                            latencies.append((time.monotonic()-t)*1000)
                            state=request('/api/replay/status')
                            for _ in range(8):
                                try: ws.recv(timeout=.001)
                                except TimeoutError: break
                            if not state['active']: break
                            time.sleep(.1)
                        assert not state['active'] and state['status']=='complete'
                        assert state['processed_samples']==500 and state['session_id']==running['id']
                        profile=state['latency']
                        assert profile['prediction_ready']['samples']==500 and not profile['prediction_ready']['invalid_measurements']
                        replay_cycles.append({'cycle':cycle,'samples':500,'latency':profile,
                                              'elapsed_seconds':time.monotonic()-cycle_started,'server_idle_tree_rss_bytes':idle_tree_rss()})
            # A new connection receives explicit resync instructions.
            with connect(f"ws://127.0.0.1:{port}/ws/events", origin=base, proxy=None) as ws:
                assert json.loads(ws.recv(timeout=5))["resync_required"]
            health = request("/api/health")
            if args.audit: observe_idle('idle_after')
            stage[0]='shutdown'
            server.stdin.write("stop\n")
            server.stdin.flush()
            server.wait(timeout=15)
            graceful = server.returncode == 0
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    finally:
        if server is not None:
            if server.poll() is None:
                try:
                    server.stdin.write("stop\n")
                    server.stdin.flush()
                    server.wait(timeout=15)
                except (OSError, subprocess.TimeoutExpired):
                    # All targets descend from this probe's Popen child; never
                    # terminate a user's unrelated Python/TShark processes.
                    try: descendants = child.children(recursive=True) if child is not None else []
                    except psutil.NoSuchProcess: descendants = []
                    for owned in reversed(descendants):
                        try: owned.terminate()
                        except psutil.NoSuchProcess: pass
                    server.terminate()
                    _, alive = psutil.wait_procs(descendants, timeout=3)
                    for owned in alive:
                        try: owned.kill()
                        except psutil.NoSuchProcess: pass
                    server.wait(timeout=5)
            if server.stdin is not None: server.stdin.close()
        stopped.set()
        watcher.join(timeout=2)
    wall = time.monotonic() - started
    parent_cpu = process.cpu_times()
    parent_cpu_seconds = parent_cpu.user + parent_cpu.system - parent_cpu_before.user - parent_cpu_before.system
    after = hashes()
    project_bytes = directory_bytes(ROOT, exclude={".git", "data"})
    db_files = {}
    for suffix in ("", "-wal", "-shm"):
        path = workspace / "runtime" / ("sentinel.sqlite3" + suffix)
        db_files["main" if not suffix else suffix[1:]] = path.stat().st_size if path.exists() else 0
    cpu_seconds = sum(value["sampled_cpu_seconds"] for value in samples["processes"].values())
    ordered = sorted(latencies)
    tshark_install = directory_bytes(tool_install_path) if tool_install_path is not None else 0
    for bucket in stage_samples.values():
        bucket['observed_cpu_percent_whole_machine'] = 100*bucket['observed_cpu_seconds']/bucket['seconds']/(psutil.cpu_count() or 1) if bucket['seconds'] else None
    result = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": f"Real Uvicorn loopback HTTP + WebSocket; actual model and TShark -r; {csv_rows} constructed CSV records, 500 PCAP + 500 PCAPNG frames. No browser/capture/independent efficacy.",
        "jobs": jobs, "websocket_event_types_observed": event_types, "health": health,
        "frontend_http_verification": frontend,
        'phase5_replay_verification': streaming,
        'phase6_threat_verification': threat_verification,
        'phase7_replay_cycles':replay_cycles,
        'startup_to_first_healthy_response_ms':startup_ms,
        'model_load_measurement':{k:measured_model_info.get(k) for k in ('artifact_load_time_ms','artifact_load_count','artifact_load_scope','runtime_cpu_threads')} if measured_model_info else None,
        'stage_resources':stage_samples,
        'stage_scope':'20ms sampled process tree; CPU deltas may cross a stage boundary by one sampling interval. Idle includes health polling every 200ms for five seconds. Not long-run/physical Live/browser measurements.',
        "server_tree_peak_rss_bytes": samples["server_tree_peak"], "probe_plus_server_peak_rss_bytes": samples["probe_and_server_peak"],
        "sample_interval_ms": 20, "processes": list(samples["processes"].values()),
        "wall_seconds": wall, "observed_server_tree_cpu_seconds": cpu_seconds, "probe_cpu_seconds": parent_cpu_seconds,
        "observed_server_cpu_percent_whole_machine": 100 * cpu_seconds / wall / (psutil.cpu_count() or 1),
        "cpu_caveat": "Sampled per-process maxima can miss CPU before exit; RSS sampling can miss brief peaks",
        "health_requests": len(latencies), "health_latency_ms_median": statistics.median(latencies) if latencies else None,
        "health_latency_ms_p95": ordered[min(len(ordered)-1, int(len(ordered)*.95))] if ordered else None,
        "health_latency_ms_max": max(latencies) if latencies else None,
        "graceful_shutdown": graceful, "error": error, "remaining_child_processes": [p.pid for p in process.children(recursive=True)],
        "database_after_shutdown_bytes": sum(db_files.values()), "database_files": db_files,
        "project_bytes_excluding_training_data": project_bytes, "tshark_install_bytes_separate": tshark_install,
        "folder_bytes": {name: directory_bytes(ROOT / name) for name in (".venv", "work", "runtime", "backend", "tests", "docs", "scripts")},
        'model_directory_bytes':directory_bytes(ROOT/'saved_models'),
        'source_with_tests_docs_bytes':sum(directory_bytes(ROOT/name) for name in ('backend','tests','docs','scripts'))+sum(p.stat().st_size for p in ROOT.glob('*.py')),
        'probe_runtime_storage':{name:directory_bytes(workspace/'runtime'/name) for name in ('uploads','captures','reports')},
        "artifact_checksums_before": before, "artifact_checksums_after": after, "artifacts_unchanged": before == after,
        "under_1gib_observed_server_rss": samples["server_tree_peak"] < 1024 ** 3,
        "under_3gib_project_plus_tshark": project_bytes + tshark_install < 3 * 1024 ** 3,
        "independent_evaluation": "PENDING: no independently labeled data or paired PCAP/AWID CSV provided",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False), encoding="utf8")
    print(json.dumps({key: value for key, value in result.items() if key not in {"processes", "health"}}, indent=2, ensure_ascii=False, allow_nan=False))
    if error or not graceful or before != after or result["remaining_child_processes"] or not result["under_1gib_observed_server_rss"] or not result["under_3gib_project_plus_tshark"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
