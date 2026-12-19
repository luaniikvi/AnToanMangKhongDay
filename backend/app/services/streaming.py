"""One exclusive Live/Replay session using the existing model and AWID extractor.

REST status is bounded runtime evidence; persisted running rows are provisional.
Replay preserves source time and never establishes a live capture capability.
"""

from collections import deque
from contextlib import closing
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime
import math
from pathlib import Path
import queue
import threading
import time
import uuid

import pandas as pd

from file_manager import ID_TO_LABEL
from ..core.analysis_errors import AnalysisError
from ..core.analysis_types import AnalysisConfig, AnalysisChunk
from ..core.awid_mapping import extract_values, feature_mapping, mapping_checksum
from ..core.capture_file import inspect_capture
from ..core.file_analysis import _input_hash
from ..core.live_capture import DumpcapPump
from ..core.latency import PipelineLatency
from ..core.pcap_analysis import iter_pcap_chunks, mapping_for
from ..core.multilayer import CaptureSession
from ..database.network import NetworkSink, vector_payload
from ..core.frame_view import network_fields, pack_frames, project
from ..database.store import now
from .capture_diagnostics import CaptureDiagnostics
from .errors import ServiceError


def visibility_note(network):
    wifi = network.get("wireless", {})
    hidden = wifi.get("protected", 0) - wifi.get("already_readable", 0) - wifi.get("decrypted", 0)
    layers = network.get("layers", {})
    if network.get("source_ips") or network.get("destination_ips"):
        note = f"Đã đọc IP · TCP {layers.get('TCP', 0)} · UDP {layers.get('UDP', 0)} · DNS {layers.get('DNS', 0)} gói."
    else:
        note = "Chưa đọc được gói IP để phân tích TCP/UDP và DNS."
    if hidden > 0:
        note += f" Có {hidden} khung dữ liệu được mã hóa chưa đọc được nội dung."
    return note


def initial(mode):
    return {'mode': mode, 'implemented': True, 'status': 'idle', 'active': False, 'session_id': None,
            'capture_verified': False, 'packet_rate': None, 'processed_samples': 0, 'last_prediction': None,
            'dropped_packets': 0, 'kernel_drops': None, 'error': None, 'latency':None,
            'score_semantics': 'Uncalibrated classifier score, not a probability of compromise'}


class Streaming:
    def __init__(self, config, engine, db, storage, jobs, recordings, events, *, diagnostics=None, pump_factory=DumpcapPump):
        self.config, self.engine, self.db, self.storage = config, engine, db, storage
        self.jobs, self.recordings, self.events = jobs, recordings, events
        self.diagnostics = diagnostics or CaptureDiagnostics(config)
        self.pump_factory = pump_factory
        self._lock = threading.RLock()
        self._live_frames = deque(maxlen=200)
        self._states = {mode: initial(mode) for mode in ('live', 'replay')}
        self._thread = None
        self._active = None
        self._stop = threading.Event()
        self._cancel = threading.Event()
        self._failed = False
        self._tool = None
        self._pump = None

    @property
    def tool(self):
        if self._tool is None: self._tool = self.jobs.analyzer.tool
        return self._tool

    def status(self, mode, *, include_frames=False):
        with self._lock:
            state = deepcopy(self._states[mode])
            if include_frames and mode == 'live':
                state['recent_frames'] = deepcopy(list(reversed(self._live_frames)))
            return state

    def _update(self, mode, **fields):
        with self._lock: self._states[mode].update(fields)

    def _publish(self, mode):
        state = self.status(mode)
        self.events.offer('stream.updated', {key: state[key] for key in ('session_id', 'status', 'processed_samples', 'packet_rate', 'dropped_packets')}, key='stream.'+mode, mode=mode)

    def start_live(self, options):
        # Admit a cancellable ID before slow diagnostics. HTTP timeout/disconnect
        # cannot leave a pending Start invisible to status/Stop.
        return self._start('live', options)

    def start_replay(self, options):
        return self._start('replay', options)

    def _start(self, mode, options, capability=None):
        with self._lock:
            if self._failed: raise ServiceError('stream_unavailable', 'Prior stream persistence/cleanup failure requires a server restart', 503)
            if self._active is not None: raise ServiceError('stream_busy', 'A Live/Replay session is already active', 409)
            key = uuid.uuid4().hex
            settings = self.jobs.reserve_stream(key)
            source = None
            try:
                settings["network"] = self.db.read("network_config")
                settings["analysis_mode"] = options.get("analysis_mode", "auto")
                if mode == 'replay': source = self.recordings.pin(options['source_id'])
                filename = source['filename'] if source else f'LIVE · {options.get("network_bssid") or options["interface_id"]}'
                self.db.write('create_job', {'id': key, 'filename': filename, 'kind': source['kind'] if source else 'pcap',
                    'source_bytes': source['bytes'] if source else 0, 'source_id': source['id'] if source else None, 'input_path': None, 'csv_layout': 'awid', 'settings': settings, 'mode': mode})
                self._active = key
                if mode == "live": self._live_frames.clear()
                self._stop, self._cancel = threading.Event(), threading.Event()
                self._states[mode] = {**initial(mode), 'status': 'starting', 'active': True, 'session_id': key,
                    'started_at': now(), 'source': self.recordings.public(source) if source else None,
                    'diagnostics': capability, 'options': options, 'provenance': source['provenance'] if source else 'authorized_passive_live'}
                self._thread = threading.Thread(target=self._run, args=(mode, key, options, capability, source, settings), name=mode+'-analysis', daemon=True)
                self._thread.start()
            except Exception:
                if source: self.recordings.unpin(source['id'])
                self.jobs.release_stream(key)
                self._active = None
                raise
        self._publish(mode)
        return {'id': key, 'session_id': key, 'mode': mode, 'status': 'starting', 'capture_verified': False,
                'job_url': f'/api/analysis/jobs/{key}'}

    def request_stop(self, mode, key, *, cancel=False):
        with self._lock:
            state = self._states[mode]
            if not state['active'] or key != self._active or state['session_id'] != key:
                raise ServiceError('stream_session', 'Stop must reference the current active session ID', 409)
            if cancel or mode == 'replay': self._cancel.set()
            self._stop.set()
            state['status'] = 'stopping'
            pump = self._pump if mode == 'live' else None
        if pump: pump.request_stop()
        self._publish(mode)
        return {'session_id': key, 'mode': mode, 'status': 'stopping'}

    def discard_sessions(self, keys):
        with self._lock:
            for mode, state in self._states.items():
                if state.get("session_id") in keys and not state["active"]:
                    self._states[mode] = initial(mode)
                    if mode == "live":
                        self._live_frames.clear()
                    if not self._active:
                        self._latency = PipelineLatency()
                        self._retained = 0

    def cancel_job(self, key):
        with self._lock:
            for mode, state in self._states.items():
                if state['active'] and state['session_id'] == key:
                    self.request_stop(mode, key, cancel=True)
                    return True
        return False

    def close(self):
        with self._lock:
            self._cancel.set(); self._stop.set()
            thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=12)
            if thread.is_alive(): raise ServiceError('stream_shutdown', 'Live/Replay worker did not finish cleanup; no success claimed', 503)

    def _run(self, mode, key, options, capability, source, settings):
        started = time.monotonic()
        summary = {'status': 'running', 'mode': mode, 'source': source['filename'] if source else f'Live {options.get("network_bssid") or options["interface_id"]}',
            'source_id': source['id'] if source else None, 'source_sha256': source['sha256'] if source else None,
            'source_bytes': source['bytes'] if source else 0, 'samples': 0, 'predicted_samples': 0,
            'insufficient_samples': 0, 'low_confidence_samples': 0, 'class_counts': {name: 0 for name in ID_TO_LABEL.values()},
            'inference_time_ms': 0., 'metrics': None, 'independent_evaluation_performed': False,
            'live_capture_performed': False, 'provenance': source['provenance'] if source else 'authorized_passive_live',
            'capture_start_diagnostics': capability, 'network_scope_bssid': options.get('network_bssid'),
            'compatibility': {'semantic_mapping_checksum': mapping_checksum(), 'independent_pcap_csv_parity': 'pending'},
            'score_semantics': 'Uncalibrated classifier score, not probability of compromise'}
        self._retained = 0
        self._latency = PipelineLatency()
        status, error = 'failed', None
        try:
            if not self.db.write('start', {'id': key}): raise AnalysisError('cancelled', 'Session cancelled before start')
            self._session = CaptureSession(config=settings["network"], mode=settings["analysis_mode"],
                                           sink=NetworkSink(self.db, key, self._cancel))
            if mode == 'live':
                capability = self.diagnostics.capabilities(options['interface_id'], refresh=True, cancel=self._stop)
                if options.get("usb_monitor_only"):
                    from ..core.wifi_connection import linux_radios
                    from .capture_diagnostics import command
                    radio = linux_radios(command).get(capability["name"], {})
                    if not radio.get("usb") or radio.get("mode") != "monitor":
                        raise ServiceError("usb_monitor_required", "Hãy đọc lại thiết bị và chọn USB Wi-Fi ở Monitor.", 409)
                if self._session.mode == "network":
                    capability = {**capability, "blockers":capability.get("network_blockers", capability["blockers"])}
                summary['capture_start_diagnostics'] = capability
                if options.get("network_bssid") and hasattr(self.diagnostics, 'network_observation'):
                    summary['network_observation'] = self.diagnostics.network_observation(options['network_bssid'])
                self._update('live', diagnostics=capability)
                if self._stop.is_set(): raise AnalysisError('cancelled', 'Stopped during read-only capability checks')
                if capability['blockers']:
                    blocker = capability['blockers'][0]
                    raise ServiceError(blocker['code'], blocker['message'], 409)
            elif source and source.get('provenance') == 'application_live_capture':
                summary['network_observation'] = source.get('metadata', {}).get('network_observation')
            if mode == "live":
                self.tool.probe(() if self._session.mode == "network" else feature_mapping(self.engine.schema), self._cancel)
            if self._stop.is_set(): raise AnalysisError('cancelled', 'Session stopped before capture/replay activation')
            self._update(mode, status=("verifying_network" if self._session.mode == "network" else "verifying_80211")
                         if mode == "live" else "replaying")
            if mode == 'live': self._live(key, options, capability, settings, summary)
            else: self._replay(key, options, source, settings, summary)
            if self._cancel.is_set(): raise AnalysisError('cancelled', 'Replay/Live was stopped before complete analysis')
            self._session.flush(final=True)
            summary.update(self._session.snapshot())
            if summary.get('continuous_live'):
                summary['retained_vectors'] = self._retained
            if not summary['samples'] and summary.get('stop_reason') == 'user_stop':
                raise AnalysisError('cancelled', 'Đã dừng trước khi nhận được gói đầu tiên.')
            if not summary['samples']: raise AnalysisError('no_observed_traffic' if mode == 'live' else 'empty_capture', 'No verified packets observed; channel/driver/hardware cause is not assumed')
            status = 'complete'
        except Exception as exc:
            status = 'cancelled' if getattr(exc, 'code', None) == 'cancelled' else 'failed'
            error = {'code': getattr(exc, 'code', 'stream_failed'), 'message': str(exc)[:4096]}
        finally:
            durable = True
            summary.update(status=status, elapsed_seconds=time.monotonic()-started, finished_at_utc=now(),
                           retained_detections=self._retained if status == 'complete' else 0,
                           detail_retention_policy='first_n_records; complete observed-sample counts retained in summary')
            self._session = None
            try:
                status = self.jobs._finish(key, status, summary, error)
                summary = self.db.read("job", {"id":key})["summary"]
            except Exception as exc:
                self._failed = True; status = 'failed'
                durable = False
                error = {'code': 'terminal_persistence_failed', 'message': str(exc)[:4096]}
                with self.jobs._lock: self.jobs._failures[key] = error
            if source: self.recordings.unpin(source['id'])
            self.jobs.release_stream(key)
            with self._lock:
                self._active = None
                self._pump = None
                blocked = mode == 'live' and capability and capability['blockers'] and not summary['live_capture_performed'] and status == 'failed'
                self._states[mode].update(status='blocked' if blocked else status, active=False, packet_rate=None, error=error, summary=summary,
                                         terminal_status_durable=durable, finished_at=now())
                if self._states[mode]['last_prediction'] is not None:
                    if status == 'complete': self._states[mode]['last_prediction']['results_provisional'] = False
                    else: self._states[mode]['last_prediction'] = None
            self._publish(mode)
            self.events.offer('job.updated', {'job_id': key, 'status': status}, key=key, mode=mode)

    def _infer(self, mode, key, frame, rows, timestamps, summary, *, observed_at=None, scheduled_due=None, frames=()):
        if self._cancel.is_set(): raise AnalysisError('cancelled', 'Session cancelled')
        summary.update(self._session.snapshot())
        result = self.engine.predict_features(frame, mode=mode) if rows else None
        predicted_at = time.monotonic()
        if result:
            summary['predicted_samples'] += result.predicted_samples
            summary['inference_time_ms'] += result.inference_time_ms
            summary['model_checksum'] = result.model_checksum
            summary['feature_schema_checksum'] = result.feature_schema_checksum
        for prediction in result.predictions if result else ():
            if prediction.class_id is None: summary['insufficient_samples'] += 1
            else: summary['class_counts'][prediction.predicted_label] += 1
            summary['low_confidence_samples'] += prediction.status == 'low_confidence'
        progress = {'status': 'running', 'mode': mode, 'processed_samples': summary['samples'], 'fraction': None}
        records = list(AnalysisChunk(result, tuple(rows), tuple(timestamps), (None,)*len(rows), progress).rows())
        for row in records: row['mode'] = mode
        appended = self.db.write('append_batch', {'id': key, 'records': records, 'progress': progress, 'summary': summary,
            'networks': [network_fields(frame) for frame in frames], 'frames': pack_frames(frames),
            'vectors': vector_payload(result), 'model_checksum': summary.get("model_checksum"),
            'feature_schema_checksum': summary.get("feature_schema_checksum")})
        self._retained += appended['retained_rows']
        self.jobs.evidence.put(key, records, result, appended['retained_rows'], frames)
        if mode == 'live' and frames:
            preview = [{'source_row': index, 'fields': fields, 'predicted_label': prediction.predicted_label}
                       for index, fields, prediction in zip(rows, frames, result.predictions)]
            with self._lock:
                self._live_frames.extend(preview)
        if observed_at is not None:
            self._latency.observe(observed_at, predicted_at, time.monotonic(), scheduled_due)
            summary['latency'] = self._latency.describe(mode)
        self.jobs.publish_alert_changes(key, mode, appended['alert_changes'])
        last = None
        if result:
            last = asdict(result.predictions[-1])
            last.update(source_row=rows[-1], source_timestamp=timestamps[-1], mode=mode, results_provisional=True)
        self._update(mode, processed_samples=summary['samples'], last_prediction=last,
                     class_counts=dict(summary['class_counts']), retained_rows=self._retained,
                     insufficient_samples=summary['insufficient_samples'], low_confidence_samples=summary['low_confidence_samples'],
                     latency=summary.get('latency'))
        self._publish(mode)

    def _live(self, key, options, capability, settings, summary):
        archive = None; pump = None
        started = time.monotonic()
        last_rate_at = started; last_count = 0
        packets = []; pending_bytes = 24; batch_at = started
        ended_by_limit = False
        duration = options.get('duration_seconds')
        summary['continuous_live'] = duration is None
        recorded_packets = 0
        recording_full = False
        silent_warned = False

        def record(block):
            # DumpcapPump supplies a header, then one complete PCAP record at a time.
            nonlocal recorded_packets, recording_full
            if recording_full:
                return
            if archive.written + len(block) > archive.reserved:
                recording_full = True
                self._update('live', recording_note='Tệp PCAP đã đầy. Giám sát vẫn tiếp tục, các gói sau không được lưu vào tệp.')
                return
            is_packet = archive.written > 0
            self.storage.append(archive, block)
            recorded_packets += int(is_packet)

        request_monitor = options['monitor_mode'] and capability.get('current_mode') != 'monitor'
        try:
            if options['record_capture']:
                archive = self.storage.acquire('pending.pcap', 'pcap', None)
            args = [capability['tools']['dumpcap'], '-i', capability['name'], '-F', 'pcap', '-q', '-s', '262144', '-B', '4',
                    '-w', '-']
            if duration is not None:
                args.extend(['-a', 'duration:'+str(duration)])
            if self._session.mode != "network":
                args.extend(["-f", "wlan host " + options["network_bssid"]])
            else:
                args.append("-p")  # Managed capture does not request promiscuous mode.
            if request_monitor: args.insert(3, '-I')
            pump = self.pump_factory(args, self.config, on_record=record if archive else None)
            if self._stop.is_set(): raise AnalysisError('cancelled', 'Stopped before activating the capture adapter')
            pump.start()
            summary['capture_started_at'] = datetime.now().astimezone().isoformat(timespec='milliseconds')
            self._update('live', capture_started_at=summary['capture_started_at'])
            with self._lock: self._pump = pump
            summary['live_capture_performed'] = True
            while True:
                if self._stop.is_set() or (duration is not None and time.monotonic()-started >= duration):
                    ended_by_limit = not self._stop.is_set()
                    pump.stop()
                try:
                    packet = pump.queue.get(timeout=.1)
                except queue.Empty: packet = None
                if packet:
                    if packets and pending_bytes+len(packet.record) > self.config.stream_batch_bytes:
                        self._live_batch(key, pump.header, packets, options, summary)
                        packets = []; pending_bytes = 24; batch_at = time.monotonic()
                    packets.append(packet); pending_bytes += len(packet.record)
                now_mono = time.monotonic()
                if packets and (len(packets) >= min(settings['batch_size'], self.config.stream_batch_rows) or now_mono-batch_at >= self.config.stream_flush_seconds):
                    self._live_batch(key, pump.header, packets, options, summary)
                    packets = []; pending_bytes = 24; batch_at = now_mono
                if now_mono-last_rate_at >= 1:
                    evidence = pump.evidence()
                    self._update('live', packet_rate=(pump.captured-last_count)/(now_mono-last_rate_at),
                                 rate_sampled_at=now(), dropped_packets=evidence['queue']['dropped_packets'], queue=evidence['queue'])
                    last_rate_at, last_count = now_mono, pump.captured
                    self._publish('live')
                silent_for = now_mono-started
                if not pump.captured and silent_for >= self.config.live_no_traffic_seconds:
                    if duration is not None:
                        raise AnalysisError('no_observed_traffic', 'No frames observed within the startup timeout. Wrong channel, quiet traffic and hardware/driver causes remain unconfirmed.')
                    # An open-ended session is never terminated for silence, so the
                    # operator would otherwise watch a running capture that shows
                    # zero frames and no reason. Report it once and clear it when
                    # frames start arriving.
                    if not silent_warned:
                        silent_warned = True
                        channel = capability.get('current_channel')
                        where = f' trên kênh {channel}' if channel else ''
                        self._update('live', traffic_note=(
                            f'Chưa thu được khung nào khớp BSSID sau {int(silent_for)} giây{where}. '
                            'Card vẫn ở Monitor nhưng Dumpcap không nhận được gói. '
                            'Đối chiếu kênh của card với kênh thật của AP (ô Tần số chỉ để đối chiếu, '
                            'không đổi kênh) và kiểm tra lại BSSID. '
                            'Nếu card AR9271 vừa bị treo, rút ra cắm lại hoặc chạy: '
                            'sudo modprobe -r ath9k_htc && sudo modprobe ath9k_htc.'))
                        self._publish('live')
                elif silent_warned and pump.captured:
                    silent_warned = False
                    self._update('live', traffic_note=None)
                    self._publish('live')
                if pump.done.is_set() and pump.queue.stats()['items'] == 0: break
            if packets: self._live_batch(key, pump.header, packets, options, summary)
            pump.stop()
            if pump.error:
                error_text = pump.evidence()['stderr']
                if getattr(pump.error, 'code', None) in ('capture_no_header', 'capture_truncated_stream'):
                    lower = error_text.lower()
                    if any(text in lower for text in ('permission denied', 'access is denied', 'not permitted')):
                        raise AnalysisError('capture_permissions', 'Dumpcap explicitly reported insufficient permission: '+error_text)
                    if 'monitor' in lower and any(text in lower for text in ('not supported', "doesn't support", 'unsupported')):
                        raise AnalysisError('monitor_unsupported', 'Dumpcap explicitly rejected monitor mode: '+error_text)
                    raise AnalysisError(pump.error.code, str(pump.error)+': '+error_text)
                raise pump.error
            if not self._stop.is_set() and not ended_by_limit and pump.child.poll() not in (None, 0):
                raise AnalysisError('capture_process_failed', 'Dumpcap failed: '+pump.evidence()['stderr'])
            summary['capture_evidence'] = pump.evidence()
            summary['stop_reason'] = 'user_stop' if self._stop.is_set() else 'duration_limit' if ended_by_limit else 'capture_process_eof'
            if archive:
                summary.update(recorded_packets=recorded_packets, recording_full=recording_full)
            if archive and recorded_packets and summary['samples'] and not self._cancel.is_set():
                self.storage.finish(archive)
                recording = self.recordings.register(archive, 'application_live_capture', {'capture_job_id': key,
                    'capture_started_at': summary['capture_started_at'],
                    'network_scope_bssid': options['network_bssid'],
                    'network_observation': summary.get('network_observation'),
                    'capture_path_verified': True, 'decoded_samples': None if recording_full else summary['samples'],
                    'capture_packets': recorded_packets, 'recording_full': recording_full,
                    'decoded_80211_verified': not recording_full and summary.get('wireless_samples') == pump.captured and pump.queue.stats()['dropped_packets'] == 0,
                    'queue_dropped_packets': pump.queue.stats()['dropped_packets']})
                summary['source'] = recording['filename']
                summary['recording_id'] = recording['id']
                summary['recording_sha256'] = recording['sha256']
                self._update('live', recording=recording)
        except Exception as exc:
            # Restoration can fail as well. Retain the capture failure before
            # the finally block so cleanup cannot erase the original evidence.
            capture_error = {'code': getattr(exc, 'code', 'stream_failed'), 'message': str(exc)[:4096]}
            summary['capture_error'] = capture_error
            self._update('live', capture_error=capture_error)
            raise
        finally:
            cleanup_error = None
            if pump:
                try: pump.stop()
                except Exception as exc: cleanup_error = exc; self._failed = True
                summary['capture_evidence'] = pump.evidence()
                summary['source_bytes'] = pump.captured_bytes
                self._update('live', capture_evidence=pump.evidence(), dropped_packets=pump.queue.stats()['dropped_packets'], queue=pump.queue.stats())
            if archive and not archive.transferred:
                try: self.storage.discard(archive)
                except Exception as exc: cleanup_error = exc; self._failed = True
            if pump and pump.child is not None and request_monitor:
                restoration = self.diagnostics.restore(capability)
            elif pump and pump.child is not None:
                restoration = {'status':'not_requested', 'note':'Capture did not request a monitor-mode change; no mode setter was run.'}
            else:
                restoration = {'status':'not_activated', 'note':'No capture process was started; no adapter restoration or mode setter was run.'}
            summary['adapter_restoration'] = restoration
            self._update('live', adapter_restoration=restoration)
            if restoration['status'] == 'manual_restore_required':
                self._failed = True
                raise AnalysisError('adapter_restore_required', 'Capture stopped, but the original adapter mode could not be restored; see diagnostic evidence')
            if cleanup_error: raise cleanup_error

    def _live_batch(self, key, header, packets, options, summary):
        lease = self.storage.acquire('Live-batch.pcap', 'pcap', None, reserve_bytes=self.config.stream_batch_bytes)
        try:
            self.storage.append(lease, header)
            for packet in packets: self.storage.append(lease, packet.record)
            self.storage.finish(lease)
            cfg = AnalysisConfig(chunk_rows=self.config.stream_batch_rows, max_capture_bytes=self.config.stream_batch_bytes)
            info = inspect_capture(lease.path, cfg, self._cancel)
            raw = set(info.link_types) <= {105,127}
            if raw == (self._session.mode == "network"):
                raise AnalysisError("wrong_link_type", "Kiểu liên kết thực tế không phù hợp với chế độ thu đã chọn.")
            interface = summary['capture_start_diagnostics']['name']
            with closing(iter_pcap_chunks(lease.path, self.engine.schema, cfg, self.tool, info, self._cancel,
                                          session=self._session, live_packets=packets, interface=interface)) as chunks:
                offset = 0
                for chunk in chunks:
                    expected_frequency = options.get('frequency_mhz')
                    if expected_frequency is not None:
                        feature = next((x['feature'] for x in feature_mapping(self.engine.schema) if x['awid_field']=='radiotap.channel.freq'), None)
                        observed = chunk.frame[feature].dropna().tolist() if feature else []
                        if observed and any(x != expected_frequency for x in observed):
                            raise AnalysisError('wrong_channel', f'Observed frequency differs from requested {expected_frequency} MHz; no channel failure is guessed from silence')
                        self._update('live', channel_verification='confirmed' if observed else 'unknown_no_radio_frequency')
                    n = self._session.analyzer.stats.packets - summary['samples']
                    selected = packets[offset:offset+n]
                    self._infer('live', key, chunk.frame, chunk.source_rows, chunk.source_timestamps, summary,
                                observed_at=[p.arrived for p in selected], frames=chunk.frames)
                    self._update('live', visibility_note=visibility_note(summary['network']),
                                 capture_verified=True, status='running' if not self._stop.is_set() else 'stopping')
                    offset += n
        finally: self.storage.discard(lease)

    def _replay(self, key, options, source, settings, summary):
        path = Path(source['path'])
        cfg = AnalysisConfig(chunk_rows=self.config.stream_batch_rows)
        info = inspect_capture(path, cfg, self._cancel)
        mapping = mapping_for(info, self.engine.schema, self._session.mode)
        rows = []; timestamps = []; indices = []; arrivals = []; deadlines = []; first = previous = None
        started = time.monotonic(); batch_at = rate_at = started; count = emitted = last_rate_count = 0
        fields_iterator = self.tool.iter_fields(path, mapping, self._cancel)
        frames = []
        def flush():
            nonlocal rows, timestamps, indices, arrivals, deadlines, batch_at
            if self._session.packets:
                self._session.flush()
                self._infer('replay', key, pd.DataFrame(rows, columns=self.engine.schema.names), indices, timestamps, summary,
                            observed_at=arrivals, scheduled_due=deadlines, frames=frames)
                frames.clear()
                rows, timestamps, indices, arrivals, deadlines = [], [], [], [], []
                batch_at = time.monotonic()
        def publish_rate():
            nonlocal rate_at, last_rate_count
            measured = time.monotonic()
            if measured-rate_at >= 1:
                self._update('replay', packet_rate=(emitted-last_rate_count)/(measured-rate_at), rate_sampled_at=now(),
                             rate_semantics='replayed packets in the elapsed measurement window')
                rate_at, last_rate_count = measured, emitted
                self._publish('replay')
        with closing(fields_iterator):
            for fields in fields_iterator:
                if self._cancel.is_set(): raise AnalysisError('cancelled', 'Replay stopped')
                if time.monotonic()-started > options['duration_seconds']: raise AnalysisError('replay_duration_limit', 'Replay duration budget reached')
                count += 1
                if int(fields['frame.number']) != count or count > info.packets: raise AnalysisError('packet_count', 'Replay source frame sequence changed')
                try: timestamp = float(fields['frame.time_epoch'])
                except (ValueError, KeyError) as exc: raise AnalysisError('replay_time', 'Original timestamps are required for Replay') from exc
                if not math.isfinite(timestamp) or (previous is not None and timestamp < previous):
                    raise AnalysisError('replay_time', 'Non-monotonic/non-finite source time cannot be replayed honestly')
                if first is None: first = timestamp
                previous = timestamp
                due = started + (timestamp-first)/options['speed']
                while time.monotonic() < due:
                    if time.monotonic()-started > options['duration_seconds']: raise AnalysisError('replay_duration_limit', 'Replay duration limit reached before source completion')
                    if self._session.packets and time.monotonic()-batch_at >= self.config.stream_flush_seconds: flush()
                    publish_rate()
                    if self._cancel.wait(min(.1, max(0, due-time.monotonic()))): raise AnalysisError('cancelled', 'Replay stopped')
                released_at = time.monotonic()
                if self._session.feed(fields):
                    rows.append(extract_values(fields, mapping))
                    timestamps.append(fields['frame.time_epoch'])
                    indices.append(count)
                    frames.append(project(fields))
                arrivals.append(released_at); deadlines.append(due)
                emitted = count
                if len(self._session.packets) >= min(settings['batch_size'], self.config.stream_batch_rows) or time.monotonic()-batch_at >= self.config.stream_flush_seconds: flush()
                self._update('replay', source_frame=count, source_time=fields['frame.time_epoch'], total_source_frames=info.packets, speed=options['speed'])
                publish_rate()
            flush()
        if count != info.packets: raise AnalysisError('packet_count', 'Replay decoded frame count differs from source structure')
        if _input_hash(path, self._cancel, source['bytes']) != source['sha256']: raise AnalysisError('input_changed', 'Replay source changed; provisional results discarded')
        summary['replay_speed'] = options['speed']; summary['original_timing_preserved'] = True
