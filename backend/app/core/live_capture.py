"""Continuous passive Dumpcap -> bounded complete-PCAP-record queue.

No interface action until start(). Full frames exist only in bounded memory and
temporary extraction batches unless the user explicitly requests recording.
"""

from collections import deque
from dataclasses import dataclass
import os
import queue
import struct
import subprocess
import threading
import time

from .analysis_errors import AnalysisError
from .capture_file import SUPPORTED_LINK_TYPES


@dataclass(frozen=True, slots=True)
class CapturedPacket:
    index: int
    record: bytes
    timestamp: str
    captured_bytes: int
    arrived: float


class PacketQueue:
    def __init__(self, items, byte_limit):
        self.items, self.byte_limit = items, byte_limit
        self._condition = threading.Condition()
        self._queue = deque()
        self.bytes = self.dropped = self.peak_bytes = self.peak_items = 0

    def offer(self, packet):
        with self._condition:
            size = len(packet.record)
            if len(self._queue) >= self.items or self.bytes + size > self.byte_limit:
                self.dropped += 1
                return False
            self._queue.append(packet); self.bytes += size
            self.peak_bytes = max(self.peak_bytes, self.bytes); self.peak_items = max(self.peak_items, len(self._queue))
            self._condition.notify()
            return True

    def get(self, timeout=.1):
        with self._condition:
            if not self._queue: self._condition.wait(timeout)
            if not self._queue: raise queue.Empty
            packet = self._queue.popleft(); self.bytes -= len(packet.record)
            return packet

    def stats(self):
        with self._condition:
            return {'items': len(self._queue), 'bytes': self.bytes, 'item_limit': self.items, 'byte_limit': self.byte_limit,
                    'dropped_packets': self.dropped, 'peak_bytes': self.peak_bytes, 'peak_items': self.peak_items}


class DumpcapPump:
    def __init__(self, args, config, *, on_record=None, popen=subprocess.Popen):
        self.args, self.config, self.on_record, self.popen = args, config, on_record, popen
        self.queue = PacketQueue(config.stream_queue_items, config.stream_queue_bytes)
        self.header = None
        self.error = None
        self.done = threading.Event()
        self.stop_requested = threading.Event()
        self.captured = self.captured_bytes = self.partial_tail_bytes = 0
        self.diagnostic = deque(maxlen=16)
        self.child = None
        self.readers = []

    def start(self):
        try:
            self.child = self.popen(self.args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                shell=False, creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        except OSError as exc: raise AnalysisError('capture_start', f'Cannot start Dumpcap: {exc}') from exc
        self.readers = [threading.Thread(target=self._read, name='dumpcap-records', daemon=True),
                        threading.Thread(target=self._stderr, name='dumpcap-stderr', daemon=True)]
        for thread in self.readers: thread.start()

    def _exact(self, count):
        data = bytearray()
        while len(data) < count:
            chunk = self.child.stdout.read(count-len(data))
            if not chunk:
                if not data: return None
                self.partial_tail_bytes += len(data)
                if self.stop_requested.is_set(): return None
                raise AnalysisError('capture_truncated_stream', 'Dumpcap closed in the middle of a record; no padded features produced')
            data.extend(chunk)
        return bytes(data)

    def _read(self):
        try:
            header = self._exact(24)
            if header is None: raise AnalysisError('capture_no_header', 'No PCAP header received from Dumpcap')
            magics = {b'\xd4\xc3\xb2\xa1': ('<', 1_000_000), b'\xa1\xb2\xc3\xd4': ('>', 1_000_000),
                      b'\x4d\x3c\xb2\xa1': ('<', 1_000_000_000), b'\xa1\xb2\x3c\x4d': ('>', 1_000_000_000)}
            if header[:4] not in magics: raise AnalysisError('capture_format', 'Dumpcap must emit standard PCAP for streaming')
            endian, divisor = magics[header[:4]]
            major, minor, _, _, snaplen, link = struct.unpack(endian+'HHiIII', header[4:])
            if (major, minor) != (2, 4) or not 1 <= snaplen <= 262144: raise AnalysisError('capture_format', 'Invalid capture header')
            if link & 0xffff not in SUPPORTED_LINK_TYPES: raise AnalysisError('wrong_link_type', f'Capture emitted link type {link & 0xffff} outside the supported link types')
            self.header = header
            if self.on_record: self.on_record(header)
            while not self.stop_requested.is_set():
                record_header = self._exact(16)
                if record_header is None: break
                sec, frac, included, original = struct.unpack(endian+'IIII', record_header)
                if frac >= divisor or not 1 <= included <= snaplen or included != original:
                    raise AnalysisError('truncated_frames', 'Invalid or snaplen-truncated frame; unavailable bytes are never invented')
                payload = self._exact(included)
                if payload is None: break
                record = record_header + payload
                if self.on_record: self.on_record(record)
                self.captured += 1; self.captured_bytes += included
                self.queue.offer(CapturedPacket(self.captured, record, f'{sec}.{frac:0{6 if divisor == 1_000_000 else 9}d}', included, time.monotonic()))
        except Exception as exc: self.error = exc
        finally: self.done.set()

    def _stderr(self):
        try:
            while True:
                chunk = self.child.stderr.read(1024)
                if not chunk: return
                self.diagnostic.append(chunk)
        except (OSError, ValueError): pass

    def evidence(self):
        return {'captured_packets': self.captured, 'captured_frame_bytes': self.captured_bytes,
                'incomplete_tail_bytes_discarded': self.partial_tail_bytes, 'kernel_drops': None,
                'stderr': b''.join(self.diagnostic).decode('utf8', errors='replace')[-16384:],
                'exit_code': self.child.poll() if self.child else None, 'queue': self.queue.stats()}

    def request_stop(self):
        self.stop_requested.set()
        if self.child and self.child.poll() is None:
            self.child.terminate()

    def stop(self):
        self.request_stop()
        if self.child:
            try: self.child.wait(timeout=2)
            except subprocess.TimeoutExpired: self.child.kill(); self.child.wait(timeout=2)
        for reader in self.readers:
            reader.join(timeout=3)
            if reader.is_alive(): raise AnalysisError('capture_cleanup', 'Capture reader has not stopped; cleanup is not complete')
        if self.child:
            self.child.stdout.close(); self.child.stderr.close()
