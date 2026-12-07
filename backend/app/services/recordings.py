"""Flat, quota-accounted recorded sources; no public server-path parameters."""

from pathlib import Path
import threading

from ..core.file_analysis import _input_hash
from ..core.capture_file import inspect_capture
from ..core.analysis_types import AnalysisConfig
from .errors import ServiceError
from .path_safety import linked


class Recordings:
    def __init__(self, config, db, storage):
        self.config, self.db, self.storage = config, db, storage
        self._lock = threading.RLock()
        self._pins = set()

    def register(self, lease, provenance='user_provided_capture', metadata=None):
        info = inspect_capture(lease.path, AnalysisConfig(max_capture_bytes=self.config.capture_upload_bytes))
        if info.truncated_packets: raise ServiceError('truncated_frames', 'Snaplen-truncated sources cannot be replayed as complete AWID frames', 422)
        digest = _input_hash(lease.path, None, lease.written)
        extra = {'capture': info.to_dict(), 'decoded_80211_verified': False,
                 'independent_evaluation': False, 'validation': 'structure verified; every frame is checked during Replay', **(metadata or {})}
        with self._lock:
            path = self.storage.retain_capture(lease)
            try:
                self.db.write('source_create', {'id': lease.id, 'filename': lease.filename, 'kind': lease.kind, 'path': str(path),
                    'bytes': lease.written, 'sha256': digest, 'provenance': provenance, 'metadata': extra})
            except Exception:
                self.storage.remove_capture(path)
                raise
        return self.public(self.db.read('source_private', {'id': lease.id}))

    @staticmethod
    def public(record):
        return {key: value for key, value in record.items() if key != 'path'}

    def pin(self, key):
        with self._lock:
            source = self.db.read('source_private', {'id': key})
            path = Path(source['path'])
            if path.parent != self.storage.captures or linked(path) or linked(path.parent) or not path.is_file():
                raise ServiceError('recording_missing', 'Owned recorded capture is unavailable; no source is substituted', 410)
            if path.stat().st_size != source['bytes'] or _input_hash(path, None, source['bytes']) != source['sha256']:
                raise ServiceError('input_changed', 'Recorded source identity changed; Replay refused', 409)
            self._pins.add(key)
            return source

    def unpin(self, key):
        with self._lock: self._pins.discard(key)

    def remove(self, key):
        with self._lock:
            if key in self._pins: raise ServiceError('recording_busy', 'Recorded source is active in Replay', 409)
            source = self.db.read('source_private', {'id': key})
            self.storage.remove_capture(Path(source['path']))
            self.db.write('source_delete', {'id': key})

    def recover(self):
        # Keep registered originals; remove only our own orphan namespace from
        # an interrupted rename-before-registration. Never traverse user paths.
        sources = self.db.read('sources', {'limit': 200})['items']
        names = {f'.sentinel-recording-{x["id"]}.{x["kind"]}' for x in sources}
        for path in self.storage.captures.glob('.sentinel-recording-*'):
            if path.name not in names: self.storage.remove_capture(path)
