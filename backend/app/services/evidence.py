"""Process-local sample evidence. Never persist feature vectors or packet payloads."""

from collections import OrderedDict
import json
from threading import Lock


class EvidenceCache:
    def __init__(self, limit=20000, budget=24 * 1024 * 1024):
        self.limit, self.budget = limit, budget
        self.rows = OrderedDict()
        self.size = 0
        self.lock = Lock()

    def put(self, job, records, inference, retained, frames=()):
        vectors = getattr(inference, 'vectors', b'')
        if len(vectors) != 300 * len(records):
            return
        for i, record in enumerate(records[:retained]):
            meta = frames[i] if frames else {}
            if 'frame.number' in meta:
                meta = {**meta, 'frame.number':record['source_row']}
            data = vectors[i*300:(i+1)*300] + json.dumps(meta, ensure_ascii=False).encode()
            key = (job, record['source_row'])
            with self.lock:
                self.size -= len(self.rows.pop(key, b''))
                self.rows[key] = data
                self.size += len(data)
                while len(self.rows) > self.limit or self.size > self.budget:
                    self.size -= len(self.rows.popitem(last=False)[1])

    def get(self, job, row):
        with self.lock:
            data = self.rows.get((job, row))
        return (data[:300], json.loads(data[300:])) if data else (None, {})

    def discard(self, job):
        with self.lock:
            for key in [k for k in self.rows if k[0] == job]:
                self.size -= len(self.rows.pop(key))
