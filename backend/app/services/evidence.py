"""Process-local hot cache. The archive stores vectors and projected frame metadata, never payloads."""

import json
from collections import OrderedDict
from threading import Lock

from ..config import MIB, MODEL_FEATURE_COUNT

VECTOR_BYTES = MODEL_FEATURE_COUNT * 4  # One little-endian float32 per feature.


class EvidenceCache:
    def __init__(self, limit=20000, budget=24 * MIB):
        self.limit, self.budget = limit, budget
        self.rows = OrderedDict()
        self.size = 0
        self.lock = Lock()

    def put(self, job, records, inference, retained, frames=()):
        vectors = getattr(inference, "vectors", b"")
        if len(vectors) != VECTOR_BYTES * len(records):
            return
        for i, record in enumerate(records[:retained]):
            meta = frames[i] if frames else {}
            # A technical CSV's original frame number need not equal its physical CSV line.
            if "frame.number" in meta and record.get("mode") != "offline":
                meta = {**meta, "frame.number": record["source_row"]}
            data = (
                vectors[i * VECTOR_BYTES : (i + 1) * VECTOR_BYTES]
                + json.dumps(meta, ensure_ascii=False).encode()
            )
            key = (job, record["source_row"])
            with self.lock:
                self.size -= len(self.rows.pop(key, b""))
                self.rows[key] = data
                self.size += len(data)
                while len(self.rows) > self.limit or self.size > self.budget:
                    self.size -= len(self.rows.popitem(last=False)[1])

    def get(self, job, row):
        with self.lock:
            data = self.rows.get((job, row))
        return (data[:VECTOR_BYTES], json.loads(data[VECTOR_BYTES:])) if data else (None, {})

    def discard(self, job):
        self.discard_many({job})

    def discard_many(self, jobs):
        with self.lock:
            for key in [k for k in self.rows if k[0] in jobs]:
                self.size -= len(self.rows.pop(key))
