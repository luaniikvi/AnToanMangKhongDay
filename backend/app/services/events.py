"""Bounded, throttled WebSocket hints. REST/SQLite is the source of truth.

Workers coalesce into a locked, byte-limited map. They do not schedule an
unbounded event-loop callback per packet/chunk. Subscriber overflow explicitly
asks clients to re-fetch REST state; reconnection never implies lossless replay.
"""

import asyncio
from collections import OrderedDict
import json
import threading
import uuid

from ..database.store import now
from .errors import ServiceError


def wire(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


class Subscriber:
    def __init__(self, config):
        self.config = config
        self.queue = asyncio.Queue(maxsize=config.ws_queue_items)
        self.bytes = 0
        self.dropped = 0

    def offer(self, text):
        size = len(text.encode("utf8"))
        if self.queue.full() or self.bytes + size > self.config.ws_queue_bytes:
            lost = self.queue.qsize() + 1
            while not self.queue.empty(): self.queue.get_nowait()
            self.bytes = 0
            self.dropped += lost
            text = wire({"type": "resync_required", "reason": "subscriber_backpressure",
                         "dropped_messages": self.dropped, "action": "refetch_rest"})
            size = len(text.encode("utf8"))
        self.queue.put_nowait((text, size))
        self.bytes += size

    async def get(self):
        text, size = await self.queue.get()
        self.bytes -= size
        return text


class EventHub:
    def __init__(self, config):
        self.config = config
        self.server_id = uuid.uuid4().hex
        self.sequence = 0
        self._pending = OrderedDict()
        self._bytes = 0
        self._lock = threading.Lock()
        self._subscribers = set()
        self.dropped_pending = 0
        self._task = None

    def start(self):
        self._task = asyncio.create_task(self._pump(), name="websocket-publisher")

    def offer(self, event_type, data, *, key=None, mode=None):
        payload = wire({"type": event_type, "data": data, "mode": mode, "timestamp": now()})
        size = len(payload.encode("utf8"))
        if size > self.config.event_max_bytes - 512:
            with self._lock: self.dropped_pending += 1
            return False
        key = key or event_type
        with self._lock:
            previous = self._pending.pop(key, None)
            if previous: self._bytes -= previous[1]
            while self._pending and (len(self._pending) >= self.config.event_items or self._bytes + size > self.config.event_bytes):
                _, (_, discarded) = self._pending.popitem(last=False)
                self._bytes -= discarded
                self.dropped_pending += 1
            if size > self.config.event_bytes:
                self.dropped_pending += 1
                return False
            self._pending[key] = (payload, size)
            self._bytes += size
        return True

    def flush(self):
        with self._lock:
            values = list(self._pending.values())
            self._pending.clear()
            self._bytes = 0
            lost = self.dropped_pending
        for raw, _ in values:
            event = json.loads(raw)
            self.sequence += 1
            event.update(server_id=self.server_id, sequence=self.sequence)
            if lost: event.update(resync_required=True, dropped_pending=lost)
            for subscriber in tuple(self._subscribers):
                subscriber.offer(wire(event))

    async def _pump(self):
        try:
            while True:
                await asyncio.sleep(self.config.event_interval)
                self.flush()
        except asyncio.CancelledError:
            return

    def subscribe(self):
        if len(self._subscribers) >= self.config.ws_clients:
            raise ServiceError("websocket_capacity", "WebSocket subscriber capacity reached", 503)
        subscriber = Subscriber(self.config)
        self._subscribers.add(subscriber)
        subscriber.offer(wire({"type": "hello", "server_id": self.server_id, "sequence": self.sequence,
                               "resync_required": True, "action": "refetch_rest", "mode": None,
                               "note": "Events are coalesced hints, not a durable replay stream"}))
        return subscriber

    def unsubscribe(self, subscriber):
        self._subscribers.discard(subscriber)

    def stats(self):
        with self._lock:
            return {"subscribers": len(self._subscribers), "pending_items": len(self._pending),
                    "pending_bytes": self._bytes, "dropped_pending": self.dropped_pending,
                    "subscriber_queued_bytes": sum(item.bytes for item in self._subscribers),
                    "sequence": self.sequence, "server_id": self.server_id}

    async def close(self):
        if self._task is not None:
            self._task.cancel()
            await self._task
        self.flush()
        for subscriber in self._subscribers:
            subscriber.offer(wire({"type": "server_stopping", "action": "reconnect_and_refetch_rest"}))
