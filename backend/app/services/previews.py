"""Ephemeral one-use file reservations, owned exclusively by the ASGI event loop."""

import asyncio
from dataclasses import dataclass, field
from threading import Event
import time

from .errors import ServiceError
from .storage import UploadLease


@dataclass(slots=True)
class Preview:
    mode: str
    cancel: Event = field(default_factory=Event)
    lease: UploadLease | None = None
    deadline: float | None = None
    stopped: asyncio.Event = field(default_factory=asyncio.Event)


class Previews:
    ttl = 15 * 60
    capacity = 16

    def __init__(self, runtime):
        self.runtime = runtime
        self.entries = {}

    def begin(self, key, mode):
        if key in self.entries:
            raise ServiceError("preview_busy", "Mã kiểm tra đã tồn tại. Hãy chọn lại tệp.", 409)
        if len(self.entries) >= self.capacity:
            raise ServiceError("preview_limit", "Chỉ giữ tối đa 16 tệp chờ. Hãy bỏ bớt tệp hoặc phân tích trước.", 429)
        self.entries[key] = state = Preview(mode)
        return state

    async def discard(self, key):
        state = self.entries.pop(key, None)
        if state:
            state.cancel.set()
            state.stopped.set()
            # An active reader owns its copy until it exits, including on Windows.
            if state.deadline is not None:
                await self.runtime.work(self.runtime.storage.discard, state.lease)

    async def expire(self, *, all_entries=False):
        for key, state in list(self.entries.items()):
            if all_entries or (state.deadline is not None and state.deadline <= time.monotonic()):
                await self.discard(key)

    async def claim(self, key):
        state = self.entries.get(key)
        if state and state.deadline is None:
            raise ServiceError("preview_busy", "Tệp đang được kiểm tra.", 409)
        if not state or state.deadline <= time.monotonic():
            await self.discard(key)
            raise ServiceError("preview_expired", "Phiên kiểm tra đã hết hạn hoặc đã dùng. Hãy chọn lại tệp.", 410)
        return self.entries.pop(key)
