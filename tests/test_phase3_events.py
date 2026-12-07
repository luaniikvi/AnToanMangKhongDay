"""Protocol/backpressure contract events, never application attack telemetry."""

import asyncio
import json

from backend.app.server_config import ServerConfig
from backend.app.services.events import EventHub
from backend.app.services.errors import ServiceError


def test_producer_and_subscriber_byte_item_bounds_and_resync(tmp_path):
    async def scenario():
        cfg = ServerConfig(runtime_dir=tmp_path, event_items=2, event_bytes=2048, ws_queue_items=1, ws_queue_bytes=1024)
        hub = EventHub(cfg)
        subscriber = hub.subscribe()
        for i in range(100):
            hub.offer("CONTRACT.protocol", {"counter": i}, key=str(i), mode=None)
        stats = hub.stats()
        assert stats["pending_items"] <= 2 and stats["pending_bytes"] <= 2048
        assert stats["dropped_pending"] > 0
        hub.flush()
        assert subscriber.queue.qsize() <= 1 and subscriber.bytes <= 1024
        event = json.loads(await asyncio.wait_for(subscriber.get(), 1))
        assert event["type"] == "resync_required" and event["action"] == "refetch_rest"
        assert subscriber.bytes == 0
        assert not hub.offer("CONTRACT.oversize", {"value": "x" * 20000})
        hub.unsubscribe(subscriber)
        await hub.close()
    asyncio.run(scenario())


def test_coalescing_throttle_subscriber_capacity_and_close(tmp_path):
    async def scenario():
        cfg = ServerConfig(runtime_dir=tmp_path, ws_clients=1, event_interval=.01)
        hub = EventHub(cfg)
        subscriber = hub.subscribe()
        hello = json.loads(await subscriber.get())
        assert hello["resync_required"]
        try:
            hub.subscribe()
        except ServiceError as exc:
            assert exc.code == "websocket_capacity"
        else: raise AssertionError("Subscriber capacity was not enforced")
        for i in range(1000): hub.offer("CONTRACT.progress", {"counter": i}, key="one-contract-job")
        assert hub.stats()["pending_items"] == 1
        hub.start()
        message = json.loads(await asyncio.wait_for(subscriber.get(), 1))
        assert message["data"]["counter"] == 999 and message["sequence"] == 1
        await hub.close()
        assert json.loads(await subscriber.get())["type"] == "server_stopping"
        hub.unsubscribe(subscriber)
        assert hub.stats()["subscribers"] == 0
    asyncio.run(scenario())
