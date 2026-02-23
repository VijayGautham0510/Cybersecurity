from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any, AsyncGenerator

from .collector import HostTrafficCollector
from .config import Settings
from .learning import BehaviorEngine
from .persistence import EngineStateStore


class BehaviorService:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.engine = BehaviorEngine(settings)
        self.collector = HostTrafficCollector(enabled=settings.enable_host_collector)
        self.store = EngineStateStore(settings)

        self._lock = asyncio.Lock()
        self._collector_task: asyncio.Task | None = None
        self._flush_task: asyncio.Task | None = None
        self._shutdown_event = asyncio.Event()
        self._subscribers: set[asyncio.Queue[str]] = set()
        self._startup_state: dict[str, Any] = {"state_loaded": False, "model_loaded": False}

    async def startup(self) -> None:
        async with self._lock:
            self._startup_state = self.store.load(self.engine)

        self._collector_task = asyncio.create_task(self._collector_loop(), name="collector-loop")
        self._flush_task = asyncio.create_task(self._flush_loop(), name="state-flush-loop")

    async def shutdown(self) -> None:
        self._shutdown_event.set()

        tasks = [task for task in (self._collector_task, self._flush_task) if task is not None]
        for task in tasks:
            task.cancel()

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

        async with self._lock:
            self.store.save(self.engine)

    async def inject_samples(self, samples: list[dict[str, Any]]) -> dict[str, Any]:
        async with self._lock:
            result = self.engine.inject_dict_samples(samples)
        await self._publish_snapshot("manual_injection")
        return result

    async def run_simulation(self, scenario: str) -> dict[str, Any]:
        async with self._lock:
            scenario_name = scenario.strip().lower()
            if scenario_name in {"low_slow", "low-and-slow", "exfil", "exfiltration"}:
                result = self.engine.simulate_low_slow_exfiltration()
            elif scenario_name in {"benign_shift", "new_cloud", "baseline_shift"}:
                result = self.engine.simulate_benign_shift()
            elif scenario_name in {"intrusion", "burst", "malicious"}:
                result = self.engine.simulate_intrusion_burst()
            else:
                raise ValueError(
                    "Unknown scenario. Use one of: low_slow, benign_shift, intrusion."
                )

        await self._publish_snapshot(f"scenario:{scenario_name}")
        return {
            "scenario": scenario_name,
            "processed": result.get("processed", 0),
            "new_alerts": len(result.get("alerts") or []),
            "new_drift_events": len(result.get("drift_events") or []),
            "summary": self.engine.summary(),
        }

    async def reset(self) -> dict[str, Any]:
        async with self._lock:
            self.engine.reset()
        await self._publish_snapshot("reset")
        return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        return {
            "time": datetime.now(timezone.utc).isoformat(),
            "startup": self._startup_state,
            "collector": {
                "enabled": self.collector.enabled,
                "active": self.collector.active,
                "mode": "host_live" if self.collector.active else "ingest_only",
            },
            "summary": self.engine.summary(),
            "alerts": self.engine.recent_alerts(25),
            "drift_events": self.engine.recent_drift_events(25),
        }

    async def event_stream(self) -> AsyncGenerator[str, None]:
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=10)
        self._subscribers.add(queue)

        try:
            initial = json.dumps(self.snapshot(), separators=(",", ":"))
            yield f"data: {initial}\n\n"

            while True:
                payload = await queue.get()
                yield f"data: {payload}\n\n"
        finally:
            self._subscribers.discard(queue)

    async def _collector_loop(self) -> None:
        while not self._shutdown_event.is_set():
            try:
                await asyncio.sleep(self.settings.sample_interval_seconds)

                samples = self.collector.collect()
                if samples:
                    async with self._lock:
                        self.engine.ingest(samples)

                    await self._publish_snapshot("collector_tick")
            except asyncio.CancelledError:
                raise
            except Exception:
                # Keep the service alive even if one collection cycle fails.
                await asyncio.sleep(self.settings.sample_interval_seconds)

    async def _flush_loop(self) -> None:
        while not self._shutdown_event.is_set():
            try:
                await asyncio.sleep(self.settings.state_flush_seconds)
                async with self._lock:
                    self.store.save(self.engine)
            except asyncio.CancelledError:
                raise
            except Exception:
                await asyncio.sleep(self.settings.state_flush_seconds)

    async def _publish_snapshot(self, reason: str) -> None:
        snapshot = self.snapshot()
        snapshot["reason"] = reason
        payload = json.dumps(snapshot, separators=(",", ":"))

        dead_queues: list[asyncio.Queue[str]] = []
        for queue in list(self._subscribers):
            try:
                if queue.full():
                    _ = queue.get_nowait()
                queue.put_nowait(payload)
            except Exception:
                dead_queues.append(queue)

        for queue in dead_queues:
            self._subscribers.discard(queue)
