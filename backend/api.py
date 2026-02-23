from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import Settings
from .service import BehaviorService


class InjectPayload(BaseModel):
    samples: list[dict[str, Any]] = Field(default_factory=list)


class SimulatePayload(BaseModel):
    scenario: str = Field(default="low_slow")


settings = Settings()
service = BehaviorService(settings)
frontend_root = Path(__file__).resolve().parents[1] / "frontend"
static_root = frontend_root / "static"


@asynccontextmanager
async def lifespan(_: FastAPI):
    await service.startup()
    try:
        yield
    finally:
        await service.shutdown()


app = FastAPI(
    title="Autonomous Self-Learning Behavior IDS",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/static", StaticFiles(directory=static_root), name="static")


@app.get("/")
async def root() -> FileResponse:
    return FileResponse(frontend_root / "index.html")


@app.get("/api/health")
async def health() -> dict[str, Any]:
    snapshot = service.snapshot()
    return {
        "status": "ok",
        "service": settings.service_name,
        "collector_active": snapshot["collector"]["active"],
        "model_backend": snapshot["summary"]["model_backend"],
    }


@app.get("/api/config")
async def config() -> dict[str, Any]:
    return {
        "service_name": settings.service_name,
        "host": settings.host,
        "port": settings.port,
        "sample_interval_seconds": settings.sample_interval_seconds,
        "state_flush_seconds": settings.state_flush_seconds,
        "anomaly_threshold": settings.anomaly_threshold,
        "anomaly_high_threshold": settings.anomaly_high_threshold,
        "low_slow_min_hourly_bytes": settings.low_slow_min_hourly_bytes,
        "low_slow_max_hourly_bytes": settings.low_slow_max_hourly_bytes,
        "low_slow_required_hours": settings.low_slow_required_hours,
        "low_slow_window_hours": settings.low_slow_window_hours,
        "drift_benign_ratio": settings.drift_benign_ratio,
        "memory_horizon_hours": settings.memory_horizon_hours,
        "data_dir": str(settings.data_dir),
    }


@app.get("/api/snapshot")
async def snapshot() -> dict[str, Any]:
    return service.snapshot()


@app.get("/api/summary")
async def summary() -> dict[str, Any]:
    return service.snapshot()["summary"]


@app.get("/api/alerts")
async def alerts(limit: int = 50) -> dict[str, Any]:
    bounded = max(1, min(500, limit))
    return {"alerts": service.engine.recent_alerts(bounded)}


@app.get("/api/drift")
async def drift(limit: int = 50) -> dict[str, Any]:
    bounded = max(1, min(500, limit))
    return {"drift_events": service.engine.recent_drift_events(bounded)}


@app.get("/api/scenarios")
async def scenarios() -> dict[str, Any]:
    return {
        "scenarios": [
            {
                "id": "low_slow",
                "title": "Low-and-slow exfiltration",
                "description": "Replays 30 days of ~1MB/hour outbound behavior to validate long-memory detection.",
            },
            {
                "id": "benign_shift",
                "title": "Benign baseline shift",
                "description": "Simulates organization-wide behavior change (e.g., new cloud backup service).",
            },
            {
                "id": "intrusion",
                "title": "Malicious burst",
                "description": "Simulates concentrated anomalous exfil to trigger malicious drift classification.",
            },
        ]
    }


@app.post("/api/inject")
async def inject(payload: InjectPayload) -> dict[str, Any]:
    if not payload.samples:
        raise HTTPException(status_code=400, detail="Provide at least one sample in payload.samples")
    return await service.inject_samples(payload.samples)


@app.post("/api/simulate")
async def simulate(payload: SimulatePayload) -> dict[str, Any]:
    try:
        return await service.run_simulation(payload.scenario)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/api/reset")
async def reset() -> dict[str, Any]:
    return await service.reset()


@app.get("/api/stream")
async def stream() -> StreamingResponse:
    return StreamingResponse(
        service.event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
