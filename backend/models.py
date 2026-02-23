from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from math import cos, log1p, pi, sin
from statistics import mean, pstdev
from typing import Any


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def from_iso(value: str | None) -> datetime:
    if not value:
        return utc_now()

    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return utc_now()

    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass(slots=True)
class TrafficSample:
    timestamp: datetime
    source_host: str
    destination: str
    process_name: str
    protocol: str
    bytes_out: float
    bytes_in: float
    connections: int = 1
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "TrafficSample":
        timestamp_raw = raw.get("timestamp")
        if isinstance(timestamp_raw, datetime):
            timestamp = timestamp_raw.astimezone(timezone.utc)
        elif isinstance(timestamp_raw, str):
            timestamp = from_iso(timestamp_raw)
        else:
            timestamp = utc_now()

        return cls(
            timestamp=timestamp,
            source_host=str(raw.get("source_host") or "host"),
            destination=str(raw.get("destination") or "unknown-destination"),
            process_name=str(raw.get("process_name") or "unknown-process"),
            protocol=str(raw.get("protocol") or "tcp"),
            bytes_out=float(raw.get("bytes_out") or 0.0),
            bytes_in=float(raw.get("bytes_in") or 0.0),
            connections=max(1, int(raw.get("connections") or 1)),
            metadata=dict(raw.get("metadata") or {}),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": to_iso(self.timestamp),
            "source_host": self.source_host,
            "destination": self.destination,
            "process_name": self.process_name,
            "protocol": self.protocol,
            "bytes_out": self.bytes_out,
            "bytes_in": self.bytes_in,
            "connections": self.connections,
            "metadata": self.metadata,
        }


@dataclass(slots=True)
class Alert:
    id: int
    timestamp: datetime
    severity: str
    alert_type: str
    title: str
    description: str
    entity_key: str
    anomaly_score: float
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": to_iso(self.timestamp),
            "severity": self.severity,
            "type": self.alert_type,
            "title": self.title,
            "description": self.description,
            "entity_key": self.entity_key,
            "anomaly_score": round(self.anomaly_score, 4),
            "evidence": self.evidence,
        }


@dataclass(slots=True)
class DriftEvent:
    id: int
    timestamp: datetime
    classification: str
    title: str
    details: str
    impacted_entities: int
    impacted_ratio: float
    average_score: float
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": to_iso(self.timestamp),
            "classification": self.classification,
            "title": self.title,
            "details": self.details,
            "impacted_entities": self.impacted_entities,
            "impacted_ratio": round(self.impacted_ratio, 4),
            "average_score": round(self.average_score, 4),
            "evidence": self.evidence,
        }


@dataclass(slots=True)
class EntityMemory:
    key: str
    destination: str
    process_name: str
    first_seen: datetime
    last_seen: datetime
    total_out_bytes: float = 0.0
    total_in_bytes: float = 0.0
    ewma_out: float = 0.0
    ewma_in: float = 0.0
    ewma_connections: float = 0.0
    anomaly_ema: float = 0.0
    risk_score: float = 0.0
    hourly_out: dict[int, float] = field(default_factory=dict)
    low_slow_hits: int = 0
    last_low_slow_alert_hour: int | None = None

    def remember(self, sample: TrafficSample, anomaly_score: float, alpha: float = 0.08) -> None:
        self.last_seen = sample.timestamp
        self.total_out_bytes += max(0.0, sample.bytes_out)
        self.total_in_bytes += max(0.0, sample.bytes_in)

        self.ewma_out = self._ema(self.ewma_out, sample.bytes_out, alpha)
        self.ewma_in = self._ema(self.ewma_in, sample.bytes_in, alpha)
        self.ewma_connections = self._ema(self.ewma_connections, sample.connections, alpha)
        self.anomaly_ema = self._ema(self.anomaly_ema, anomaly_score, alpha)

        hour_key = int(sample.timestamp.timestamp() // 3600)
        self.hourly_out[hour_key] = self.hourly_out.get(hour_key, 0.0) + max(0.0, sample.bytes_out)

    @staticmethod
    def _ema(previous: float, value: float, alpha: float) -> float:
        if previous == 0:
            return float(value)
        return previous + alpha * (value - previous)

    def prune_memory(self, min_hour_key: int) -> None:
        stale = [hour for hour in self.hourly_out if hour < min_hour_key]
        for hour in stale:
            del self.hourly_out[hour]

    def low_slow_profile(self, window_hours: int, min_hour_key: int) -> dict[str, Any]:
        values = [
            value
            for hour, value in self.hourly_out.items()
            if hour >= min_hour_key and value > 0 and hour >= (max(self.hourly_out.keys(), default=min_hour_key) - window_hours + 1)
        ]

        if not values:
            return {
                "hours": 0,
                "avg": 0.0,
                "cv": 0.0,
                "sum": 0.0,
            }

        avg_value = mean(values)
        cv = 0.0 if len(values) < 2 or avg_value == 0 else pstdev(values) / avg_value

        return {
            "hours": len(values),
            "avg": float(avg_value),
            "cv": float(cv),
            "sum": float(sum(values)),
        }

    def feature_vector(
        self,
        sample: TrafficSample,
        destination_frequency: float,
        process_frequency: float,
    ) -> dict[str, float]:
        hour = sample.timestamp.hour
        weekday = sample.timestamp.weekday()
        out_in_ratio = (sample.bytes_out + 1.0) / (sample.bytes_in + 1.0)
        delta_out = sample.bytes_out - self.ewma_out

        return {
            "bytes_out": float(sample.bytes_out),
            "bytes_in": float(sample.bytes_in),
            "connections": float(sample.connections),
            "out_in_ratio": float(out_in_ratio),
            "delta_out": float(delta_out),
            "log_out": float(log1p(max(0.0, sample.bytes_out))),
            "log_in": float(log1p(max(0.0, sample.bytes_in))),
            "hour_sin": float(sin(2.0 * pi * hour / 24.0)),
            "hour_cos": float(cos(2.0 * pi * hour / 24.0)),
            "weekday": float(weekday),
            "destination_frequency": float(destination_frequency),
            "process_frequency": float(process_frequency),
            "anomaly_ema": float(self.anomaly_ema),
            "ewma_out": float(self.ewma_out),
            "ewma_connections": float(self.ewma_connections),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "destination": self.destination,
            "process_name": self.process_name,
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
            "total_out_bytes": self.total_out_bytes,
            "total_in_bytes": self.total_in_bytes,
            "ewma_out": self.ewma_out,
            "ewma_in": self.ewma_in,
            "ewma_connections": self.ewma_connections,
            "anomaly_ema": self.anomaly_ema,
            "risk_score": self.risk_score,
            "hourly_out": {str(k): v for k, v in self.hourly_out.items()},
            "low_slow_hits": self.low_slow_hits,
            "last_low_slow_alert_hour": self.last_low_slow_alert_hour,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "EntityMemory":
        return cls(
            key=str(raw["key"]),
            destination=str(raw.get("destination") or "unknown-destination"),
            process_name=str(raw.get("process_name") or "unknown-process"),
            first_seen=from_iso(raw.get("first_seen")),
            last_seen=from_iso(raw.get("last_seen")),
            total_out_bytes=float(raw.get("total_out_bytes") or 0.0),
            total_in_bytes=float(raw.get("total_in_bytes") or 0.0),
            ewma_out=float(raw.get("ewma_out") or 0.0),
            ewma_in=float(raw.get("ewma_in") or 0.0),
            ewma_connections=float(raw.get("ewma_connections") or 0.0),
            anomaly_ema=float(raw.get("anomaly_ema") or 0.0),
            risk_score=float(raw.get("risk_score") or 0.0),
            hourly_out={int(k): float(v) for k, v in dict(raw.get("hourly_out") or {}).items()},
            low_slow_hits=int(raw.get("low_slow_hits") or 0),
            last_low_slow_alert_hour=raw.get("last_low_slow_alert_hour"),
        )
