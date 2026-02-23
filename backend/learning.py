from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from statistics import mean, pstdev
from typing import Any

from .config import Settings
from .models import Alert, DriftEvent, EntityMemory, TrafficSample, from_iso, to_iso, utc_now

try:
    from river import anomaly as river_anomaly  # type: ignore
    from river import drift as river_drift  # type: ignore
    from river import preprocessing as river_preprocessing  # type: ignore

    RIVER_AVAILABLE = True
except Exception:  # pragma: no cover - dependency optional at runtime
    river_anomaly = None
    river_drift = None
    river_preprocessing = None
    RIVER_AVAILABLE = False


@dataclass(slots=True)
class RunningStats:
    count: int = 0
    mean: float = 0.0
    m2: float = 0.0

    def update(self, value: float) -> None:
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.m2 += delta * delta2

    @property
    def variance(self) -> float:
        if self.count < 2:
            return 0.0
        return self.m2 / (self.count - 1)

    @property
    def std(self) -> float:
        variance = self.variance
        if variance <= 0:
            return 0.0
        return variance ** 0.5

    def to_dict(self) -> dict[str, float]:
        return {
            "count": self.count,
            "mean": self.mean,
            "m2": self.m2,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "RunningStats":
        return cls(
            count=int(raw.get("count") or 0),
            mean=float(raw.get("mean") or 0.0),
            m2=float(raw.get("m2") or 0.0),
        )


class FallbackAnomalyScorer:
    def __init__(self) -> None:
        self.feature_stats: dict[str, RunningStats] = {}

    def score(self, features: dict[str, float], learn: bool = True) -> float:
        if not features:
            return 0.0

        z_scores: list[float] = []

        for feature_name, raw_value in features.items():
            value = float(raw_value)
            stats = self.feature_stats.setdefault(feature_name, RunningStats())

            if stats.count >= 20:
                std = stats.std
                if std > 0:
                    z = abs((value - stats.mean) / std)
                else:
                    z = 0.0 if abs(value - stats.mean) < 1e-6 else 3.0
                z_scores.append(min(10.0, z))

            if learn:
                stats.update(value)

        if not z_scores:
            return 0.0

        return float(mean(z_scores))

    def dump_state(self) -> dict[str, Any]:
        return {
            "feature_stats": {name: stats.to_dict() for name, stats in self.feature_stats.items()}
        }

    def load_state(self, state: dict[str, Any]) -> None:
        self.feature_stats = {
            name: RunningStats.from_dict(raw)
            for name, raw in dict(state.get("feature_stats") or {}).items()
        }


class FallbackDriftDetector:
    def __init__(self, window_size: int = 80, threshold_sigma: float = 1.9) -> None:
        self.window = deque(maxlen=max(20, window_size))
        self.threshold_sigma = threshold_sigma

    def update(self, value: float) -> bool:
        self.window.append(float(value))

        if len(self.window) < self.window.maxlen:
            return False

        values = list(self.window)
        half = len(values) // 2
        first = values[:half]
        second = values[half:]
        if not first or not second:
            return False

        first_mean = mean(first)
        second_mean = mean(second)
        all_std = pstdev(values) if len(values) > 1 else 0.0
        if all_std == 0:
            return False

        diff = abs(second_mean - first_mean)
        threshold = self.threshold_sigma * (all_std / (half ** 0.5))
        drift = diff > threshold

        if drift:
            retained = values[half:]
            self.window.clear()
            self.window.extend(retained)

        return drift

    def dump_state(self) -> dict[str, Any]:
        return {
            "window": list(self.window),
            "window_size": self.window.maxlen,
            "threshold_sigma": self.threshold_sigma,
        }

    def load_state(self, state: dict[str, Any]) -> None:
        window_size = int(state.get("window_size") or 80)
        self.threshold_sigma = float(state.get("threshold_sigma") or 1.9)
        self.window = deque((float(v) for v in state.get("window") or []), maxlen=max(20, window_size))


class AdaptiveAnomalyScorer:
    def __init__(self, prefer_river: bool = True) -> None:
        self.backend = "fallback"
        self._fallback = FallbackAnomalyScorer()
        self._scaler = None
        self._model = None

        if prefer_river and RIVER_AVAILABLE:
            self.backend = "river"
            self._scaler = river_preprocessing.StandardScaler()
            self._model = river_anomaly.HalfSpaceTrees(seed=42, n_trees=30, height=12, window_size=250)

    def score(self, features: dict[str, float], learn: bool = True) -> float:
        if self.backend != "river" or self._scaler is None or self._model is None:
            return self._fallback.score(features, learn=learn)

        transformed = self._scaler.transform_one(features)
        raw_score = float(self._model.score_one(transformed))

        if learn:
            self._scaler.learn_one(features)
            transformed_for_learning = self._scaler.transform_one(features)
            self._model.learn_one(transformed_for_learning)

        # Normalize typical River anomaly output to a comparable range.
        return max(0.0, raw_score * 4.0)

    def dump_state(self) -> dict[str, Any]:
        if self.backend == "river" and self._scaler is not None and self._model is not None:
            return {
                "backend": "river",
                "scaler": self._scaler,
                "model": self._model,
            }

        return {
            "backend": "fallback",
            "fallback": self._fallback.dump_state(),
        }

    def load_state(self, state: dict[str, Any]) -> None:
        backend = str(state.get("backend") or "fallback")

        if backend == "river" and RIVER_AVAILABLE:
            scaler = state.get("scaler")
            model = state.get("model")
            if scaler is not None and model is not None:
                self.backend = "river"
                self._scaler = scaler
                self._model = model
                return

        self.backend = "fallback"
        self._scaler = None
        self._model = None
        self._fallback.load_state(dict(state.get("fallback") or {}))


class AdaptiveDriftDetector:
    def __init__(self, prefer_river: bool = True, window_size: int = 80) -> None:
        self.backend = "fallback"
        self._river_detector = None
        self._fallback_detector = FallbackDriftDetector(window_size=window_size)

        if prefer_river and RIVER_AVAILABLE:
            self.backend = "river"
            self._river_detector = river_drift.ADWIN()

    def update(self, value: float) -> bool:
        if self.backend != "river" or self._river_detector is None:
            return self._fallback_detector.update(value)

        self._river_detector.update(value)
        return bool(getattr(self._river_detector, "drift_detected", False))

    def dump_state(self) -> dict[str, Any]:
        if self.backend == "river" and self._river_detector is not None:
            return {
                "backend": "river",
                "river_detector": self._river_detector,
            }

        return {
            "backend": "fallback",
            "fallback": self._fallback_detector.dump_state(),
        }

    def load_state(self, state: dict[str, Any]) -> None:
        backend = str(state.get("backend") or "fallback")

        if backend == "river" and RIVER_AVAILABLE:
            detector = state.get("river_detector")
            if detector is not None:
                self.backend = "river"
                self._river_detector = detector
                return

        self.backend = "fallback"
        self._river_detector = None
        self._fallback_detector.load_state(dict(state.get("fallback") or {}))


class BehaviorEngine:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.started_at = utc_now()
        self.last_ingest_at: datetime | None = None

        self.scorer = AdaptiveAnomalyScorer(prefer_river=True)
        self.global_drift = AdaptiveDriftDetector(prefer_river=True, window_size=settings.drift_window_size)
        self.entity_drifts: dict[str, AdaptiveDriftDetector] = {}

        self.entities: dict[str, EntityMemory] = {}
        self.destination_counts: dict[str, int] = {}
        self.process_counts: dict[str, int] = {}
        self.total_samples: int = 0

        self.alerts: list[Alert] = []
        self.drift_events: list[DriftEvent] = []
        self._next_alert_id = 1
        self._next_drift_id = 1

        self.alert_dedupe: dict[str, datetime] = {}
        self.recent_scores: deque[float] = deque(maxlen=600)
        self.recent_drift_hits: deque[tuple[datetime, str, float]] = deque(maxlen=600)

        self.learning_frozen_until: datetime | None = None

    def ingest(self, samples: list[TrafficSample]) -> dict[str, Any]:
        emitted_alerts: list[Alert] = []
        emitted_drifts: list[DriftEvent] = []

        for sample in samples:
            self.total_samples += 1
            self.last_ingest_at = sample.timestamp

            entity = self._get_entity(sample)
            self.destination_counts[sample.destination] = self.destination_counts.get(sample.destination, 0) + 1
            self.process_counts[sample.process_name] = self.process_counts.get(sample.process_name, 0) + 1

            destination_frequency = self.destination_counts[sample.destination] / max(1, self.total_samples)
            process_frequency = self.process_counts[sample.process_name] / max(1, self.total_samples)
            features = entity.feature_vector(sample, destination_frequency, process_frequency)

            learn_enabled = not self._learning_is_frozen(sample.timestamp)
            anomaly_score = self.scorer.score(features, learn=learn_enabled)
            self.recent_scores.append(anomaly_score)

            entity.remember(sample, anomaly_score)
            self._update_risk(entity, sample, anomaly_score)

            self._prune_entity_memory(entity, sample)

            if self.global_drift.update(anomaly_score):
                self.recent_drift_hits.append((sample.timestamp, entity.key, anomaly_score))

            detector = self.entity_drifts.get(entity.key)
            if detector is None:
                detector = AdaptiveDriftDetector(prefer_river=True, window_size=self.settings.drift_window_size)
                self.entity_drifts[entity.key] = detector

            if detector.update(anomaly_score):
                self.recent_drift_hits.append((sample.timestamp, entity.key, anomaly_score))

            drift_event = self._evaluate_drift(sample.timestamp)
            if drift_event is not None:
                emitted_drifts.append(drift_event)

            anomaly_alert = self._maybe_emit_anomaly_alert(entity, sample, anomaly_score)
            if anomaly_alert is not None:
                emitted_alerts.append(anomaly_alert)

            low_slow_alert = self._maybe_emit_low_slow_alert(entity, sample, anomaly_score, destination_frequency)
            if low_slow_alert is not None:
                emitted_alerts.append(low_slow_alert)

        return {
            "processed": len(samples),
            "alerts": [alert.to_dict() for alert in emitted_alerts],
            "drift_events": [drift.to_dict() for drift in emitted_drifts],
            "summary": self.summary(),
        }

    def inject_dict_samples(self, raw_samples: list[dict[str, Any]]) -> dict[str, Any]:
        samples = [TrafficSample.from_dict(raw) for raw in raw_samples]
        samples.sort(key=lambda item: item.timestamp)
        return self.ingest(samples)

    def simulate_low_slow_exfiltration(
        self,
        destination: str = "198.51.100.42:443",
        process_name: str = "browser",
        hourly_bytes: int = 1024 * 1024,
        total_hours: int = 24 * 30,
    ) -> dict[str, Any]:
        now = utc_now().replace(minute=0, second=0, microsecond=0)
        start = now - timedelta(hours=max(1, total_hours))
        samples: list[TrafficSample] = []

        for index in range(total_hours):
            timestamp = start + timedelta(hours=index)
            # Add two tiny records per hour to resemble low-and-slow drip behavior.
            samples.append(
                TrafficSample(
                    timestamp=timestamp,
                    source_host="sim-host",
                    destination=destination,
                    process_name=process_name,
                    protocol="tcp",
                    bytes_out=hourly_bytes * 0.45,
                    bytes_in=hourly_bytes * 0.05,
                    connections=1,
                    metadata={"simulation": "low_slow"},
                )
            )
            samples.append(
                TrafficSample(
                    timestamp=timestamp + timedelta(minutes=25),
                    source_host="sim-host",
                    destination=destination,
                    process_name=process_name,
                    protocol="tcp",
                    bytes_out=hourly_bytes * 0.55,
                    bytes_in=hourly_bytes * 0.06,
                    connections=1,
                    metadata={"simulation": "low_slow"},
                )
            )

        return self.ingest(samples)

    def simulate_benign_shift(
        self,
        destination: str = "203.0.113.10:443",
        process_name: str = "backup-agent",
        baseline_entities: int = 20,
        samples_per_entity: int = 24,
    ) -> dict[str, Any]:
        start = utc_now().replace(minute=0, second=0, microsecond=0) - timedelta(hours=samples_per_entity)
        samples: list[TrafficSample] = []

        for entity_idx in range(baseline_entities):
            dst = f"{destination.split(':')[0]}:{443 + entity_idx % 5}"
            proc = f"{process_name}-{entity_idx % 4}"

            for hour in range(samples_per_entity):
                timestamp = start + timedelta(hours=hour)
                multiplier = 1.0 if hour < samples_per_entity // 2 else 1.8
                samples.append(
                    TrafficSample(
                        timestamp=timestamp,
                        source_host="sim-host",
                        destination=dst,
                        process_name=proc,
                        protocol="tcp",
                        bytes_out=220_000 * multiplier,
                        bytes_in=80_000 * multiplier,
                        connections=2,
                        metadata={"simulation": "benign_shift"},
                    )
                )

        return self.ingest(samples)

    def simulate_intrusion_burst(
        self,
        destination: str = "192.0.2.77:4444",
        process_name: str = "malware-loader",
        samples_count: int = 100,
    ) -> dict[str, Any]:
        start = utc_now() - timedelta(seconds=samples_count)
        samples: list[TrafficSample] = []

        for idx in range(samples_count):
            timestamp = start + timedelta(seconds=idx)
            samples.append(
                TrafficSample(
                    timestamp=timestamp,
                    source_host="sim-host",
                    destination=destination,
                    process_name=process_name,
                    protocol="tcp",
                    bytes_out=2_000_000 + (idx * 20_000),
                    bytes_in=40_000,
                    connections=1,
                    metadata={"simulation": "intrusion_burst"},
                )
            )

        return self.ingest(samples)

    def summary(self) -> dict[str, Any]:
        alerts_by_severity: dict[str, int] = {}
        alerts_by_type: dict[str, int] = {}

        for alert in self.alerts:
            alerts_by_severity[alert.severity] = alerts_by_severity.get(alert.severity, 0) + 1
            alerts_by_type[alert.alert_type] = alerts_by_type.get(alert.alert_type, 0) + 1

        drift_by_classification: dict[str, int] = {}
        for event in self.drift_events:
            drift_by_classification[event.classification] = drift_by_classification.get(event.classification, 0) + 1

        top_entities = sorted(self.entities.values(), key=lambda item: item.risk_score, reverse=True)[:10]

        low_slow_entities = sum(1 for entity in self.entities.values() if entity.low_slow_hits > 0)
        average_recent_score = float(mean(self.recent_scores)) if self.recent_scores else 0.0

        return {
            "service": self.settings.service_name,
            "model_backend": self.scorer.backend,
            "river_available": RIVER_AVAILABLE,
            "total_samples": self.total_samples,
            "entities_tracked": len(self.entities),
            "last_ingest_at": to_iso(self.last_ingest_at) if self.last_ingest_at else None,
            "learning_frozen_until": to_iso(self.learning_frozen_until) if self.learning_frozen_until else None,
            "alerts_total": len(self.alerts),
            "alerts_by_severity": alerts_by_severity,
            "alerts_by_type": alerts_by_type,
            "drift_events_total": len(self.drift_events),
            "drift_by_classification": drift_by_classification,
            "average_recent_anomaly_score": round(average_recent_score, 4),
            "low_slow_entities": low_slow_entities,
            "top_risky_entities": [
                {
                    "entity_key": entity.key,
                    "destination": entity.destination,
                    "process_name": entity.process_name,
                    "risk_score": round(entity.risk_score, 4),
                    "low_slow_hits": entity.low_slow_hits,
                    "total_out_mb": round(entity.total_out_bytes / (1024 * 1024), 3),
                    "last_seen": to_iso(entity.last_seen),
                }
                for entity in top_entities
            ],
        }

    def recent_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        return [alert.to_dict() for alert in self.alerts[:limit]]

    def recent_drift_events(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        return [event.to_dict() for event in self.drift_events[:limit]]

    def reset(self) -> None:
        self.__init__(self.settings)

    def export_state(self) -> dict[str, Any]:
        return {
            "started_at": to_iso(self.started_at),
            "last_ingest_at": to_iso(self.last_ingest_at) if self.last_ingest_at else None,
            "total_samples": self.total_samples,
            "entities": {key: entity.to_dict() for key, entity in self.entities.items()},
            "destination_counts": self.destination_counts,
            "process_counts": self.process_counts,
            "alerts": [alert.to_dict() for alert in self.alerts],
            "drift_events": [event.to_dict() for event in self.drift_events],
            "next_alert_id": self._next_alert_id,
            "next_drift_id": self._next_drift_id,
            "alert_dedupe": {key: to_iso(value) for key, value in self.alert_dedupe.items()},
            "recent_scores": list(self.recent_scores),
            "learning_frozen_until": to_iso(self.learning_frozen_until) if self.learning_frozen_until else None,
        }

    def export_model_state(self) -> dict[str, Any]:
        return {
            "scorer": self.scorer.dump_state(),
            "global_drift": self.global_drift.dump_state(),
            "entity_drifts": {key: detector.dump_state() for key, detector in self.entity_drifts.items()},
        }

    def import_state(self, payload: dict[str, Any]) -> None:
        self.started_at = from_iso(payload.get("started_at")) if payload.get("started_at") else utc_now()
        self.last_ingest_at = from_iso(payload.get("last_ingest_at")) if payload.get("last_ingest_at") else None
        self.total_samples = int(payload.get("total_samples") or 0)

        self.entities = {
            key: EntityMemory.from_dict(raw)
            for key, raw in dict(payload.get("entities") or {}).items()
        }
        self.destination_counts = {
            key: int(value)
            for key, value in dict(payload.get("destination_counts") or {}).items()
        }
        self.process_counts = {
            key: int(value)
            for key, value in dict(payload.get("process_counts") or {}).items()
        }

        self.alerts = [
            Alert(
                id=int(raw["id"]),
                timestamp=from_iso(raw["timestamp"]),
                severity=str(raw["severity"]),
                alert_type=str(raw["type"]),
                title=str(raw["title"]),
                description=str(raw["description"]),
                entity_key=str(raw.get("entity_key") or "unknown"),
                anomaly_score=float(raw.get("anomaly_score") or 0.0),
                evidence=dict(raw.get("evidence") or {}),
            )
            for raw in payload.get("alerts") or []
        ]

        self.drift_events = [
            DriftEvent(
                id=int(raw["id"]),
                timestamp=from_iso(raw["timestamp"]),
                classification=str(raw["classification"]),
                title=str(raw["title"]),
                details=str(raw["details"]),
                impacted_entities=int(raw.get("impacted_entities") or 0),
                impacted_ratio=float(raw.get("impacted_ratio") or 0.0),
                average_score=float(raw.get("average_score") or 0.0),
                evidence=dict(raw.get("evidence") or {}),
            )
            for raw in payload.get("drift_events") or []
        ]

        self._next_alert_id = int(payload.get("next_alert_id") or (len(self.alerts) + 1))
        self._next_drift_id = int(payload.get("next_drift_id") or (len(self.drift_events) + 1))

        self.alert_dedupe = {
            key: from_iso(value)
            for key, value in dict(payload.get("alert_dedupe") or {}).items()
        }

        self.recent_scores = deque((float(value) for value in payload.get("recent_scores") or []), maxlen=600)
        frozen_until = payload.get("learning_frozen_until")
        self.learning_frozen_until = from_iso(frozen_until) if frozen_until else None

        self.alerts.sort(key=lambda item: item.timestamp, reverse=True)
        self.alerts = self.alerts[: self.settings.alert_retention_limit]

        self.drift_events.sort(key=lambda item: item.timestamp, reverse=True)
        self.drift_events = self.drift_events[: self.settings.drift_retention_limit]

    def import_model_state(self, payload: dict[str, Any]) -> None:
        scorer_state = dict(payload.get("scorer") or {})
        if scorer_state:
            self.scorer.load_state(scorer_state)

        global_drift = dict(payload.get("global_drift") or {})
        if global_drift:
            self.global_drift.load_state(global_drift)

        raw_entity_drifts = dict(payload.get("entity_drifts") or {})
        restored: dict[str, AdaptiveDriftDetector] = {}
        for key, state in raw_entity_drifts.items():
            detector = AdaptiveDriftDetector(prefer_river=True, window_size=self.settings.drift_window_size)
            detector.load_state(dict(state))
            restored[key] = detector
        self.entity_drifts = restored

    def _get_entity(self, sample: TrafficSample) -> EntityMemory:
        entity_key = self._entity_key(sample)
        entity = self.entities.get(entity_key)

        if entity is None:
            entity = EntityMemory(
                key=entity_key,
                destination=sample.destination,
                process_name=sample.process_name,
                first_seen=sample.timestamp,
                last_seen=sample.timestamp,
            )
            self.entities[entity_key] = entity

        return entity

    @staticmethod
    def _entity_key(sample: TrafficSample) -> str:
        return f"{sample.destination}|{sample.process_name}|{sample.protocol}"

    def _update_risk(self, entity: EntityMemory, sample: TrafficSample, anomaly_score: float) -> None:
        throughput_component = min(4.0, sample.bytes_out / (1024.0 * 1024.0))
        anomaly_component = min(5.0, anomaly_score)
        historical_component = min(4.0, entity.anomaly_ema)

        tentative = (0.45 * anomaly_component) + (0.35 * historical_component) + (0.2 * throughput_component)
        entity.risk_score = max(0.0, min(10.0, tentative))

    def _learning_is_frozen(self, now: datetime) -> bool:
        if self.learning_frozen_until is None:
            return False

        return now <= self.learning_frozen_until

    def _prune_entity_memory(self, entity: EntityMemory, sample: TrafficSample) -> None:
        min_hour_key = int(sample.timestamp.timestamp() // 3600) - self.settings.memory_horizon_hours
        entity.prune_memory(min_hour_key)

    def _evaluate_drift(self, now: datetime) -> DriftEvent | None:
        if not self.recent_drift_hits:
            return None

        recent_window_seconds = 5 * 60
        recent_hits = [
            hit
            for hit in self.recent_drift_hits
            if (now - hit[0]).total_seconds() <= recent_window_seconds
        ]

        if not recent_hits:
            return None

        impacted_entities = {entity_key for _, entity_key, _ in recent_hits}
        impacted_count = len(impacted_entities)
        impacted_ratio = impacted_count / max(1, len(self.entities))
        avg_score = mean(score for _, _, score in recent_hits)
        high_risk_count = 0
        for entity_key in impacted_entities:
            entity = self.entities.get(entity_key)
            if entity is not None and entity.risk_score >= self.settings.anomaly_high_threshold:
                high_risk_count += 1

        is_benign = (
            impacted_ratio >= self.settings.drift_benign_ratio
            and high_risk_count == 0
            and avg_score < self.settings.anomaly_high_threshold
        )
        classification = "benign_shift" if is_benign else "malicious_intrusion"

        dedupe_key = f"drift:{classification}"
        if not self._dedupe_allows(dedupe_key, now, hold_seconds=6 * 3600):
            return None

        if classification == "malicious_intrusion":
            self.learning_frozen_until = now + timedelta(seconds=self.settings.malicious_freeze_seconds)

        event = DriftEvent(
            id=self._next_drift_id,
            timestamp=now,
            classification=classification,
            title="Behavioral drift detected" if is_benign else "Suspicious drift indicates possible intrusion",
            details=(
                "Environment-wide baseline shifted with low entity-specific risk."
                if is_benign
                else "Drift concentrated in risky entities; online learning temporarily frozen to prevent poisoning."
            ),
            impacted_entities=impacted_count,
            impacted_ratio=impacted_ratio,
            average_score=avg_score,
            evidence={
                "high_risk_entities": high_risk_count,
                "window_seconds": recent_window_seconds,
                "learning_frozen_until": to_iso(self.learning_frozen_until) if self.learning_frozen_until else None,
            },
        )
        self._next_drift_id += 1

        self.drift_events.insert(0, event)
        self.drift_events = self.drift_events[: self.settings.drift_retention_limit]

        severity = "low" if is_benign else "high"
        self._create_alert(
            timestamp=now,
            severity=severity,
            alert_type="drift_detection",
            title=event.title,
            description=event.details,
            entity_key="global",
            anomaly_score=avg_score,
            evidence={
                "classification": classification,
                "impacted_entities": impacted_count,
                "impacted_ratio": round(impacted_ratio, 4),
            },
        )

        return event

    def _maybe_emit_anomaly_alert(self, entity: EntityMemory, sample: TrafficSample, anomaly_score: float) -> Alert | None:
        if anomaly_score < self.settings.anomaly_threshold:
            return None

        severity = "high" if anomaly_score >= self.settings.anomaly_high_threshold else "medium"
        dedupe_key = f"anomaly:{entity.key}:{severity}"

        if not self._dedupe_allows(dedupe_key, sample.timestamp, hold_seconds=90 if severity == "high" else 180):
            return None

        return self._create_alert(
            timestamp=sample.timestamp,
            severity=severity,
            alert_type="behavioral_anomaly",
            title="Online anomaly score crossed threshold",
            description=(
                "Incremental model observed behavior outside the learned baseline."
                if severity == "medium"
                else "High-confidence anomaly against the learned baseline."
            ),
            entity_key=entity.key,
            anomaly_score=anomaly_score,
            evidence={
                "destination": sample.destination,
                "process_name": sample.process_name,
                "bytes_out": int(sample.bytes_out),
                "bytes_in": int(sample.bytes_in),
                "connections": sample.connections,
                "model_backend": self.scorer.backend,
            },
        )

    def _maybe_emit_low_slow_alert(
        self,
        entity: EntityMemory,
        sample: TrafficSample,
        anomaly_score: float,
        destination_frequency: float,
    ) -> Alert | None:
        current_hour = int(sample.timestamp.timestamp() // 3600)
        window_start = current_hour - self.settings.low_slow_window_hours + 1

        values = [
            value
            for hour, value in entity.hourly_out.items()
            if hour >= window_start and value > 0
        ]

        if len(values) < self.settings.low_slow_required_hours:
            return None

        trickle_values = [
            value
            for value in values
            if self.settings.low_slow_min_hourly_bytes <= value <= self.settings.low_slow_max_hourly_bytes
        ]

        if len(trickle_values) < self.settings.low_slow_required_hours:
            return None

        trickle_ratio = len(trickle_values) / max(1, len(values))
        if trickle_ratio < 0.65:
            return None

        avg_value = mean(trickle_values)
        cv = 0.0 if len(trickle_values) < 2 else pstdev(trickle_values) / max(avg_value, 1.0)
        if cv > self.settings.low_slow_cv_threshold:
            return None

        # Avoid hourly spam: one low-slow alert per entity per 6h window.
        if entity.last_low_slow_alert_hour is not None and current_hour - entity.last_low_slow_alert_hour < 24:
            return None

        severity = "high" if destination_frequency < 0.06 or anomaly_score >= self.settings.anomaly_high_threshold else "medium"
        dedupe_key = f"low-slow:{entity.key}"
        if not self._dedupe_allows(dedupe_key, sample.timestamp, hold_seconds=5 * 60):
            return None

        entity.low_slow_hits += 1
        entity.last_low_slow_alert_hour = current_hour

        return self._create_alert(
            timestamp=sample.timestamp,
            severity=severity,
            alert_type="low_and_slow_exfiltration",
            title="Sustained low-and-slow exfiltration pattern",
            description="Entity is repeatedly transferring near-constant hourly outbound data consistent with stealth exfiltration.",
            entity_key=entity.key,
            anomaly_score=max(anomaly_score, entity.anomaly_ema),
            evidence={
                "window_hours": self.settings.low_slow_window_hours,
                "matched_hours": len(trickle_values),
                "avg_hourly_bytes": int(avg_value),
                "variation_cv": round(cv, 4),
                "destination_frequency": round(destination_frequency, 4),
            },
        )

    def _dedupe_allows(self, key: str, now: datetime, hold_seconds: int) -> bool:
        last_time = self.alert_dedupe.get(key)
        if last_time is None:
            self.alert_dedupe[key] = now
            return True

        if (now - last_time).total_seconds() >= hold_seconds:
            self.alert_dedupe[key] = now
            return True

        return False

    def _create_alert(
        self,
        timestamp: datetime,
        severity: str,
        alert_type: str,
        title: str,
        description: str,
        entity_key: str,
        anomaly_score: float,
        evidence: dict[str, Any],
    ) -> Alert:
        alert = Alert(
            id=self._next_alert_id,
            timestamp=timestamp,
            severity=severity,
            alert_type=alert_type,
            title=title,
            description=description,
            entity_key=entity_key,
            anomaly_score=anomaly_score,
            evidence=evidence,
        )
        self._next_alert_id += 1

        self.alerts.insert(0, alert)
        self.alerts = self.alerts[: self.settings.alert_retention_limit]

        return alert


def serialize_datetime(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat()
