from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class Settings:
    service_name: str = os.getenv("IDS_SERVICE_NAME", "autonomous-behavior-ids")
    host: str = os.getenv("IDS_HOST", "0.0.0.0")
    port: int = int(os.getenv("IDS_PORT", "5088"))
    sample_interval_seconds: float = float(os.getenv("IDS_SAMPLE_INTERVAL", "1.0"))
    state_flush_seconds: float = float(os.getenv("IDS_STATE_FLUSH_SECONDS", "20"))
    alert_retention_limit: int = int(os.getenv("IDS_ALERT_RETENTION", "5000"))
    drift_retention_limit: int = int(os.getenv("IDS_DRIFT_RETENTION", "1000"))

    # Anomaly and drift thresholds
    anomaly_threshold: float = float(os.getenv("IDS_ANOMALY_THRESHOLD", "2.4"))
    anomaly_high_threshold: float = float(os.getenv("IDS_ANOMALY_HIGH_THRESHOLD", "3.4"))
    drift_benign_ratio: float = float(os.getenv("IDS_DRIFT_BENIGN_RATIO", "0.45"))
    drift_window_size: int = int(os.getenv("IDS_DRIFT_WINDOW_SIZE", "80"))
    malicious_freeze_seconds: float = float(os.getenv("IDS_FREEZE_SECONDS", "45"))

    # Low-and-slow exfil profile, defaults tuned around ~1 MB/hour behavior.
    low_slow_min_hourly_bytes: int = int(os.getenv("IDS_LOW_SLOW_MIN_BYTES", str(512 * 1024)))
    low_slow_max_hourly_bytes: int = int(os.getenv("IDS_LOW_SLOW_MAX_BYTES", str(2 * 1024 * 1024)))
    low_slow_required_hours: int = int(os.getenv("IDS_LOW_SLOW_REQUIRED_HOURS", "12"))
    low_slow_window_hours: int = int(os.getenv("IDS_LOW_SLOW_WINDOW_HOURS", "72"))
    low_slow_cv_threshold: float = float(os.getenv("IDS_LOW_SLOW_CV", "0.6"))

    # Persistent memory horizon
    memory_horizon_hours: int = int(os.getenv("IDS_MEMORY_HORIZON_HOURS", str(24 * 45)))

    # Enable true host collection when psutil exists.
    enable_host_collector: bool = os.getenv("IDS_ENABLE_HOST_COLLECTOR", "1") != "0"

    @property
    def root_dir(self) -> Path:
        return Path(__file__).resolve().parents[1]

    @property
    def data_dir(self) -> Path:
        custom = os.getenv("IDS_DATA_DIR")
        if custom:
            return Path(custom).expanduser().resolve()
        return self.root_dir / "data"

    @property
    def state_json_path(self) -> Path:
        return self.data_dir / "engine_state.json"

    @property
    def model_pickle_path(self) -> Path:
        return self.data_dir / "model_state.pkl"
