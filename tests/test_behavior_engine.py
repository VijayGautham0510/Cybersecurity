from __future__ import annotations

import unittest
from datetime import timedelta

from backend.config import Settings
from backend.learning import BehaviorEngine
from backend.models import TrafficSample, utc_now


class BehaviorEngineTests(unittest.TestCase):
    def make_settings(self) -> Settings:
        settings = Settings()
        settings.low_slow_required_hours = 6
        settings.low_slow_window_hours = 12
        settings.low_slow_min_hourly_bytes = 700_000
        settings.low_slow_max_hourly_bytes = 1_300_000
        settings.drift_window_size = 20
        settings.drift_benign_ratio = 0.25
        settings.anomaly_threshold = 1.6
        settings.anomaly_high_threshold = 2.4
        settings.alert_retention_limit = 500
        settings.drift_retention_limit = 500
        return settings

    def test_detects_low_slow_exfiltration(self) -> None:
        engine = BehaviorEngine(self.make_settings())

        start = utc_now().replace(minute=0, second=0, microsecond=0) - timedelta(hours=10)
        samples = []

        for hour in range(10):
            samples.append(
                TrafficSample(
                    timestamp=start + timedelta(hours=hour),
                    source_host="test-host",
                    destination="198.51.100.99:443",
                    process_name="browser",
                    protocol="tcp",
                    bytes_out=1_000_000,
                    bytes_in=45_000,
                    connections=1,
                )
            )

        result = engine.ingest(samples)
        emitted_types = {alert["type"] for alert in result["alerts"]}
        self.assertIn("low_and_slow_exfiltration", emitted_types)

    def test_classifies_benign_drift(self) -> None:
        engine = BehaviorEngine(self.make_settings())
        result = engine.simulate_benign_shift(baseline_entities=16, samples_per_entity=20)

        classifications = {event["classification"] for event in result["drift_events"]}
        self.assertIn("benign_shift", classifications)

    def test_classifies_malicious_drift_and_freezes_learning(self) -> None:
        engine = BehaviorEngine(self.make_settings())

        baseline_samples = []
        start = utc_now() - timedelta(seconds=120)
        for idx in range(70):
            baseline_samples.append(
                TrafficSample(
                    timestamp=start + timedelta(seconds=idx),
                    source_host="test-host",
                    destination="203.0.113.8:443",
                    process_name="sync-agent",
                    protocol="tcp",
                    bytes_out=120_000,
                    bytes_in=90_000,
                    connections=2,
                )
            )
        engine.ingest(baseline_samples)

        intrusion_result = engine.simulate_intrusion_burst(samples_count=120)
        classifications = {event["classification"] for event in intrusion_result["drift_events"]}

        self.assertIn("malicious_intrusion", classifications)
        self.assertIsNotNone(engine.learning_frozen_until)


if __name__ == "__main__":
    unittest.main()
