from __future__ import annotations

import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable

from .models import TrafficSample

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover - dependency optional at runtime
    psutil = None


@dataclass(slots=True)
class HostTrafficCollector:
    enabled: bool = True
    hostname: str = field(init=False)
    _last_sent: float | None = field(init=False, default=None)
    _last_recv: float | None = field(init=False, default=None)
    _pid_cache: dict[int, str] = field(init=False, default_factory=dict)

    def __post_init__(self) -> None:
        self.hostname = socket.gethostname()

    @property
    def active(self) -> bool:
        return self.enabled and psutil is not None

    def collect(self) -> list[TrafficSample]:
        if not self.active:
            return []

        now = datetime.now(timezone.utc)
        counters = psutil.net_io_counters()
        sent = float(getattr(counters, "bytes_sent", 0.0))
        recv = float(getattr(counters, "bytes_recv", 0.0))

        if self._last_sent is None or self._last_recv is None:
            self._last_sent = sent
            self._last_recv = recv
            return []

        delta_sent = max(0.0, sent - self._last_sent)
        delta_recv = max(0.0, recv - self._last_recv)
        self._last_sent = sent
        self._last_recv = recv

        grouped = self._active_connection_groups()

        if not grouped:
            if delta_sent == 0 and delta_recv == 0:
                return []

            return [
                TrafficSample(
                    timestamp=now,
                    source_host=self.hostname,
                    destination="unknown-remote",
                    process_name="unknown-process",
                    protocol="tcp",
                    bytes_out=delta_sent,
                    bytes_in=delta_recv,
                    connections=1,
                    metadata={"collector": "psutil", "approximation": True},
                )
            ]

        total_weight = float(sum(entry["connections"] for entry in grouped.values()))
        if total_weight <= 0:
            total_weight = float(len(grouped))

        samples: list[TrafficSample] = []

        for (destination, process_name, protocol), entry in grouped.items():
            weight = float(entry["connections"]) / total_weight
            samples.append(
                TrafficSample(
                    timestamp=now,
                    source_host=self.hostname,
                    destination=destination,
                    process_name=process_name,
                    protocol=protocol,
                    bytes_out=delta_sent * weight,
                    bytes_in=delta_recv * weight,
                    connections=int(entry["connections"]),
                    metadata={"collector": "psutil", "approximation": True},
                )
            )

        return samples

    def _active_connection_groups(self) -> dict[tuple[str, str, str], dict[str, int]]:
        if psutil is None:
            return {}

        groups: dict[tuple[str, str, str], dict[str, int]] = {}

        try:
            connections = psutil.net_connections(kind="inet")
        except Exception:
            return {}

        for conn in connections:
            raddr = getattr(conn, "raddr", None)
            if not raddr:
                continue

            status = str(getattr(conn, "status", ""))
            if status.upper() == "LISTEN":
                continue

            destination = self._normalize_remote(raddr)
            if not destination:
                continue

            pid = getattr(conn, "pid", None)
            process_name = self._resolve_process_name(pid)
            protocol = self._socket_protocol(conn)

            key = (destination, process_name, protocol)
            if key not in groups:
                groups[key] = {"connections": 0}
            groups[key]["connections"] += 1

        return groups

    def _resolve_process_name(self, pid: int | None) -> str:
        if pid is None:
            return "unknown-process"

        if pid in self._pid_cache:
            return self._pid_cache[pid]

        if psutil is None:
            return "unknown-process"

        try:
            proc = psutil.Process(pid)
            name = proc.name() or f"pid-{pid}"
        except Exception:
            name = f"pid-{pid}"

        self._pid_cache[pid] = name
        if len(self._pid_cache) > 2000:
            self._pid_cache.clear()

        return name

    @staticmethod
    def _normalize_remote(raddr: object) -> str | None:
        ip = None
        port = None

        if isinstance(raddr, tuple):
            if len(raddr) >= 1:
                ip = raddr[0]
            if len(raddr) >= 2:
                port = raddr[1]
        else:
            ip = getattr(raddr, "ip", None) or getattr(raddr, "host", None)
            port = getattr(raddr, "port", None)

        if not ip:
            return None

        if port is None:
            return str(ip)
        return f"{ip}:{port}"

    @staticmethod
    def _socket_protocol(conn: object) -> str:
        sock_type = getattr(conn, "type", None)
        if sock_type == socket.SOCK_DGRAM:
            return "udp"
        return "tcp"


def ensure_samples(input_samples: Iterable[dict]) -> list[TrafficSample]:
    return [TrafficSample.from_dict(raw) for raw in input_samples]
