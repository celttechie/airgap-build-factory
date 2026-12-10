"""Deterministic HIL/SITL MAVLink/ROS2 -> Cursor on Target (CoT) DIL simulator."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from xml.etree import ElementTree as ET


@dataclass(frozen=True)
class TelemetryFrame:
    seq: int
    uid: str
    lat: float
    lon: float
    alt_m: float
    heading_deg: float
    battery_pct: float
    timestamp: datetime


def telemetry_to_cot_xml(frame: TelemetryFrame, stale_seconds: int = 60) -> str:
    """Translate a UAS MAVLink/ROS2 telemetry frame into a Cursor on Target (CoT) XML event."""
    time_iso = frame.timestamp.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale_iso = (frame.timestamp + timedelta(seconds=stale_seconds)).astimezone(UTC).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    event = ET.Element(
        "event",
        {
            "version": "2.0",
            "uid": frame.uid,
            "type": "a-f-A-M-F-Q",  # Friendly Fixed-Wing / UAS
            "how": "m-g",
            "time": time_iso,
            "start": time_iso,
            "stale": stale_iso,
        },
    )
    ET.SubElement(
        event,
        "point",
        {
            "lat": f"{frame.lat:.6f}",
            "lon": f"{frame.lon:.6f}",
            "hae": f"{frame.alt_m:.1f}",
            "ce": "5.0",
            "le": "5.0",
        },
    )
    detail = ET.SubElement(event, "detail")
    ET.SubElement(
        detail,
        "track",
        {"course": f"{frame.heading_deg:.1f}", "speed": "25.0"},
    )
    ET.SubElement(
        detail,
        "status",
        {"battery": f"{frame.battery_pct:.1f}", "seq": str(frame.seq)},
    )
    return ET.tostring(event, encoding="unicode")


class DILRadioLink:
    """Simulated Disconnected, Intermittent, Limited (DIL) tactical link with store-and-forward."""

    def __init__(self, max_buffer: int = 100) -> None:
        self._connected = True
        self._buffer: deque[tuple[int, str]] = deque(maxlen=max_buffer)
        self.delivered: list[tuple[int, str]] = []

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def buffered_count(self) -> int:
        return len(self._buffer)

    def set_connected(self, state: bool) -> int:
        """Toggle radio connectivity; returns number of buffered CoT frames replayed on reconnect."""
        was_connected = self._connected
        self._connected = state
        replayed = 0
        if not was_connected and state:
            while self._buffer:
                self.delivered.append(self._buffer.popleft())
                replayed += 1
        return replayed

    def send(self, frame: TelemetryFrame) -> bool:
        """Send frame immediately if connected, otherwise store-and-forward in FIFO buffer."""
        cot_xml = telemetry_to_cot_xml(frame)
        if self._connected:
            self.delivered.append((frame.seq, cot_xml))
            return True
        self._buffer.append((frame.seq, cot_xml))
        return False


def generate_synthetic_track(num_ticks: int = 20, uid: str = "UAS-ALPHA-01") -> list[TelemetryFrame]:
    """Generate a deterministic synthetic UAS telemetry track for offline HIL/SITL regression tests."""
    base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    frames: list[TelemetryFrame] = []
    for i in range(num_ticks):
        frames.append(
            TelemetryFrame(
                seq=i,
                uid=uid,
                lat=32.7157 + i * 0.001,
                lon=-117.1611 + i * 0.001,
                alt_m=120.0 + i * 2.5,
                heading_deg=45.0,
                battery_pct=max(10.0, 100.0 - i * 1.5),
                timestamp=base_time + timedelta(seconds=i),
            )
        )
    return frames


def run_hil_smoke_suite() -> int:
    """Execute the deterministic 20-tick MAVLink->CoT DIL outage/recovery smoke suite.

    Returns the number of validated CoT frames delivered.
    """
    frames = generate_synthetic_track(20)
    link = DILRadioLink(max_buffer=50)
    for frame in frames[:6]:
        if not link.send(frame):
            raise AssertionError("Expected live delivery before DIL outage")
    link.set_connected(False)
    for frame in frames[6:14]:
        if link.send(frame):
            raise AssertionError("Expected buffering during DIL outage")
    if link.set_connected(True) != 8:
        raise AssertionError("Expected 8 buffered CoT frames replayed on reconnect")
    for frame in frames[14:]:
        if not link.send(frame):
            raise AssertionError("Expected live delivery after DIL recovery")
    if [seq for seq, _ in link.delivered] != list(range(20)):
        raise AssertionError("Out-of-order or missing CoT sequence numbers")
    for _, payload in link.delivered:
        if ET.fromstring(payload).tag != "event":
            raise AssertionError("Invalid CoT XML payload")
    return len(link.delivered)
