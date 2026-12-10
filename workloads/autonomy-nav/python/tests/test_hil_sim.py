"""Automated HIL/SITL DIL radio outage/recovery CoT simulation tests."""

from __future__ import annotations

from xml.etree import ElementTree as ET

from autonomy_nav.hil_sim import (
    DILRadioLink,
    generate_synthetic_track,
    telemetry_to_cot_xml,
)


def test_cot_xml_schema_valid() -> None:
    frame = generate_synthetic_track(1)[0]
    xml_str = telemetry_to_cot_xml(frame)
    root = ET.fromstring(xml_str)
    assert root.tag == "event"
    assert root.attrib["uid"] == "UAS-ALPHA-01"
    assert root.attrib["type"] == "a-f-A-M-F-Q"
    point = root.find("point")
    assert point is not None
    assert float(point.attrib["hae"]) == 120.0


def test_dil_outage_and_lossless_ordered_replay() -> None:
    frames = generate_synthetic_track(20)
    link = DILRadioLink(max_buffer=50)

    # Ticks 0..5: connected
    for frame in frames[:6]:
        assert link.send(frame) is True
    assert len(link.delivered) == 6
    assert link.buffered_count == 0

    # Ticks 6..13: mid-flight DIL radio blackout (8 frames buffered)
    link.set_connected(False)
    for frame in frames[6:14]:
        assert link.send(frame) is False
    assert len(link.delivered) == 6
    assert link.buffered_count == 8

    # Tick 14: radio link recovers -> lossless FIFO replay
    replayed = link.set_connected(True)
    assert replayed == 8
    assert link.buffered_count == 0
    assert len(link.delivered) == 14

    # Ticks 14..19: normal live delivery resumes
    for frame in frames[14:]:
        assert link.send(frame) is True

    assert len(link.delivered) == 20
    seqs = [seq for seq, _ in link.delivered]
    assert seqs == list(range(20))

    # Validate every replayed CoT XML payload parses cleanly
    for seq, xml_payload in link.delivered:
        root = ET.fromstring(xml_payload)
        status = root.find("./detail/status")
        assert status is not None
        assert int(status.attrib["seq"]) == seq


def test_dil_buffer_bounds_memory_under_prolonged_blackout() -> None:
    frames = generate_synthetic_track(25)
    link = DILRadioLink(max_buffer=10)
    link.set_connected(False)
    for frame in frames:
        link.send(frame)
    assert link.buffered_count == 10
    replayed = link.set_connected(True)
    assert replayed == 10
    # Oldest frames dropped; latest 10 preserved in order
    assert [seq for seq, _ in link.delivered] == list(range(15, 25))
