
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from sentinelops.normalization.event import (
    EventOutcome,
    EventSeverity,
    SecurityEvent,
)


def make_event(**overrides):
    """Create a valid event for testing."""

    data = {
        "timestamp": datetime(
            2026, 12, 6, 10, 30, tzinfo=UTC
        ),
        "source": "nginx",
        "event_type": "http.access",
        "host": "ubuntu-server",
        "service": "nginx",
        "src_ip": "192.168.1.100",
        "action": "GET",
        "outcome": EventOutcome.UNKNOWN,
        "severity": EventSeverity.INFO,
        "raw_log": "192.168.1.100 GET /login 200",
    }

    data.update(overrides)

    return SecurityEvent(**data)


def test_event_creation():
    event = make_event()

    assert event.source == "nginx"
    assert event.event_type == "http.access"
    assert str(event.src_ip) == "192.168.1.100"


def test_event_id_is_unique():
    event1 = make_event()
    event2 = make_event()

    assert event1.event_id != event2.event_id


def test_timestamp_is_converted_to_utc():
    beijing_time = datetime(
        2026, 12, 6, 18, 30,
        tzinfo=timezone(timedelta(hours=8)),
    )

    event = make_event(timestamp=beijing_time)

    assert event.timestamp.hour == 10
    assert event.timestamp.tzinfo == UTC


def test_naive_timestamp_is_rejected():
    naive_time = datetime(2026, 12, 6, 10, 30)

    with pytest.raises(ValidationError):
        make_event(timestamp=naive_time)


def test_invalid_ip_is_rejected():
    with pytest.raises(ValidationError):
        make_event(src_ip="not-an-ip")


def test_invalid_severity_is_rejected():
    with pytest.raises(ValidationError):
        make_event(severity="extreme")


def test_unknown_field_is_rejected():
    with pytest.raises(ValidationError):
        make_event(unknown_field="unexpected")


def test_raw_log_is_required():
    with pytest.raises(ValidationError):
        make_event(raw_log="")


def test_raw_log_preserves_original_whitespace():
    """Original log evidence must remain unchanged."""
    raw_log = "  192.168.1.100 GET /login 200  \n"

    event = make_event(raw_log=raw_log)

    assert event.raw_log == raw_log


def test_source_and_event_type_are_stripped():
    """Structured identifiers should be normalized."""
    event = make_event(
        source="  nginx  ",
        event_type="  http.access  ",
    )

    assert event.source == "nginx"
    assert event.event_type == "http.access"


@pytest.mark.parametrize("field", ["source", "event_type"])
def test_whitespace_only_identifiers_are_rejected(field):
    """Required identifiers must not contain only whitespace."""
    with pytest.raises(ValidationError):
        make_event(**{field: "   "})        


def test_mutable_defaults_are_independent():
    event1 = make_event()
    event2 = make_event()

    event1.attributes["status_code"] = 404
    event1.tags.append("web")

    assert event2.attributes == {}
    assert event2.tags == []


def test_json_serialization():
    event = make_event()

    data = event.model_dump(mode="json")

    assert isinstance(data["event_id"], str)
    assert data["src_ip"] == "192.168.1.100"
    assert data["severity"] == "info"
    assert data["outcome"] == "unknown"
