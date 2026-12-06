from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
)


class EventOutcome(StrEnum):
    """Result of an observed action"""

    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"

class EventSeverity(StrEnum):
    """Normalized event severity"""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class SecurityEvent(BaseModel):
    """Unified security event model"""

    model_config = ConfigDict(
        extra = "forbid",
        validate_assignment = True,
            )
     # Schema metadata
    schema_version: str = "1.0"

    # Event identification
    event_id: UUID = Field(default_factory=uuid4)

    # Event timestamps
    timestamp: datetime
    observed_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )

    # Event source
    source: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    host: str | None = None
    service: str | None = None

    # Network information
    src_ip: IPvAnyAddress | None = None
    dst_ip: IPvAnyAddress | None = None

    # User and action information
    username: str | None = None
    action: str | None = None

    # Event classification
    outcome: EventOutcome = EventOutcome.UNKNOWN
    severity: EventSeverity = EventSeverity.INFO

    # Original evidence
    raw_log: str = Field(min_length=1)

    # Extensible fields
    attributes: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    @field_validator("source", "event_type", mode="before")
    @classmethod
    def strip_source_and_event_type(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("timestamp", "observed_at")
    @classmethod
    def normalize_timestamp(cls, value: datetime) -> datetime:
        """Reject timezone-naive timestamps and convert to UTC."""

        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamp must include timezone information")

        return value.astimezone(UTC)

