
# SentinelOps Unified Security Event Model

## 1. Purpose

The unified event model provides a consistent
data structure for security events from
different log sources.

## 2. Supported Sources

- Nginx access logs
- Linux SSH authentication logs
- Wazuh security alerts

## 3. Timestamp Policy

- timestamp represents the original event time.
- observed_at represents the collection time.
- All internal timestamps use UTC.
- Timezone-naive timestamps are rejected.

## 4. Network Fields

- src_ip: Source IP address.
- dst_ip: Destination IP address.

Both IPv4 and IPv6 are supported.

## 5. Event Classification

Severity:

- info
- low
- medium
- high
- critical

Outcome:

- success
- failure
- unknown

## 6. Original Evidence

raw_log preserves the original log entry.

The original evidence must not be discarded
during normalization.

## 7. Extensibility

The attributes field stores source-specific
fields that are not part of the common schema.

The tags field stores event classification tags.

## 8. Validation

Pydantic validates field types, IP addresses,
timestamps, enumerations and unexpected fields.

## 9. Schema Version

The initial schema version is 1.0.
Future incompatible changes should introduce
a new schema version.
