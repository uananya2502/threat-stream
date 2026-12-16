"""Input validation for normalized JSONL and local sensor exports."""
import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path

TOPICS = {
    "endpoint": "endpoint-events",
    "network": "network-events",
    "honeypot": "cowrie-events",
}
UCES_FIELDS = (
    "event_id", "event_time", "ingest_time", "source", "host", "event_type", "outcome",
    "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "user", "process",
    "parent_process", "command_line", "domain", "signature", "severity",
    "bytes_out", "bytes_in", "packets_out", "packets_in", "raw",
)


def json_lines(path: Path):
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError as error:
                raise ValueError(f"{path}, line {number}: invalid JSON") from error
            if not isinstance(row, dict):
                raise ValueError(f"{path}, line {number}: expected a JSON object")
            yield row


def utc(value: str) -> datetime:
    timestamp = datetime.fromisoformat(value)
    if timestamp.tzinfo is None:
        raise ValueError("Timestamp must have a UTC offset")
    return timestamp.astimezone(timezone.utc)


def utc_text(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def canonical_ip(value: str) -> str:
    address = ipaddress.ip_address(value)
    if address.version == 4:
        return str(address)
    return ":".join(part.lstrip("0") or "0" for part in address.exploded.split(":"))


def validate_event(record: dict) -> dict:
    if record.get("source") not in TOPICS or not isinstance(record.get("event_type"), str) or not record["event_type"]:
        raise ValueError("Expected a UCES source and event_type")
    if not isinstance(record.get("event_time"), str):
        raise ValueError("Expected a UCES event_time")

    event = {key: record[key] for key in UCES_FIELDS if record.get(key) is not None}
    event["event_time"] = utc_text(utc(event["event_time"]))
    for key in ("src_ip", "dst_ip"):
        if key in event:
            try:
                event[key] = canonical_ip(event[key]) if isinstance(event[key], str) else None
            except ValueError:
                event[key] = None
    for key in ("src_port", "dst_port", "severity", "bytes_out", "bytes_in", "packets_out", "packets_in"):
        if key in event:
            ceiling = 65535 if key.endswith("_port") else 2**63 - 1
            try:
                number = int(event[key])
            except (ValueError, TypeError, OverflowError):
                number = -1
            event[key] = number if 0 <= number <= ceiling else None
    event_id = event.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        identity = {key: value for key, value in event.items() if key not in ("ingest_time", "event_id")}
        event["event_id"] = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    return event
