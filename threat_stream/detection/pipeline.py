"""Local JSONL detection pipeline with individual and behavioural rules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from .alerts import validate_alert
from .correlate import correlate
from .ioc import IOCMatcher
from .normalize import normalize_event
from .rules import DEFAULT_RULES, RuleEngine


class DetectionPipeline:
    def __init__(
        self,
        ioc_csv: str | Path,
        rules: Iterable[dict] = DEFAULT_RULES,
        correlation_window_seconds: int = 300,
        correlation_min_events: int = 3,
    ):
        self.matcher = IOCMatcher(ioc_csv)
        self.engine = RuleEngine(rules)
        self.window = correlation_window_seconds
        self.min_events = correlation_min_events

    @classmethod
    def from_config(cls, path: Path) -> DetectionPipeline:
        config = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            path.parent / config["ioc_csv"],
            config.get("rules") or DEFAULT_RULES,
            config.get("correlation_window_seconds", 300),
            config.get("correlation_min_events", 3),
        )

    def evaluate(self, records: Iterable[dict]) -> list[tuple[dict, dict]]:
        events = []
        seen_ids = set()
        for record in records:
            event = normalize_event(record)
            identity = event.get("event_uid")
            if identity and identity in seen_ids:
                continue
            if identity:
                seen_ids.add(identity)
            events.append(event)

        results = {}
        for event in events:
            for candidate in self.engine.evaluate(event) + self.matcher.match(event):
                alert = validate_alert(candidate, event)
                if alert:
                    results.setdefault(alert["alert_id"], (event, alert))

        for event, candidate in (
            self.engine.evaluate_batch(events) + correlate(events, self.window, self.min_events)
        ):
            alert = validate_alert(candidate, event)
            if alert:
                results.setdefault(alert["alert_id"], (event, alert))

        return sorted(results.values(), key=lambda pair: (
            str(pair[1].get("timestamp") or ""), pair[1]["alert_id"]
        ))

    def process(self, input_path: str | Path) -> list[dict[str, Any]]:
        records = []
        with Path(input_path).open(encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Invalid JSON on line {line_number}: {exc.msg}") from exc
                if isinstance(record, dict):
                    records.append(record)
        return [alert for _, alert in self.evaluate(records)]

    def run(
        self,
        input_path: str | Path,
        output_path: str | Path,
    ) -> int:
        alerts = self.process(input_path)

        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)

        with output.open("w", encoding="utf-8") as handle:
            for alert in alerts:
                handle.write(
                    json.dumps(alert, sort_keys=True) + "\n"
                )

        return len(alerts)
