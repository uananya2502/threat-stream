"""Score validated UCES records using the shared detection and anomaly models."""
import json
from math import isfinite

import pandas as pd

from threat_stream.detection.pipeline import DetectionPipeline

from . import model

SEVERITY_SCORE = {"info": 10, "low": 30, "medium": 60, "high": 85, "critical": 100}


def score(records: list[dict], bundle: dict, detector: DetectionPipeline):
    window = bundle["window"]
    observations = []
    for event, alert in detector.evaluate(records):
        use_host = event["source"] == "endpoint" or event["event_type"] == "device_flow"
        entity = event["host"] if use_host else event["source_ip"]
        if entity and alert["timestamp"]:
            signal = "corr_100" if alert["alert_type"] == "correlation" else "rule_100"
            device_reason = alert["description"] if (alert["rule_id"].startswith("MACOS_")
                                                     or event["event_type"] == "device_flow") else None
            observations.append((entity, alert["timestamp"], signal, SEVERITY_SCORE[alert["severity"]], device_reason))

    signals = pd.DataFrame(observations, columns=["entity", "window_start", "signal", "score", "device_reason"])
    signals["window_start"] = pd.to_datetime(
        signals["window_start"], utc=True, errors="coerce", format="ISO8601"
    ).dt.floor(window)
    scores = {}
    for name in ("rule_100", "corr_100"):
        selected = signals.loc[signals["signal"] == name].dropna(subset=["window_start"])
        if not selected.empty:
            scores[name] = selected.groupby(["entity", "window_start"], as_index=False)["score"].max().rename(
                columns={"score": name}
            )

    result = model.score_events(
        model.events_from_records(records), bundle, rule=scores.get("rule_100"),
        corr=scores.get("corr_100"), window=window,
    )

    reasons = signals.dropna(subset=["device_reason", "window_start"])
    if reasons.empty:
        return result
    keys = ["entity", "window_start"]
    reasons = reasons.sort_values("score", ascending=False, kind="stable").drop_duplicates(keys)
    result = result.merge(reasons[keys + ["device_reason"]], on=keys, how="left")
    result["driver"] = result["device_reason"].combine_first(result["driver"])
    return result.drop(columns=["device_reason"])


def output_rows(frame):
    if frame.empty:
        return
    for row in frame.to_dict(orient="records"):
        row["window_start"] = row["window_start"].strftime("%Y-%m-%dT%H:%M:%SZ")
        yield {key: None if isinstance(value, float) and not isfinite(value) else value
               for key, value in row.items()}


def write_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, allow_nan=False) + "\n")
