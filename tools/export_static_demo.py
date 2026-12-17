"""Build a public-safe static dashboard exclusively from generated synthetic telemetry."""
import argparse
import json
from pathlib import Path
from shutil import copyfile

from flask import render_template

from threat_stream.__main__ import DEFAULT_CONFIG, validated
from threat_stream.detection.pipeline import DetectionPipeline
from threat_stream.ingestion.baseline import generate
from threat_stream.scoring.scenarios import build_scenarios
from threat_stream.scoring.train import train
from threat_stream.scoring.windows import output_rows, score
from threat_stream.storage import SCORE_FIELDS
from threat_stream.web.app import create_app

ASSETS = Path(__file__).resolve().parents[1] / "threat_stream/web/static"


def export(output):
    baseline = validated(generate())
    bundle = train(baseline, "2026-10-29", "2026-10-30")
    scenarios, _ = build_scenarios()
    detector = DetectionPipeline.from_config(DEFAULT_CONFIG)
    scored = score(validated(baseline + scenarios), bundle, detector)
    rows = [{key: row.get(key) for key in SCORE_FIELDS} for row in output_rows(scored)]

    static = output / "static"
    static.mkdir(parents=True, exist_ok=True)
    for name in ("dashboard.css", "dashboard.js", "demo-overview.mjs"):
        copyfile(ASSETS / name, static / name)
    (static / "scored-windows.json").write_text(
        json.dumps(rows, separators=(",", ":"), allow_nan=False), encoding="utf-8"
    )
    with create_app().app_context():
        page = render_template("dashboard.html", snapshot=True)
    (output / "index.html").write_text(page, encoding="utf-8")
    (output / ".nojekyll").touch()
    print(f"Exported {len(rows):,} synthetic windows to {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path(".local/public-demo"))
    export(parser.parse_args().output)


if __name__ == "__main__":
    main()
