"""Command line entry point for local file-based detection."""
from __future__ import annotations

import argparse
from pathlib import Path

from .pipeline import DetectionPipeline


def main() -> int:
    parser = argparse.ArgumentParser(description="Run local rule and ThreatFox IOC detection on JSONL events.")
    parser.add_argument("input", help="Input JSONL file (for example Cowrie cowrie.json)")
    parser.add_argument("--output", default="alerts.jsonl", help="Output JSONL alert file")
    parser.add_argument("--config", type=Path, default=Path(__file__).with_name("config.json"))
    args = parser.parse_args()
    count = DetectionPipeline.from_config(args.config).run(args.input, args.output)
    print(f"Wrote {count} alerts to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
