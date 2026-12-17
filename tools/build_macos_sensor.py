"""Package the opt-in macOS collectors independently of Spark and the dashboard."""
import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
SENSOR_PATHS = (
    "threat_stream/__init__.py",
    "threat_stream/ingestion/__init__.py",
    "threat_stream/ingestion/records.py",
    "threat_stream/ingestion/macos.py",
    "threat_stream/ingestion/macos_network.py",
    "threat_stream/ingestion/macos_agent.py",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path(".local/threat-stream-macos-sensor.zip"))
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(args.output, "w", ZIP_DEFLATED) as package:
        prefix = "threat-stream-macos-sensor/"
        for path in SENSOR_PATHS:
            package.write(ROOT / path, prefix + path)
        package.write(ROOT / "deploy/macos-sensor/README.md", prefix + "README.md")
        package.write(ROOT / "requirements-sensor.txt", prefix + "requirements.txt")
    print(args.output)


if __name__ == "__main__":
    main()
