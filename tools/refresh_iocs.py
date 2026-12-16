"""Download recent ThreatFox indicators with the operator's own Auth-Key."""
import argparse
import csv
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.error import URLError
from urllib.request import Request, urlopen

COLUMNS = (
    "threatfox_id", "indicator", "indicator_type", "source", "threat_type", "threat_description",
    "confidence", "first_seen", "last_seen", "malware", "reference", "tags", "fetched_at_utc",
)


def refresh(destination: Path, key: str, days: int) -> int:
    request = Request(
        "https://threatfox-api.abuse.ch/api/v1/",
        data=json.dumps({"query": "get_iocs", "days": days}).encode(),
        headers={"Auth-Key": key, "Content-Type": "application/json"},
    )
    with urlopen(request, timeout=30) as response:
        body = json.load(response)
    if body.get("query_status") != "ok" or not isinstance(body.get("data"), list):
        raise ValueError("ThreatFox did not return a valid indicator list")

    timestamp = datetime.now(timezone.utc).isoformat()
    rows = {}
    for item in body["data"]:
        indicator, kind = item.get("ioc"), item.get("ioc_type")
        if indicator and kind:
            rows.setdefault((indicator, kind), (
                item.get("id"), indicator, kind, "ThreatFox", item.get("threat_type"),
                item.get("threat_type_desc"), item.get("confidence_level"), item.get("first_seen"),
                item.get("last_seen"), item.get("malware"), item.get("reference"),
                ",".join(item.get("tags") or ()), timestamp,
            ))
    if not rows:
        raise ValueError("ThreatFox returned an empty list")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile("w", dir=destination.parent, newline="", encoding="utf-8", delete=False) as handle:
        temporary = Path(handle.name)
        try:
            writer = csv.writer(handle)
            writer.writerow(COLUMNS)
            writer.writerows(rows.values())
            handle.flush()
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
    return len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path(".local/threatfox.csv"))
    parser.add_argument("--days", type=int, choices=range(1, 8), default=1, metavar="1-7")
    args = parser.parse_args()
    key = os.getenv("THREATFOX_AUTH_KEY")
    if not key:
        parser.error("Set THREATFOX_AUTH_KEY")
    try:
        count = refresh(args.output, key, args.days)
    except (URLError, OSError, ValueError) as error:
        parser.exit(1, f"ThreatFox refresh failed ({type(error).__name__})\n")
    print(f"Saved {count:,} indicators to {args.output}")


if __name__ == "__main__":
    main()
