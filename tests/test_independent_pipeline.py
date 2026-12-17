import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from threat_stream.__main__ import DEFAULT_CONFIG
from threat_stream.detection.pipeline import DetectionPipeline
from threat_stream.ingestion.baseline import generate
from threat_stream.ingestion.records import validate_event
from threat_stream.processing.stream import StreamState
from threat_stream.scoring.scenarios import build_scenarios
from threat_stream.scoring.train import train
from threat_stream.scoring.windows import output_rows, score
from threat_stream.storage import connection, replace_scores
from threat_stream.web.app import create_app


class IndependentPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = DetectionPipeline.from_config(DEFAULT_CONFIG)
        cls.baseline = generate()
        cls.bundle = train(cls.baseline, "2026-10-29", "2026-10-30")

    def test_replay_is_visible_through_api(self):
        with TemporaryDirectory() as directory:
            scenario, _ = build_scenarios()
            db = Path(directory) / "demo.sqlite"
            rows = list(output_rows(score(self.baseline + scenario, self.bundle, self.detector)))
            replace_scores(db, rows, "demo")
            replace_scores(db, rows, "demo")
            client = create_app(db).test_client()
            self.assertEqual(client.get("/healthz").status_code, 200)
            self.assertIn(b"Threat overview", client.get("/").data)
            overview = client.get("/api/overview").get_json()
            self.assertEqual(overview["totals"]["windows"], len(rows))
            self.assertGreater(overview["totals"]["alerts"], 0)
            self.assertTrue(any(row["network"] for row in overview["series"]))
            self.assertTrue(any(row["endpoint"] for row in overview["series"]))
            critical = client.get("/api/overview?level=Critical").get_json()
            self.assertGreater(critical["totals"]["windows"], 0)
            self.assertTrue(all(row["alert_level"] == "Critical" for row in critical["windows"]))
            self.assertEqual(client.get("/api/overview?from=bad-date").status_code, 400)
            self.assertEqual(client.get("/api/overview?entity=%27+OR+1%3D1").get_json()["totals"]["windows"], 0)

    def test_macos_windows_have_per_computer_evidence(self):
        timestamp = "2026-12-01T09:00:01Z"
        records = [
            {"source": "endpoint", "host": "Mac-1", "event_time": timestamp,
             "event_type": "macos_malware_detected", "process": "XProtect"},
            {"source": "endpoint", "host": "Mac-10", "event_time": timestamp,
             "event_type": "macos_gatekeeper_block", "process": "syspolicyd"},
        ]
        with TemporaryDirectory() as directory:
            db = Path(directory) / "macos.sqlite"
            rows = output_rows(score(records, self.bundle, self.detector))
            replace_scores(db, rows, "replay")
            client = create_app(db).test_client()
            filtered = client.get("/api/overview?host=Mac-1").get_json()
            self.assertEqual(filtered["hosts"], ["Mac-1", "Mac-10"])
            self.assertEqual(len(filtered["windows"]), 1)
            window = filtered["windows"][0]
            self.assertEqual(window["entity"], "Mac-1")
            self.assertEqual(window["alert_level"], "Critical")
            self.assertEqual(window["anomaly_100"], 0)
            self.assertIn("XProtect", window["driver"])

    def test_restart_and_repeated_microbatch_preserve_windows(self):
        with TemporaryDirectory() as directory:
            db = Path(directory) / "stream.sqlite"
            state = StreamState(db, self.bundle, self.detector)
            early = [event for event in self.baseline
                     if datetime.fromisoformat(event["event_time"]) < datetime(2026, 10, 27, 18, 32, tzinfo=timezone.utc)]
            later = next(event for event in self.baseline if event["event_time"] > "2026-10-27T18:34:00Z")
            count, _ = state.ingest(early + early)
            self.assertEqual(count, len(early))
            state = StreamState(db, self.bundle, self.detector)
            state.ingest([later])
            state.ingest(early + [later])
            state.ingest(force=True)
            with connection(db, readonly=True) as database:
                stored = {(r[0], r[1]): r[2] for r in database.execute(
                    "SELECT entity, window_start, threat_score FROM scores"
                )}
            expected = {
                (row["entity"], row["window_start"]): row["threat_score"]
                for row in output_rows(score(early + [later], self.bundle, self.detector))
                if row["window_start"] <= later["event_time"]
            }
            self.assertEqual(stored, expected)
            self.assertEqual(state.ingest(early + [later], force=True), (0, 0))

    def test_validation_assigns_stable_identity_and_sanitizes_network_fields(self):
        source = {"source": "network", "event_type": "flow", "event_time": "2026-10-30T09:00:00+05:30",
                  "src_ip": "2001:db8::10", "dst_ip": "999.1.2.3", "dst_port": 65536, "bytes_out": -1}
        event = validate_event(source)
        self.assertEqual(event["event_time"], "2026-10-30T03:30:00.000000Z")
        self.assertEqual(event["src_ip"], "2001:db8:0:0:0:0:0:10")
        self.assertIsNone(event["dst_ip"])
        self.assertIsNone(event["dst_port"])
        self.assertIsNone(event["bytes_out"])
        self.assertEqual(event["event_id"], validate_event(dict(reversed(list(source.items()))))["event_id"])
        with self.assertRaises(ValueError):
            validate_event(dict(source, event_time="2026-10-30T09:00:00"))
