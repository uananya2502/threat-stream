import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from threat_stream.__main__ import DEFAULT_CONFIG
from threat_stream.detection.pipeline import DetectionPipeline
from threat_stream.ingestion.macos_network import endpoint, read_sockets, socket_records
from threat_stream.ingestion.records import validate_event
from threat_stream.processing.stream import StreamState
from threat_stream.scoring.windows import output_rows, score
from threat_stream.web.app import create_app

SAMPLE = """,bytes_in,bytes_out,
Browser.123,1100,2100,
tcp4 192.0.2.1:50518<->203.0.113.10:443,1000,2000,
udp6 fe80::1%en0.5353<->ff02::fb%en0.5353,100,100,
tcp4 *:*<->*:*,,
"""


class MacNetworkTests(unittest.TestCase):
    def test_parse_ipv4_ipv6_and_count_only_new_bytes(self):
        before = read_sockets(SAMPLE.splitlines())
        after = read_sockets(SAMPLE.replace("1000,2000", "1420,2130").splitlines())
        rows = [row["macos_network"] for row in socket_records(after, before, "Office-Mac", "2026-12-16T12:00:00Z")]
        self.assertEqual(len(rows), 2)
        self.assertEqual((rows[0]["dst_ip"], rows[0]["dst_port"]), ("203.0.113.10", 443))
        self.assertEqual((rows[0]["bytes_in"], rows[0]["bytes_out"]), (420, 130))
        self.assertEqual(rows[0]["process"], "Browser")
        self.assertEqual(rows[1]["src_ip"], "fe80:0:0:0:0:0:0:1")
        self.assertIsNone(endpoint("*:*"))

    def test_known_destination_scores_against_the_device(self):
        with TemporaryDirectory() as folder:
            indicators = Path(folder) / "test-indicators.csv"
            indicators.write_text("indicator,indicator_type,confidence\n203.0.113.8:443,ip:port,95\n")
            detector = DetectionPipeline(indicators)
            event = validate_event({
                "source": "network", "host": "Office-Mac", "event_type": "device_flow",
                "event_time": "2026-12-16T12:00:10Z", "process": "Browser",
                "src_ip": "192.0.2.1", "dst_ip": "203.0.113.8", "dst_port": 443, "protocol": "tcp",
            })
            rows = list(output_rows(score([event], {"window": "60s"}, detector)))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["entity"], "Office-Mac")
            self.assertEqual(rows[0]["alert_level"], "High")
            self.assertEqual(rows[0]["anomaly_100"], 0)

    def test_dashboard_scopes_recent_network_rows_to_selected_device(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "scores.sqlite"
            detector = DetectionPipeline.from_config(DEFAULT_CONFIG)
            state = StreamState(path, {"window": "60s"}, detector)
            for label, remote in (("Mac-1", "192.0.2.8"), ("Mac-10", "192.0.2.9")):
                event = validate_event({
                    "source": "network", "host": label, "event_type": "device_flow",
                    "event_time": "2026-12-16T12:00:10Z", "process": "Browser",
                    "src_ip": "192.0.2.1", "dst_ip": remote, "dst_port": 443,
                    "protocol": "tcp", "bytes_in": 17, "bytes_out": 12,
                })
                state.ingest([event])
            state.ingest(force=True)
            response = create_app(path).test_client().get("/api/overview?host=Mac-1")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json["hosts"], ["Mac-1", "Mac-10"])
            self.assertEqual(response.json["totals"]["windows"], 1)
            self.assertEqual(response.json["series"][0]["network"], 1)
            self.assertEqual([row["remote_ip"] for row in response.json["recent_connections"]], ["192.0.2.8"])
