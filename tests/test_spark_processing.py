import importlib.util
import json
import shutil
import unittest

from threat_stream.ingestion.records import TOPICS


@unittest.skipUnless(importlib.util.find_spec("pyspark") and shutil.which("java"), "Spark and Java are required")
class SparkProcessingTests(unittest.TestCase):
    def test_normalize_and_aggregate_three_sources(self):
        from pyspark.sql import functions as F

        from threat_stream.processing.features import (
            endpoint_features,
            network_features,
        )
        from threat_stream.processing.uces import as_json, normalise, session

        spark = session()
        try:
            raw = [
                ("endpoint", {"@timestamp": "2026-12-01T09:00:01Z", "winlog": {
                    "event_id": "4688", "record_id": "100", "computer_name": "DEMO-HOST",
                    "event_data": {"NewProcessName": "demo.exe", "CommandLine": "demo.exe"}}}),
                ("network", {"timestamp": "2026-12-01T14:30:05+0530", "event_type": "tls", "flow_id": "1",
                             "src_ip": "2001:db8::a", "dest_ip": "999.2.3.4", "dest_port": 443,
                             "dns": {"queries": []}, "tls": {"sni": "web.example"}}),
                ("honeypot", {"timestamp": "2026-12-01T09:00:06Z", "eventid": "cowrie.login.failed",
                              "session": "example", "sensor": "DEMO-DECOY", "src_ip": "192.0.2.5"}),
                ("network", {"timestamp": "2026-12-01T09:00:10Z", "event_type": "stats"}),
                ("network", {"timestamp": "invalid", "event_type": "flow"}),
            ]
            from threat_stream.ingestion.macos import security_record

            raw.append(("endpoint", security_record({
                "timestamp": "2026-12-01 09:00:08.000001+0000", "process": "XProtect",
                "eventMessage": "Malware detected",
            }, "Office-Mac")))
            raw.append(("network", {"macos_network": {
                "host": "Office-Mac", "timestamp": "2026-12-01T09:00:09Z", "process": "Browser",
                "src_ip": "192.0.2.6", "src_port": 50518, "dst_ip": "203.0.113.6", "dst_port": 443,
                "protocol": "tcp", "bytes_in": 128, "bytes_out": 64,
            }}))
            raw.append(("network", {"device_network": {
                "host": "Windows-Laptop", "timestamp": "2026-12-01T09:00:10Z",
                "process": "ExampleBrowser", "src_ip": "192.0.2.7", "src_port": 50519,
                "dst_ip": "203.0.113.7", "dst_port": 443, "protocol": "tcp",
            }}))
            source = spark.createDataFrame(
                [(TOPICS[name], json.dumps(row)) for name, row in raw + raw[:1]], ["topic", "value"]
            ).withColumn("timestamp", F.current_timestamp())
            events = normalise(source).dropDuplicates(["event_id"]).cache()
            collected = [json.loads(row.value) for row in as_json(events).collect()]
            mac = next(row for row in collected if row["source"] == "endpoint" and row.get("host") == "Office-Mac")
            self.assertEqual(mac["event_type"], "macos_malware_detected")
            self.assertNotIn("eventMessage", mac["raw"])
            from threat_stream.detection.normalize import normalize_event
            from threat_stream.detection.rules import RuleEngine

            self.assertEqual(RuleEngine().evaluate(normalize_event(mac))[0]["rule_id"], "MACOS_MALWARE_DETECTED")
            connection = next(row for row in collected if row["event_type"] == "device_flow" and row["host"] == "Office-Mac")
            self.assertEqual(connection["host"], "Office-Mac")
            self.assertEqual(connection["bytes_in"], 128)
            self.assertEqual(connection["dst_port"], 443)
            windows_connection = next(row for row in collected if row.get("host") == "Windows-Laptop")
            self.assertEqual(windows_connection["event_type"], "device_flow")
            self.assertNotIn("bytes_in", windows_connection)
            rows = {row["source"]: row for row in collected if row["event_type"] != "device_flow"}
            self.assertEqual(set(rows), {"network", "endpoint", "honeypot"})
            self.assertEqual(rows["network"]["event_time"], "2026-12-01T09:00:05.000000Z")
            self.assertEqual(rows["network"]["src_ip"], "2001:db8:0:0:0:0:0:a")
            self.assertNotIn("dst_ip", rows["network"])
            self.assertEqual(rows["network"]["domain"], "web.example")
            self.assertEqual(rows["honeypot"]["outcome"], "failure")
            report = network_features(events, [443])
            self.assertEqual(report.where("entity_type = 'ip'").first().n_events, 1)
            self.assertEqual(report.where("entity = 'Office-Mac'").first().n_flow, 1)
            self.assertEqual(endpoint_features(events).where("entity = 'DEMO-HOST'").first().n_start, 1)
        finally:
            spark.stop()
