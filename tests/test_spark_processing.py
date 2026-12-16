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
            source = spark.createDataFrame(
                [(TOPICS[name], json.dumps(row)) for name, row in raw + raw[:1]], ["topic", "value"]
            ).withColumn("timestamp", F.current_timestamp())
            events = normalise(source).dropDuplicates(["event_id"]).cache()
            rows = {row["source"]: row for event in as_json(events).collect() if (row := json.loads(event.value))}
            self.assertEqual(set(rows), {"network", "endpoint", "honeypot"})
            self.assertEqual(rows["network"]["event_time"], "2026-12-01T09:00:05.000000Z")
            self.assertEqual(rows["network"]["src_ip"], "2001:db8:0:0:0:0:0:a")
            self.assertNotIn("dst_ip", rows["network"])
            self.assertEqual(rows["network"]["domain"], "web.example")
            self.assertEqual(rows["honeypot"]["outcome"], "failure")
            self.assertEqual(network_features(events, [443]).first().n_events, 1)
            self.assertEqual(endpoint_features(events).first().n_start, 1)
        finally:
            spark.stop()
