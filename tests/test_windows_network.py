import unittest

from threat_stream.ingestion.windows_network import connection_records


class WindowsNetworkTests(unittest.TestCase):
    def test_windows_metadata_is_tagged_and_loopback_is_filtered(self):
        rows = [
            {"local_address": "192.0.2.55", "local_port": 50001, "remote_address": "203.0.113.8",
             "remote_port": 443, "process": "ExampleBrowser"},
            {"local_address": "::ffff:127.0.0.1", "local_port": 50002, "remote_address": "::ffff:127.0.0.1",
             "remote_port": 9092, "process": "python"},
            {"local_address": "broken", "local_port": 50000, "remote_address": "::", "remote_port": 0},
        ]
        records = list(connection_records(rows, "Windows-Laptop", "2026-12-17T12:00:00Z"))
        self.assertEqual(len(records), 1)
        connection = records[0]["device_network"]
        self.assertEqual(connection["host"], "Windows-Laptop")
        self.assertEqual(connection["protocol"], "tcp")
        self.assertEqual(connection["process"], "ExampleBrowser")
        self.assertEqual((connection["dst_ip"], connection["dst_port"]), ("203.0.113.8", 443))
        self.assertNotIn("bytes_in", connection)
