import unittest

from threat_stream.ingestion.macos import broker_security, security_record


class MacOSCollectionTests(unittest.TestCase):
    def test_only_selected_security_events_are_forwarded(self):
        cases = [
            ("/usr/libexec/syspolicyd", "assessment denied for /Users/example/private.dmg", "gatekeeper_block"),
            ("/usr/libexec/XProtectRemediatorExample", "Malware detected at /Users/example/sensitive", "malware_detected"),
            ("/usr/bin/sudo", "authentication failure for example", "authentication_failed"),
            ("/usr/libexec/syspolicyd", "assessment accepted", None),
            ("/usr/bin/other", "authentication failure", None),
        ]
        for path, message, category in cases:
            with self.subTest(category=category, path=path):
                record = security_record({
                    "timestamp": "2026-12-01 09:00:00.019243+0000",
                    "processImagePath": path, "eventMessage": message,
                    "processID": 12, "threadID": 20, "machTimestamp": 30,
                }, "Office-Mac")
                if category is None:
                    self.assertIsNone(record)
                else:
                    self.assertEqual(record["macos"]["host"], "Office-Mac")
                    self.assertEqual(record["macos"]["category"], category)
                    self.assertNotIn(message, str(record))
                    self.assertEqual(record["macos"]["record_id"], "12|20|30")

    def test_remote_collector_requires_certificate_validation(self):
        self.assertEqual(broker_security("localhost:9092,[::1]:9092"), {})
        with self.assertRaises(ValueError):
            broker_security("broker.example:9093")
        with self.assertRaises(ValueError):
            broker_security("broker.example:9093", "ca.pem")
        settings = broker_security("broker.example:9093", "ca.pem", "client.pem", "client.key")
        self.assertEqual(settings["security_protocol"], "SSL")
        self.assertTrue(settings["ssl_check_hostname"])
