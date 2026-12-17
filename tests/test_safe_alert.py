import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from flask import render_template

from threat_stream.storage import connection, initialize
from threat_stream.web.app import TEST_HOST, create_app


class SafeAlertTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.database = Path(directory) / "results.sqlite"
        self.enterContext(patch.dict("os.environ", {"THREAT_STREAM_TEST_BROKER": "kafka:29092"}))
        clock = self.enterContext(patch("threat_stream.web.app.datetime", wraps=datetime))
        clock.now.return_value = datetime(2026, 12, 17, 11, 15, 23, tzinfo=timezone.utc)
        self.publish = self.enterContext(patch("threat_stream.web.app.publish_safe_test"))
        self.app = create_app(self.database)
        self.client = self.app.test_client()
        self.headers = {"Origin": "http://localhost", "X-Threat-Stream-Test": "1"}

    def test_local_stream_queues_one_test_per_window(self):
        initialize(self.database, "stream")
        self.assertIn(b"Run safe test alert", self.client.get("/").data)
        first = self.client.post("/api/safe-test", headers=self.headers)
        second = self.client.post("/api/safe-test", headers=self.headers)
        self.assertEqual(first.status_code, 202)
        self.assertEqual(second.status_code, 202)
        expected = {"host": TEST_HOST, "window_start": "2026-12-17T11:15:00Z"}
        self.assertEqual(first.json, expected)
        self.assertEqual(second.json, expected)
        self.publish.assert_called_once_with("kafka:29092", expected["window_start"])

    def test_test_requests_must_come_from_the_local_dashboard(self):
        cross_origin = dict(self.headers, Origin="https://example.org")
        self.assertEqual(self.client.post("/api/safe-test", headers=cross_origin).status_code, 403)
        self.assertEqual(self.client.post("/api/safe-test", headers={"Origin": "http://localhost"}).status_code, 403)
        foreign_host = dict(self.headers, Origin="http://example.org")
        result = self.client.post("/api/safe-test", base_url="http://example.org", headers=foreign_host)
        self.assertEqual(result.status_code, 403)
        self.publish.assert_not_called()

    def test_demo_and_static_export_have_no_test_action(self):
        initialize(self.database, "demo")
        self.assertEqual(self.client.post("/api/safe-test", headers=self.headers).status_code, 409)
        with patch.dict("os.environ", {"THREAT_STREAM_TEST_BROKER": ""}):
            demo = create_app(self.database).test_client()
        self.assertNotIn(b"Run safe test alert", demo.get("/").data)
        self.assertEqual(demo.post("/api/safe-test", headers=self.headers).status_code, 404)
        with self.app.app_context():
            snapshot = render_template("dashboard.html", snapshot=True, safe_test_enabled=True)
        self.assertNotIn("Run safe test alert", snapshot)
        self.publish.assert_not_called()

    def test_closed_window_does_not_queue_an_unscorable_event(self):
        initialize(self.database, "stream")
        with connection(self.database) as db:
            db.execute("INSERT INTO state VALUES ('closed_before', '2026-12-17T11:16:00.000000Z')")
        result = self.client.post("/api/safe-test", headers=self.headers)
        self.assertEqual(result.status_code, 409)
        self.publish.assert_not_called()
