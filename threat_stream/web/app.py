"""Dashboard and API for scored telemetry windows and local synthetic tests."""
import json
import os
import sqlite3
from datetime import date, datetime, timezone
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit

from flask import Flask, abort, jsonify, render_template, request

from threat_stream.ingestion.records import TOPICS
from threat_stream.storage import LEVELS, connection

TEST_HOST = "SYNTHETIC-ALERT-TEST"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def publish_safe_test(broker, window_start):
    from kafka import KafkaProducer
    from kafka.errors import KafkaError

    payload = {"macos": {
        "host": TEST_HOST, "timestamp": window_start, "category": "malware_detected",
        "process": "XProtect (synthetic test)", "record_id": "dashboard-safe-test",
    }}
    try:
        producer = KafkaProducer(bootstrap_servers=broker, acks="all", enable_idempotence=True,
                                 allow_auto_create_topics=False, max_block_ms=5000,
                                 bootstrap_timeout_ms=3000)
        try:
            producer.send(TOPICS["endpoint"], json.dumps(payload).encode()).get(timeout=5)
        finally:
            producer.close(timeout=1)
    except KafkaError as error:
        raise ConnectionError("Kafka did not acknowledge the safe test event") from error


def fetch_overview(db, args):
    conditions, parameters = [], []
    for field, operator in (("from", ">="), ("to", "<=")):
        if value := args.get(field):
            try:
                value = date.fromisoformat(value).isoformat()
            except ValueError:
                abort(400, description=f"{field} must be a YYYY-MM-DD date")
            conditions.append(f"substr(window_start, 1, 10) {operator} ?")
            parameters.append(value)
    if level := args.get("level"):
        if level not in LEVELS:
            abort(400, description="Unknown alert level")
        conditions.append("alert_level = ?")
        parameters.append(level)
    if entity := args.get("entity", "").strip():
        if len(entity) > 120:
            abort(400, description="Entity filter is limited to 120 characters")
        conditions.append("instr(lower(entity), lower(?)) > 0")
        parameters.append(entity)
    if host := args.get("host"):
        if len(host) > 120:
            abort(400, description="Computer filter is limited to 120 characters")
        conditions.append("entity_type = 'host' AND entity = ?")
        parameters.append(host)
    where = " WHERE " + " AND ".join(conditions) if conditions else ""

    mode = db.execute("SELECT value FROM state WHERE key = 'mode'").fetchone()[0]
    available = db.execute("SELECT min(window_start), max(window_start) FROM scores").fetchone()
    totals = dict(db.execute(
        "SELECT count(*) AS windows, count(DISTINCT entity) AS entities, max(threat_score) AS peak, "
        "coalesce(sum(alert_level IN ('Medium', 'High', 'Critical')), 0) AS alerts, "
        "min(window_start) AS first, max(window_start) AS last FROM scores" + where, parameters
    ).fetchone())
    levels = {row["alert_level"]: row["count"] for row in db.execute(
        "SELECT alert_level, count(*) AS count FROM scores" + where + " GROUP BY alert_level", parameters
    )}
    step = 60
    if totals["first"]:
        duration = datetime.fromisoformat(totals["last"]) - datetime.fromisoformat(totals["first"])
        required_minutes = int(duration.total_seconds()) / (96 * 60)
        minutes = next((m for m in (1, 5, 15, 30, 60, 180, 360, 720, 1440) if m >= required_minutes),
                       (int(required_minutes) // 1440 + 1) * 1440)
        step = minutes * 60

    timeseries = db.execute(
        "SELECT cast(strftime('%s', window_start) AS integer) / ? * ? AS bucket, "
        "max(threat_score) AS threat, max(rule_100) AS rules, max(anomaly_100) AS anomaly, "
        "max(corr_100) AS correlation, max(honeypot_100) AS honeypot, "
        "coalesce(sum(n_events), 0) AS network, coalesce(sum(n_start), 0) AS endpoint "
        "FROM scores" + where + " GROUP BY bucket ORDER BY bucket LIMIT 2000", [step, step, *parameters]
    )
    entities = db.execute(
        "SELECT entity, max(threat_score) AS peak, "
        "sum(alert_level IN ('Medium', 'High', 'Critical')) AS alerts FROM scores"
        + where + " GROUP BY entity ORDER BY peak DESC, entity LIMIT 6", parameters
    )
    windows = db.execute(
        "SELECT entity, window_start, alert_level, threat_score, driver, rule_100, anomaly_100, "
        "corr_100, honeypot_100 FROM scores" + where
        + " ORDER BY threat_score DESC, window_start DESC, entity LIMIT 30", parameters
    )
    recent = []
    pending_hosts = set()
    if mode == "stream":
        device_events = "json_extract(payload, '$.event_type') = 'device_flow'"
        host_field = "json_extract(payload, '$.host')"
        pending_hosts = {row[0] for row in db.execute(f"SELECT DISTINCT {host_field} FROM pending WHERE {device_events}")}
        condition = f" AND {host_field} = ?" if host else ""
        recent = [dict(row) for row in db.execute(
            f"SELECT event_time, {host_field} AS host, "
            "json_extract(payload, '$.process') AS app, json_extract(payload, '$.protocol') AS protocol, "
            "json_extract(payload, '$.dst_ip') AS remote_ip, json_extract(payload, '$.dst_port') AS remote_port, "
            "json_extract(payload, '$.bytes_in') AS bytes_in, json_extract(payload, '$.bytes_out') AS bytes_out "
            f"FROM pending WHERE {device_events}{condition} ORDER BY event_time DESC, event_id DESC LIMIT 30",
            (host,) if host else (),
        )]
    scored_hosts = {row[0] for row in db.execute("SELECT DISTINCT entity FROM scores WHERE entity_type = 'host'")}
    return {
        "hosts": sorted(scored_hosts | pending_hosts), "recent_connections": recent,
        "mode": mode, "available": {"first": available[0], "last": available[1]},
        "totals": totals, "levels": {name: levels.get(name, 0) for name in LEVELS}, "bucket_seconds": step,
        "series": [dict(row) for row in timeseries], "entities": [dict(row) for row in entities],
        "windows": [dict(row) for row in windows],
    }


def create_app(database=None):
    app = Flask(__name__)
    path = Path(database or os.getenv("THREAT_STREAM_DB", ".local/demo/demo.sqlite"))
    test_broker = os.getenv("THREAT_STREAM_TEST_BROKER")
    test_lock = Lock()
    queued_window = None

    @app.get("/")
    def dashboard():
        return render_template("dashboard.html", safe_test_enabled=bool(test_broker))

    @app.get("/healthz")
    def health():
        try:
            with connection(path, readonly=True) as db:
                db.execute("SELECT 1 FROM scores LIMIT 1").fetchone()
            return {"status": "ok"}
        except sqlite3.Error:
            return {"status": "unavailable"}, 503

    @app.get("/api/overview")
    def overview():
        try:
            with connection(path, readonly=True) as db:
                db.execute("BEGIN")
                return jsonify(fetch_overview(db, request.args))
        except sqlite3.Error:
            return {"error": "Results unavailable. Start a demo, replay, or stream first."}, 503

    @app.post("/api/safe-test")
    def safe_test():
        nonlocal queued_window
        if not test_broker:
            abort(404)
        if (urlsplit(request.host_url).hostname not in LOOPBACK_HOSTS
                or request.headers.get("Origin") != request.host_url.rstrip("/")
                or request.headers.get("X-Threat-Stream-Test") != "1"):
            return {"error": "Open the local dashboard to run this test."}, 403

        with test_lock:
            minute = datetime.now(timezone.utc).replace(second=0, microsecond=0)
            window_start = minute.isoformat(timespec="seconds").replace("+00:00", "Z")
            try:
                with connection(path, readonly=True) as db:
                    state = dict(db.execute("SELECT key, value FROM state WHERE key IN ('mode', 'closed_before')"))
                    scored = db.execute("SELECT 1 FROM scores WHERE entity = ? AND window_start = ?",
                                        (TEST_HOST, window_start)).fetchone()
            except sqlite3.Error:
                return {"error": "The live stream is starting. Try again shortly."}, 503
            if state.get("mode") != "stream":
                return {"error": "Start the live stream to run a safe test."}, 409

            result = {"host": TEST_HOST, "window_start": window_start}
            if scored or queued_window == window_start:
                return result, 202
            if state.get("closed_before") and minute < datetime.fromisoformat(state["closed_before"]):
                return {"error": "Spark has closed this minute. Try again after the next UTC minute begins."}, 409

            try:
                publish_safe_test(test_broker, window_start)
            except ConnectionError:
                app.logger.warning("Kafka did not acknowledge a synthetic test event", exc_info=True)
                return {"error": "Kafka could not queue the test. Check that the local stack is running and try again."}, 503
            queued_window = window_start
            return result, 202

    @app.errorhandler(400)
    def invalid_request(error):
        return {"error": error.description}, 400

    @app.after_request
    def response_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; frame-ancestors 'none'"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    return app
