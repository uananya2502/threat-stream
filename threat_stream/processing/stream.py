"""Checkpoint Kafka ingestion after saving open windows and results in SQLite."""
import json
import time
from datetime import timedelta

import pandas as pd

from threat_stream.ingestion.records import TOPICS, utc, utc_text, validate_event
from threat_stream.scoring.windows import output_rows, score
from threat_stream.storage import connection, initialize, save_scores


class StreamState:
    def __init__(self, path, bundle, detector, lateness=90):
        self.path = path
        self.bundle = bundle
        self.detector = detector
        self.step = pd.Timedelta(bundle["window"])
        self.lateness = timedelta(seconds=lateness)
        self.context = max(timedelta(seconds=detector.window),
                           timedelta(seconds=detector.engine.window_seconds), 5 * self.step)
        initialize(path, "stream")

    def bind_checkpoint(self, checkpoint: str):
        with connection(self.path) as db:
            db.execute("INSERT OR IGNORE INTO state VALUES ('checkpoint', ?)", (checkpoint,))
            existing = db.execute("SELECT value FROM state WHERE key = 'checkpoint'").fetchone()[0]
            if existing != checkpoint:
                raise ValueError("The stream database is already paired with another Spark checkpoint")

    def ingest(self, records=(), *, force=False, idle_seconds=None) -> tuple[int, int]:
        with connection(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            state = dict(db.execute("SELECT key, value FROM state"))
            closed_before = state.get("closed_before")
            accepted = 0
            for record in records:
                event = validate_event(record)
                timestamp = event["event_time"]
                if closed_before and timestamp < closed_before:
                    continue
                accepted += db.execute(
                    "INSERT OR IGNORE INTO pending VALUES (?, ?, ?)",
                    (event["event_id"], timestamp, json.dumps(event, allow_nan=False)),
                ).rowcount
            now = time.time()
            if accepted:
                db.execute("INSERT OR REPLACE INTO state VALUES ('last_ingest', ?)", (str(now),))
            elif idle_seconds is not None and now - float(state.get("last_ingest", now)) < idle_seconds:
                return 0, 0
            elif idle_seconds is None and not force:
                return 0, 0

            latest = db.execute("SELECT MAX(event_time) FROM pending").fetchone()[0]
            if latest is None:
                return accepted, 0
            timestamp = pd.Timestamp(utc(latest))
            cutoff = timestamp.floor(self.bundle["window"]) + self.step if force or idle_seconds is not None else (
                timestamp - self.lateness
            ).floor(self.bundle["window"])
            cutoff_text = utc_text(cutoff)
            if closed_before and cutoff_text <= closed_before:
                return accepted, 0

            batch = [json.loads(row[0]) for row in db.execute(
                "SELECT payload FROM pending ORDER BY event_time, event_id"
            )]
            frame = score(batch, self.bundle, self.detector)
            if not frame.empty:
                selected = frame["window_start"] < cutoff
                if closed_before:
                    selected &= frame["window_start"] >= utc(closed_before)
                frame = frame.loc[selected]
                save_scores(db, output_rows(frame))
            db.execute("DELETE FROM pending WHERE event_time < ?", (utc_text(cutoff - self.context),))
            db.execute("INSERT OR REPLACE INTO state VALUES ('closed_before', ?)", (cutoff_text,))
            return accepted, len(frame)


def stream(broker, checkpoint, state, *, once=False, idle_seconds=120, max_offsets=2000):
    from .uces import as_json, normalise, session

    resolved = checkpoint.resolve()
    try:
        old_checkpoint = (resolved / "metadata").exists()
        if old_checkpoint:
            with connection(state.path, readonly=True) as db:
                has_pair = db.execute("SELECT 1 FROM state WHERE key = 'checkpoint'").fetchone()
            if not has_pair:
                raise ValueError("The checkpoint already exists. Use its original database or a new checkpoint.")
        state.bind_checkpoint(str(resolved))
        spark = session(kafka=True)
    except OSError as error:
        raise ValueError(f"Cannot open checkpoint {checkpoint}: {error}") from error

    def write_batch(batch, batch_id):
        rows = (json.loads(row.value) for row in batch.toLocalIterator())
        events, windows = state.ingest(rows)
        print(f"Batch {batch_id}: {events} new events, {windows} completed windows", flush=True)

    query = None
    try:
        incoming = (spark.readStream.format("kafka").option("kafka.bootstrap.servers", broker)
                    .option("subscribe", ",".join(TOPICS.values())).option("startingOffsets", "earliest")
                    .option("maxOffsetsPerTrigger", max_offsets).load())
        writer = (as_json(normalise(incoming)).writeStream.foreachBatch(write_batch)
                  .option("checkpointLocation", str(resolved)))
        if once:
            query = writer.trigger(availableNow=True).start()
            query.awaitTermination()
        else:
            query = writer.trigger(processingTime="5 seconds").start()
            while not query.awaitTermination(5):
                _, windows = state.ingest(idle_seconds=idle_seconds)
                if windows:
                    print(f"Idle flush: {windows} completed windows", flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        if query is not None and query.isActive:
            query.stop()
        spark.stop()
    if once:
        _, windows = state.ingest(force=True)
        print(f"Final flush: {windows} completed windows")
