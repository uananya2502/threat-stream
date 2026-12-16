"""SQLite results and restart state shared by scoring and the read-only dashboard."""
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

LEVELS = ("Normal", "Low", "Medium", "High", "Critical")
SCORE_FIELDS = (
    "entity", "window_start", "entity_type", "alert_level", "threat_score",
    "rule_100", "anomaly_100", "corr_100", "honeypot_100", "driver", "n_events", "n_start",
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scores (
    entity TEXT NOT NULL,
    window_start TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    alert_level TEXT NOT NULL,
    threat_score REAL NOT NULL,
    rule_100 REAL NOT NULL,
    anomaly_100 REAL NOT NULL,
    corr_100 REAL NOT NULL,
    honeypot_100 REAL NOT NULL,
    driver TEXT,
    n_events REAL,
    n_start REAL,
    PRIMARY KEY (entity, window_start)
);
CREATE INDEX IF NOT EXISTS scores_by_time ON scores (window_start);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pending (
    event_id TEXT PRIMARY KEY, event_time TEXT NOT NULL, payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS pending_by_time ON pending (event_time);
"""


@contextmanager
def connection(path: Path, readonly=False):
    location = path.resolve().as_uri() + "?mode=ro" if readonly else path
    db = sqlite3.connect(location, uri=readonly, timeout=20)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()


def initialize(path: Path, mode: str):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(descriptor)
    with connection(path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)
        db.execute("INSERT OR IGNORE INTO state VALUES ('mode', ?)", (mode,))
        current = db.execute("SELECT value FROM state WHERE key = 'mode'").fetchone()[0]
        if current != mode:
            raise ValueError(f"{path} contains {current} results. Choose a different database for {mode}.")


def save_scores(db, rows):
    columns = ", ".join(SCORE_FIELDS)
    parameters = ", ".join(f":{column}" for column in SCORE_FIELDS)
    db.executemany(
        f"INSERT OR REPLACE INTO scores ({columns}) VALUES ({parameters})",
        ({column: row.get(column) for column in SCORE_FIELDS} for row in rows),
    )


def replace_scores(path: Path, rows, mode: str):
    initialize(path, mode)
    with connection(path) as db:
        db.execute("DELETE FROM scores")
        save_scores(db, rows)
