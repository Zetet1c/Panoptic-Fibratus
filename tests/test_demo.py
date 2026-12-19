import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime

from server.core import migrate
from server.demo import seed


def test_demo_is_consistent_and_restart_safe():
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        migrate(db)
        db.execute("INSERT INTO users(username,role,password) VALUES('demo','admin','!')")
        seed(db, datetime(2026, 3, 10, tzinfo=UTC))
        db.commit()
        seed(db)
        assert db.execute("SELECT count(*) FROM endpoints").fetchone()[0] == 57
        assert (
            db.execute("SELECT count(*) FROM endpoints WHERE last_seen IS NULL").fetchone()[0] == 3
        )
        assert (
            db.execute("SELECT count(*) FROM endpoints WHERE token_hash IS NOT NULL").fetchone()[0]
            == 0
        )
        assert db.execute("SELECT count(*) FROM events WHERE category='alert'").fetchone()[0] == 461
        assert not db.execute(
            """SELECT 1 FROM events e LEFT JOIN rules r ON r.name=e.name
            WHERE e.category='alert' AND r.id IS NULL"""
        ).fetchone()
        latest = db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 6").fetchall()
        network, detection, shell, file, word, explorer = latest
        assert all(json.loads(row["raw"])["synthetic"] for row in latest)
        assert len({row["endpoint_id"] for row in latest}) == 1
        assert network["pid"] == detection["pid"] == shell["pid"]
        assert shell["ppid"] == file["pid"] == word["pid"]
        assert word["ppid"] == explorer["pid"]
        assert db.execute("PRAGMA foreign_key_check").fetchone() is None
