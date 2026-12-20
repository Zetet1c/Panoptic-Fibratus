"""Online SQLite backup and offline restoration for production Compose volumes."""

import os
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

DATA = Path(os.environ.get("PANOPTIC_DATA", "/data"))
DB = DATA / "panoptic.db"


def verify(db):
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise SystemExit("SQLite integrity check failed")
    if db.execute("PRAGMA foreign_key_check").fetchone():
        raise SystemExit("SQLite foreign key check failed")
    if not db.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone():
        raise SystemExit("Complete administrator setup before creating a backup")


def backup(snapshot):
    with (
        closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)) as source,
        closing(sqlite3.connect(snapshot)) as target,
    ):
        source.backup(target, pages=512)
        target.execute("PRAGMA journal_mode=DELETE")
        target.execute("DELETE FROM sessions")
        if target.execute("pragma user_version").fetchone()[0] >= 4:
            target.execute(
                """UPDATE enrollment_tokens SET revoked=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE revoked IS NULL"""
            )
        if target.execute("pragma user_version").fetchone()[0] >= 5:
            target.execute("DELETE FROM pairings")
        target.commit()
        verify(target)
    with snapshot.open("rb") as stream:
        shutil.copyfileobj(stream, sys.stdout.buffer)


def restore(snapshot):
    with snapshot.open("xb") as stream:
        shutil.copyfileobj(sys.stdin.buffer, stream)
    with closing(sqlite3.connect(snapshot)) as target:
        verify(target)
    # A hard link publishes the verified snapshot atomically and never overwrites.
    os.link(snapshot, DB)


def main():
    os.umask(0o077)
    if os.getenv("PANOPTIC_DEMO") or (DATA / "demo.db").exists():
        raise SystemExit("This tool only handles production volumes")
    if sys.argv[1:] == ["backup"] and not sys.stdout.isatty():
        operation = backup
    elif sys.argv[1:] == ["restore"] and not sys.stdin.isatty():
        if any(DATA.iterdir()):
            raise SystemExit("Restore requires an empty volume")
        operation = restore
    else:
        raise SystemExit("Redirect output for backup or input for restore. See BACKUP_RESTORE.md")
    with tempfile.TemporaryDirectory(dir=DATA) as directory:
        operation(Path(directory) / "snapshot.db")


if __name__ == "__main__":
    main()
