"""Append-only schema upgrades. Never infer a format from a table name."""

import sqlite3
from contextlib import closing
from pathlib import Path

V1 = """
CREATE TABLE inventory(
 tenant TEXT, audience TEXT, reference TEXT, collector TEXT, snapshot BLOB,
 PRIMARY KEY(tenant,audience));
CREATE TABLE proposals(
 id TEXT PRIMARY KEY, tenant TEXT, audience TEXT, baseline BLOB, collector TEXT,
 requester TEXT, reviewer TEXT, withdrawn INTEGER DEFAULT 0);
CREATE TABLE releases(
 reference TEXT PRIMARY KEY, tenant TEXT, audience TEXT, proposal TEXT REFERENCES proposals(id),
 snapshot BLOB, receipt BLOB, previous TEXT);
CREATE TABLE heads(
 tenant TEXT, audience TEXT, current TEXT REFERENCES releases(reference),
 PRIMARY KEY(tenant,audience));
PRAGMA user_version=1;
"""
UPGRADES = {
    2: (
        "CREATE INDEX releases_by_proposal ON releases(proposal)",
        "CREATE INDEX proposal_scope ON proposals(tenant,audience,withdrawn)",
    ),
}
CURRENT = max(UPGRADES)
SCHEMA = (
    V1
    + "".join(sql + ";" for target in range(2, CURRENT + 1) for sql in UPGRADES[target])
    + f"PRAGMA user_version={CURRENT};"
)


def version(db: sqlite3.Connection) -> int:
    return int(db.execute("PRAGMA user_version").fetchone()[0])


def validate(db: sqlite3.Connection) -> None:
    if (
        db.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
        or db.execute("PRAGMA foreign_key_check").fetchone() is not None
        or db.execute("SELECT service FROM config").fetchone()[0] != "waiver-scope/v1"
    ):
        raise ValueError("incompatible database")


def upgrade(path: Path, backup: Path) -> int:
    """Use with service stopped. Lock out writers and back up via a separate reader."""
    from .service import open_db

    with closing(open_db(path)) as db:
        db.execute("BEGIN IMMEDIATE")
        validate(db)
        original = version(db)
        if original == CURRENT:
            return original
        if not 1 <= original < CURRENT:
            raise ValueError("unsupported database version")
        backup.touch(mode=0o600, exist_ok=False)
        with closing(open_db(path)) as reader, closing(open_db(backup)) as dst:
            reader.backup(dst)
            validate(dst)
            if version(dst) != original:
                raise ValueError("invalid pre-upgrade backup")
            dst.execute("PRAGMA journal_mode=DELETE")
        for target in range(original + 1, CURRENT + 1):
            for statement in UPGRADES[target]:
                db.execute(statement)
            db.execute(f"PRAGMA user_version={target}")
        db.execute("DELETE FROM pending")
        validate(db)
        db.commit()
        return version(db)
