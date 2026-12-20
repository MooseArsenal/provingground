"""
Progress for the one learner using this install, in a small SQLite file.

Nothing sensitive is kept: which stages are solved, how many attempts and
hints each took, and when. Submitted rules, manifests and policies are graded
and discarded, never stored.
"""
from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from threading import Lock

_lock = Lock()
_path: Path | None = None

FULL_POINTS = 100
HINT_COST = 20
FLOOR = 40


def configure(path: str | os.PathLike | None = None) -> Path:
    global _path
    base = Path(path or os.environ.get("PROVINGGROUND_DATA_DIR") or "data")
    base.mkdir(parents=True, exist_ok=True)
    _path = base / "provingground.db"
    with _conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS progress (
            item TEXT NOT NULL, stage TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0, hints INTEGER NOT NULL DEFAULT 0,
            solved_at REAL, PRIMARY KEY (item, stage))""")
    return _path


@contextmanager
def _conn():
    if _path is None:
        raise RuntimeError("store.configure() has not been called")
    with _lock:
        c = sqlite3.connect(_path, timeout=5)
        try:
            c.execute("PRAGMA journal_mode=WAL")
            yield c
            c.commit()
        finally:
            c.close()


def record_attempt(item: str, stage: str, passed: bool) -> None:
    with _conn() as c:
        c.execute("INSERT OR IGNORE INTO progress (item, stage) VALUES (?, ?)", (item, stage))
        c.execute("UPDATE progress SET attempts = attempts + 1 WHERE item = ? AND stage = ?",
                  (item, stage))
        if passed:
            c.execute("UPDATE progress SET solved_at = COALESCE(solved_at, ?) "
                      "WHERE item = ? AND stage = ?", (time.time(), item, stage))


def next_hint_index(item: str, stage: str, available: int) -> int | None:
    """Reserve the next hint for this stage; None when all have been shown."""
    with _conn() as c:
        c.execute("INSERT OR IGNORE INTO progress (item, stage) VALUES (?, ?)", (item, stage))
        used = c.execute("SELECT hints FROM progress WHERE item = ? AND stage = ?",
                         (item, stage)).fetchone()[0]
        if used >= available:
            return None
        c.execute("UPDATE progress SET hints = hints + 1 WHERE item = ? AND stage = ?",
                  (item, stage))
        return used


def rows() -> dict[tuple[str, str], dict]:
    with _conn() as c:
        return {(i, s): {"attempts": a, "hints": h, "solved": t is not None, "solved_at": t}
                for i, s, a, h, t in c.execute(
                    "SELECT item, stage, attempts, hints, solved_at FROM progress")}


def solved_stages(item: str) -> set[str]:
    return {s for (i, s), r in rows().items() if i == item and r["solved"]}


def hints_used(item: str, stage: str) -> int:
    return rows().get((item, stage), {}).get("hints", 0)


def points(row: dict) -> int:
    if not row.get("solved"):
        return 0
    return max(FLOOR, FULL_POINTS - HINT_COST * row.get("hints", 0))


def reset() -> None:
    with _conn() as c:
        c.execute("DELETE FROM progress")
