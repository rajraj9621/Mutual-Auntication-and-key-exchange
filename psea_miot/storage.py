from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .crypto_utils import b64d, b64e, random_bytes


def utc_now_sql() -> str:
    return "datetime('now')"


def _ensure_column(conn: sqlite3.Connection, table: str, column_sql: str) -> None:
    column = column_sql.split()[0]
    columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in columns:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column_sql}")


@contextmanager
def connect(db_path: str | Path) -> Iterator[sqlite3.Connection]:
    path = Path(db_path)
    if path.parent != Path("."):
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_gateway_db(db_path: str | Path) -> None:
    with connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS gateway_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sensors (
                sid TEXT PRIMARY KEY,
                challenge_b64 TEXT NOT NULL,
                puf_profile_json TEXT NOT NULL,
                ki_b64 TEXT NOT NULL,
                enrolled_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS users (
                uid TEXT PRIMARY KEY,
                x1_b64 TEXT NOT NULL,
                registered_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entity TEXT NOT NULL,
                event_type TEXT NOT NULL,
                data_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS gateway_make_sessions (
                session_id TEXT PRIMARY KEY,
                uid TEXT NOT NULL,
                sid TEXT NOT NULL,
                skug_x_b64 TEXT NOT NULL,
                ki_b64 TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            """
        )


def init_iot_db(db_path: str | Path) -> None:
    with connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS device_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS deployment (
                sid TEXT PRIMARY KEY,
                challenge_b64 TEXT NOT NULL,
                ks_b64 TEXT NOT NULL,
                enrolled_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS iot_make_sessions (
                session_id TEXT PRIMARY KEY,
                sid TEXT NOT NULL,
                ki_b64 TEXT NOT NULL,
                skusn_b64 TEXT,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            """
        )
        _ensure_column(conn, "deployment", "puf_profile_json TEXT")


def init_client_db(db_path: str | Path) -> None:
    with connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS smart_cards (
                uid TEXT PRIMARY KEY,
                tau_b64 TEXT NOT NULL,
                x2_b64 TEXT NOT NULL,
                lv_b64 TEXT NOT NULL,
                sensor_ids_json TEXT NOT NULL,
                public_params_json TEXT NOT NULL,
                registered_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS client_make_sessions (
                session_id TEXT PRIMARY KEY,
                uid TEXT NOT NULL,
                sid TEXT NOT NULL,
                skug_x_b64 TEXT NOT NULL,
                skusn_b64 TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            """
        )


def set_config(db_path: str | Path, key: str, value: str) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO gateway_config(key, value) VALUES(?, ?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value
            """,
            (key, value),
        )


def get_config(db_path: str | Path, key: str) -> str | None:
    with connect(db_path) as conn:
        row = conn.execute("SELECT value FROM gateway_config WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row["value"])


def get_required_config(db_path: str | Path, key: str) -> str:
    value = get_config(db_path, key)
    if value is None:
        raise RuntimeError(f"Gateway is not initialized; missing config key {key!r}")
    return value


def set_state(db_path: str | Path, key: str, value: str) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO device_state(key, value) VALUES(?, ?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value
            """,
            (key, value),
        )


def get_state(db_path: str | Path, key: str) -> str | None:
    with connect(db_path) as conn:
        row = conn.execute("SELECT value FROM device_state WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row["value"])


def ensure_device_secret(db_path: str | Path) -> bytes:
    init_iot_db(db_path)
    existing = get_state(db_path, "device_secret_b64")
    if existing:
        return b64d(existing)
    secret = random_bytes(32)
    set_state(db_path, "device_secret_b64", b64e(secret))
    return secret


def save_sensor(
    db_path: str | Path,
    sid: str,
    challenge_b64: str,
    puf_profile_json: str,
    ki_b64: str,
) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO sensors(sid, challenge_b64, puf_profile_json, ki_b64)
            VALUES(?, ?, ?, ?)
            ON CONFLICT(sid) DO UPDATE SET
                challenge_b64=excluded.challenge_b64,
                puf_profile_json=excluded.puf_profile_json,
                ki_b64=excluded.ki_b64,
                enrolled_at=datetime('now')
            """,
            (sid, challenge_b64, puf_profile_json, ki_b64),
        )


def get_sensor(db_path: str | Path, sid: str) -> dict[str, Any] | None:
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM sensors WHERE sid = ?", (sid,)).fetchone()
        return None if row is None else dict(row)


def list_sensor_ids(db_path: str | Path) -> list[str]:
    with connect(db_path) as conn:
        rows = conn.execute("SELECT sid FROM sensors ORDER BY sid").fetchall()
        return [str(row["sid"]) for row in rows]


def save_user_x1(db_path: str | Path, uid: str, x1_b64: str) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO users(uid, x1_b64) VALUES(?, ?)
            ON CONFLICT(uid) DO UPDATE SET
                x1_b64=excluded.x1_b64,
                registered_at=datetime('now')
            """,
            (uid, x1_b64),
        )


def get_user(db_path: str | Path, uid: str) -> dict[str, Any] | None:
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE uid = ?", (uid,)).fetchone()
        return None if row is None else dict(row)


def list_users(db_path: str | Path) -> list[str]:
    with connect(db_path) as conn:
        rows = conn.execute("SELECT uid FROM users ORDER BY uid").fetchall()
        return [str(row["uid"]) for row in rows]


def save_iot_deployment(
    db_path: str | Path,
    sid: str,
    challenge_b64: str,
    ks_b64: str,
    puf_profile_json: str | None = None,
) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO deployment(sid, challenge_b64, ks_b64, puf_profile_json)
            VALUES(?, ?, ?, ?)
            ON CONFLICT(sid) DO UPDATE SET
                challenge_b64=excluded.challenge_b64,
                ks_b64=excluded.ks_b64,
                puf_profile_json=excluded.puf_profile_json,
                enrolled_at=datetime('now')
            """,
            (sid, challenge_b64, ks_b64, puf_profile_json),
        )


def get_iot_deployment(db_path: str | Path, sid: str) -> dict[str, Any] | None:
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM deployment WHERE sid = ?", (sid,)).fetchone()
        return None if row is None else dict(row)


def save_smart_card(
    db_path: str | Path,
    uid: str,
    tau_b64: str,
    x2_b64: str,
    lv_b64: str,
    sensor_ids: list[str],
    public_params: dict[str, Any],
) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO smart_cards(
                uid, tau_b64, x2_b64, lv_b64, sensor_ids_json, public_params_json
            )
            VALUES(?, ?, ?, ?, ?, ?)
            ON CONFLICT(uid) DO UPDATE SET
                tau_b64=excluded.tau_b64,
                x2_b64=excluded.x2_b64,
                lv_b64=excluded.lv_b64,
                sensor_ids_json=excluded.sensor_ids_json,
                public_params_json=excluded.public_params_json,
                registered_at=datetime('now')
            """,
            (
                uid,
                tau_b64,
                x2_b64,
                lv_b64,
                json.dumps(sensor_ids, sort_keys=True),
                json.dumps(public_params, sort_keys=True),
            ),
        )


def get_smart_card(db_path: str | Path, uid: str) -> dict[str, Any] | None:
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM smart_cards WHERE uid = ?", (uid,)).fetchone()
        return None if row is None else dict(row)


def save_gateway_make_session(
    db_path: str | Path,
    session_id: str,
    uid: str,
    sid: str,
    skug_x_b64: str,
    ki_b64: str,
    status: str,
) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO gateway_make_sessions(session_id, uid, sid, skug_x_b64, ki_b64, status)
            VALUES(?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                uid=excluded.uid,
                sid=excluded.sid,
                skug_x_b64=excluded.skug_x_b64,
                ki_b64=excluded.ki_b64,
                status=excluded.status
            """,
            (session_id, uid, sid, skug_x_b64, ki_b64, status),
        )


def save_iot_make_session(
    db_path: str | Path,
    session_id: str,
    sid: str,
    ki_b64: str,
    skusn_b64: str | None,
    status: str,
) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO iot_make_sessions(session_id, sid, ki_b64, skusn_b64, status)
            VALUES(?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                sid=excluded.sid,
                ki_b64=excluded.ki_b64,
                skusn_b64=excluded.skusn_b64,
                status=excluded.status
            """,
            (session_id, sid, ki_b64, skusn_b64, status),
        )


def save_client_make_session(
    db_path: str | Path,
    session_id: str,
    uid: str,
    sid: str,
    skug_x_b64: str,
    skusn_b64: str,
    status: str,
) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO client_make_sessions(session_id, uid, sid, skug_x_b64, skusn_b64, status)
            VALUES(?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                uid=excluded.uid,
                sid=excluded.sid,
                skug_x_b64=excluded.skug_x_b64,
                skusn_b64=excluded.skusn_b64,
                status=excluded.status
            """,
            (session_id, uid, sid, skug_x_b64, skusn_b64, status),
        )


def audit(db_path: str | Path, entity: str, event_type: str, data: dict[str, Any]) -> None:
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO audit_events(entity, event_type, data_json) VALUES(?, ?, ?)",
            (entity, event_type, json.dumps(data, sort_keys=True)),
        )
