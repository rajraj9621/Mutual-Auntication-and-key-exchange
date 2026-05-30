from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from .crypto_utils import b64d
from .gateway import public_params
from .storage import init_client_db, init_gateway_db, init_iot_db


def fingerprint_b64(value: str | None) -> str:
    if not value:
        return "-"
    try:
        data = b64d(value)
    except Exception:
        data = value.encode("utf-8")
    return hashlib.sha256(data).hexdigest()[:16]


def public_key_fingerprint(public_key_pem: str) -> str:
    return hashlib.sha256(public_key_pem.encode("utf-8")).hexdigest()[:16]


def connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def print_key(label: str, key_b64: str | None, show_secrets: bool) -> None:
    if show_secrets and key_b64:
        print(f"{label}: {key_b64}")
    else:
        print(f"{label} fingerprint: {fingerprint_b64(key_b64)}")


def rows(conn: sqlite3.Connection, query: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
    return list(conn.execute(query, params).fetchall())


def cmd_gateway(args: argparse.Namespace) -> None:
    init_gateway_db(args.db)
    conn = connect(args.db)
    params = public_params(args.db)
    print("Gateway public parameters")
    print(f"curve: {params['curve']}")
    print(f"hash: {params['hash']}")
    print(f"symmetric_encryption: {params['symmetric_encryption']}")
    print(f"public_key_fingerprint: {public_key_fingerprint(params['public_key_pem'])}")
    if args.show_public_key:
        print(params["public_key_pem"])

    print("\nGateway sensors")
    for row in rows(conn, "SELECT sid, ki_b64 FROM sensors ORDER BY sid"):
        print(f"sid: {row['sid']}")
        print_key("  K_i", row["ki_b64"], args.show_secrets)

    print("\nGateway MAKE sessions")
    query = "SELECT session_id, uid, sid, skug_x_b64, ki_b64, status FROM gateway_make_sessions ORDER BY created_at DESC"
    for row in rows(conn, query):
        print(f"session_id: {row['session_id']}")
        print(f"  uid: {row['uid']}")
        print(f"  sid: {row['sid']}")
        print(f"  status: {row['status']}")
        print_key("  SKug_x", row["skug_x_b64"], args.show_secrets)
        print_key("  K_i", row["ki_b64"], args.show_secrets)


def cmd_client(args: argparse.Namespace) -> None:
    init_client_db(args.db)
    conn = connect(args.db)
    print("Client smart cards")
    for row in rows(conn, "SELECT uid, sensor_ids_json, public_params_json FROM smart_cards ORDER BY uid"):
        params = json.loads(row["public_params_json"])
        print(f"uid: {row['uid']}")
        print(f"  sensors: {', '.join(json.loads(row['sensor_ids_json']))}")
        print(f"  curve: {params.get('curve')}")
        print(f"  public_key_fingerprint: {public_key_fingerprint(params.get('public_key_pem', ''))}")
        if args.show_public_key:
            print(params.get("public_key_pem", ""))

    print("\nClient MAKE sessions")
    query = "SELECT session_id, uid, sid, skug_x_b64, skusn_b64, status FROM client_make_sessions ORDER BY created_at DESC"
    for row in rows(conn, query):
        print(f"session_id: {row['session_id']}")
        print(f"  uid: {row['uid']}")
        print(f"  sid: {row['sid']}")
        print(f"  status: {row['status']}")
        print_key("  SKug_x", row["skug_x_b64"], args.show_secrets)
        print_key("  SKusn", row["skusn_b64"], args.show_secrets)


def cmd_iot(args: argparse.Namespace) -> None:
    init_iot_db(args.db)
    conn = connect(args.db)
    print("IoT deployments")
    for row in rows(conn, "SELECT sid, ks_b64, puf_profile_json FROM deployment ORDER BY sid"):
        print(f"sid: {row['sid']}")
        print_key("  K_s", row["ks_b64"], args.show_secrets)
        print(f"  has_puf_profile: {bool(row['puf_profile_json'])}")

    print("\nIoT MAKE sessions")
    query = "SELECT session_id, sid, ki_b64, skusn_b64, status FROM iot_make_sessions ORDER BY created_at DESC"
    for row in rows(conn, query):
        print(f"session_id: {row['session_id']}")
        print(f"  sid: {row['sid']}")
        print(f"  status: {row['status']}")
        print_key("  K_i", row["ki_b64"], args.show_secrets)
        print_key("  SKusn", row["skusn_b64"], args.show_secrets)


def cmd_compare(args: argparse.Namespace) -> None:
    gateway = connect(args.gateway_db)
    client = connect(args.client_db)
    iot = connect(args.iot_db)

    gw_sessions = rows(
        gateway,
        "SELECT session_id, skug_x_b64, ki_b64 FROM gateway_make_sessions ORDER BY created_at DESC",
    )
    cl_sessions = rows(
        client,
        "SELECT session_id, skug_x_b64, skusn_b64 FROM client_make_sessions ORDER BY created_at DESC",
    )
    iot_sessions = rows(
        iot,
        "SELECT session_id, ki_b64, skusn_b64 FROM iot_make_sessions ORDER BY created_at DESC",
    )
    session_id = args.session_id or (cl_sessions[0]["session_id"] if cl_sessions else None)
    if not session_id:
        raise RuntimeError("No client MAKE sessions found")

    gw = next((row for row in gw_sessions if row["session_id"] == session_id), None)
    cl = next((row for row in cl_sessions if row["session_id"] == session_id), None)
    it = next((row for row in iot_sessions if row["session_id"] == session_id), None)

    print(f"session_id: {session_id}")
    print(f"SKug_x gateway == client: {bool(gw and cl and gw['skug_x_b64'] == cl['skug_x_b64'])}")
    print(f"K_i gateway == iot: {bool(gw and it and gw['ki_b64'] == it['ki_b64'])}")
    print(f"SKusn client == iot: {bool(cl and it and cl['skusn_b64'] == it['skusn_b64'])}")
    if gw:
        print_key("gateway SKug_x", gw["skug_x_b64"], False)
        print_key("gateway K_i", gw["ki_b64"], False)
    if cl:
        print_key("client SKug_x", cl["skug_x_b64"], False)
        print_key("client SKusn", cl["skusn_b64"], False)
    if it:
        print_key("iot K_i", it["ki_b64"], False)
        print_key("iot SKusn", it["skusn_b64"], False)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inspect PSEA-MIoT SQLite databases")
    sub = parser.add_subparsers(dest="command", required=True)

    gateway = sub.add_parser("gateway", help="Inspect gateway database")
    gateway.add_argument("--db", default="data/gateway.db")
    gateway.add_argument("--show-secrets", action="store_true")
    gateway.add_argument("--show-public-key", action="store_true")
    gateway.set_defaults(func=cmd_gateway)

    client = sub.add_parser("client", help="Inspect client database")
    client.add_argument("--db", default="data/client.db")
    client.add_argument("--show-secrets", action="store_true")
    client.add_argument("--show-public-key", action="store_true")
    client.set_defaults(func=cmd_client)

    iot = sub.add_parser("iot", help="Inspect IoT database")
    iot.add_argument("--db", default="data/iot_device.db")
    iot.add_argument("--show-secrets", action="store_true")
    iot.set_defaults(func=cmd_iot)

    compare = sub.add_parser("compare", help="Compare DB files copied onto one computer")
    compare.add_argument("--gateway-db", required=True)
    compare.add_argument("--client-db", required=True)
    compare.add_argument("--iot-db", required=True)
    compare.add_argument("--session-id")
    compare.set_defaults(func=cmd_compare)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
