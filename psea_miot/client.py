from __future__ import annotations

import argparse
import json
import time
import uuid
from pathlib import Path

from .crypto_utils import (
    b64d,
    b64e,
    biometric_gen,
    biometric_rep,
    login_mask,
    login_verifier,
    xor_bytes,
)
from .make_protocol import (
    bytes_from_b64_field,
    check_fresh,
    derive_user_scalar,
    encrypt_x3,
    make_random,
    make_skusn,
    make_v2,
    make_v3,
    make_v5,
    make_x6,
    make_x7,
    now_ts,
    public_key_from_scalar,
    r2_from_x5,
    shared_x_from_public_scalar,
    x8_from_x9,
)
from .mqtt_utils import request_reply
from .storage import get_smart_card, init_client_db, save_client_make_session, save_smart_card


DEFAULT_DB = Path("data/client.db")


def cmd_register(args: argparse.Namespace) -> None:
    init_client_db(args.db)
    request_id = str(uuid.uuid4())
    response_topic = f"psea/user/register/{request_id}/gateway"
    request = {
        "type": "register_user",
        "request_id": request_id,
        "uid": args.uid,
        "response_topic": response_topic,
    }
    response = request_reply(
        broker=args.broker,
        port=args.port,
        request_topic="psea/user/register/request",
        response_topic=response_topic,
        payload=request,
        client_id=f"client-register-{request_id}",
        timeout=args.timeout,
        validator=lambda data: data.get("request_id") == request_id and data.get("uid") == args.uid,
    )

    x1 = b64d(str(response["x1_b64"]))
    sigma, tau = biometric_gen(args.biometric)
    x2 = xor_bytes(x1, login_mask(args.uid, args.password, sigma))
    lv = login_verifier(x1, args.uid, args.password, sigma)
    sensor_ids = [str(item) for item in response.get("sensor_ids", [])]
    public_params = dict(response.get("public_params", {}))
    save_smart_card(
        args.db,
        args.uid,
        tau_b64=b64e(tau),
        x2_b64=b64e(x2),
        lv_b64=b64e(lv),
        sensor_ids=sensor_ids,
        public_params=public_params,
    )
    print(f"Registered user {args.uid}")
    print(f"Stored smart-card fields {{tau, X2, LV, LSid_j}} in {args.db}")
    print(f"Available sensors: {', '.join(sensor_ids) if sensor_ids else 'none yet'}")


def cmd_make(args: argparse.Namespace) -> None:
    init_client_db(args.db)
    card = get_smart_card(args.db, args.uid)
    if card is None:
        raise RuntimeError(f"No smart-card record for {args.uid}; run client register first")

    tau = b64d(str(card["tau_b64"]))
    sigma = biometric_rep(args.biometric, tau)
    x2 = b64d(str(card["x2_b64"]))
    x1 = xor_bytes(x2, login_mask(args.uid, args.password, sigma))
    lv = login_verifier(x1, args.uid, args.password, sigma)
    if b64e(lv) != str(card["lv_b64"]):
        raise RuntimeError("Login verification failed: Uid/PW/Bio do not match the smart-card values")

    sensor_ids = [str(item) for item in json.loads(str(card["sensor_ids_json"]))]
    sid = args.sid or (sensor_ids[0] if sensor_ids else None)
    if sid is None:
        raise RuntimeError("No sensor IDs are stored in the smart card")
    if sid not in sensor_ids:
        raise RuntimeError(f"Sensor {sid} is not in smart-card LSid_j: {sensor_ids}")

    public_params = json.loads(str(card["public_params_json"]))
    curve = str(public_params["curve"])
    pk_g_pem = str(public_params["public_key_pem"])
    session_id = str(uuid.uuid4())
    r1 = make_random()
    scalar = derive_user_scalar(curve, args.uid, r1)
    pk_u_pem = public_key_from_scalar(curve, scalar)
    skug_x = shared_x_from_public_scalar(pk_g_pem, scalar)
    t1 = now_ts()
    client_response_topic = f"psea/make/{session_id}/client-m3"
    m1 = {
        "type": "make_m1",
        "session_id": session_id,
        "pk_u_pem": pk_u_pem,
        "x3": encrypt_x3(skug_x, args.uid, sid, t1),
        "t1": t1,
        "client_response_topic": client_response_topic,
    }
    m3 = request_reply(
        broker=args.broker,
        port=args.port,
        request_topic="psea/make/request",
        response_topic=client_response_topic,
        payload=m1,
        client_id=f"client-make-m1-{session_id}",
        timeout=args.timeout,
        validator=lambda data: data.get("session_id") == session_id
        and data.get("type") in {"make_m3", "make_error"},
    )
    if m3.get("type") == "make_error":
        raise RuntimeError(f"Gateway rejected M1: {m3.get('error')}")

    t2 = int(m3["t2"])
    if not check_fresh(t2, args.time_window):
        raise RuntimeError("M3 timestamp is outside the allowed time window")
    if str(m3["sid"]) != sid:
        raise RuntimeError("M3 sensor identity does not match selected sensor")

    r2 = r2_from_x5(skug_x, bytes_from_b64_field(m3, "x5_b64"))
    if bytes_from_b64_field(m3, "v2_b64") != make_v2(args.uid, r2, t2):
        raise RuntimeError("V2 verification failed; gateway is not authenticated")

    r3 = make_random()
    x6 = make_x6(args.uid, r3)
    t3 = now_ts()
    m5_topic = f"psea/make/{session_id}/client-m5"
    m4 = {
        "type": "make_m4",
        "session_id": session_id,
        "sid": sid,
        "x7_b64": b64e(make_x7(r2, x6)),
        "v3_b64": b64e(make_v3(sid, x6, t3)),
        "t3": t3,
        "response_topic": m5_topic,
    }
    m5 = request_reply(
        broker=args.broker,
        port=args.port,
        request_topic=f"psea/make/{sid}/m4",
        response_topic=m5_topic,
        payload=m4,
        client_id=f"client-make-m4-{session_id}",
        timeout=args.timeout,
        validator=lambda data: data.get("session_id") == session_id
        and data.get("type") in {"make_m5", "make_error"},
    )
    if m5.get("type") == "make_error":
        raise RuntimeError(f"IoT rejected M4: {m5.get('error')}")

    t4 = int(m5["t4"])
    if not check_fresh(t4, args.time_window):
        raise RuntimeError("M5 timestamp is outside the allowed time window")
    x8 = x8_from_x9(r2, bytes_from_b64_field(m5, "x9_b64"))
    skusn = make_skusn(x6, x8)
    if bytes_from_b64_field(m5, "v5_b64") != make_v5(sid, skusn, t4):
        raise RuntimeError("V5 verification failed; MIoT device is not authenticated")

    save_client_make_session(
        args.db,
        session_id,
        args.uid,
        sid,
        skug_x_b64=b64e(skug_x),
        skusn_b64=b64e(skusn),
        status="complete",
    )
    print(f"MAKE complete for user {args.uid} and sensor {sid}")
    print(f"Session id: {session_id}")
    print(f"Stored SKug_x and SKusn in {args.db}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="User/client node for PSEA-MIoT")
    sub = parser.add_subparsers(dest="command", required=True)

    register = sub.add_parser("register", help="C. User registration phase")
    register.add_argument("--db", default=DEFAULT_DB)
    register.add_argument("--broker", required=True)
    register.add_argument("--port", type=int, default=1883)
    register.add_argument("--uid", required=True, help="user identity Uid_i")
    register.add_argument("--password", required=True, help="user password PW_i")
    register.add_argument("--biometric", required=True, help="demo biometric sample string")
    register.add_argument("--timeout", type=float, default=30.0)
    register.set_defaults(func=cmd_register)

    make = sub.add_parser("make", help="D. Mutual Authentication and Key Exchange phase")
    make.add_argument("--db", default=DEFAULT_DB)
    make.add_argument("--broker", required=True)
    make.add_argument("--port", type=int, default=1883)
    make.add_argument("--uid", required=True, help="user identity Uid_i")
    make.add_argument("--password", required=True, help="user password PW_i")
    make.add_argument("--biometric", required=True, help="demo biometric sample string")
    make.add_argument("--sid", help="target MIoT identity Sid_j; defaults to first LSid_j entry")
    make.add_argument("--timeout", type=float, default=45.0)
    make.add_argument("--time-window", type=int, default=600, help="allowed timestamp drift in seconds")
    make.set_defaults(func=cmd_make)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
