from __future__ import annotations

import argparse
import json
import time
import uuid
from pathlib import Path
from typing import Any

from .crypto_utils import b64d, b64e, generate_gateway_key_material, h, random_bytes
from .make_protocol import (
    check_fresh,
    decrypt_x3,
    make_v1,
    make_v2,
    now_ts,
    shared_x_from_private_public,
    x4_from_ki,
    x5_from_skug,
)
from .mqtt_utils import new_client, publish_json, request_reply
from .puf import PUFProfile, build_profile, profile_key_material, readings_from_wire, verify_reading
from .storage import (
    audit,
    get_sensor,
    get_user,
    get_required_config,
    init_gateway_db,
    list_sensor_ids,
    list_users,
    save_gateway_make_session,
    save_sensor,
    save_user_x1,
    set_config,
)


DEFAULT_DB = Path("data/gateway.db")


def public_params(db: str | Path) -> dict[str, Any]:
    return {
        "protocol": "PSEA-MIoT prototype",
        "curve": get_required_config(db, "curve"),
        "public_key_pem": get_required_config(db, "public_key_pem"),
        "hash": "SHA-256",
        "symmetric_encryption": "AES-256-GCM",
        "mqtt_topic_prefix": "psea",
    }


def cmd_init(args: argparse.Namespace) -> None:
    init_gateway_db(args.db)
    if not args.force:
        try:
            get_required_config(args.db, "public_key_pem")
            print(f"Gateway already initialized at {args.db}. Use --force to rotate keys.")
            return
        except RuntimeError:
            pass

    material = generate_gateway_key_material()
    set_config(args.db, "curve", material.curve)
    set_config(args.db, "public_key_pem", material.public_key_pem)
    set_config(args.db, "private_key_pem", material.private_key_pem)
    set_config(args.db, "user_secret_s_b64", b64e(material.user_secret_s))
    set_config(args.db, "sensor_secret_ks_b64", b64e(material.sensor_secret_ks))
    audit(args.db, "gateway", "initialized", {"curve": material.curve})
    print(f"Gateway initialized at {args.db}")


def cmd_public_params(args: argparse.Namespace) -> None:
    init_gateway_db(args.db)
    print(json.dumps(public_params(args.db), indent=2))


def cmd_deploy_sensor(args: argparse.Namespace) -> None:
    init_gateway_db(args.db)
    sensor_secret_ks = b64d(get_required_config(args.db, "sensor_secret_ks_b64"))
    request_id = str(uuid.uuid4())
    challenge = random_bytes(16)
    request_topic = f"psea/deploy/{args.sid}/request"
    response_topic = f"psea/deploy/{args.sid}/response"
    secret_topic = f"psea/deploy/{args.sid}/secret"
    payload = {
        "type": "deploy_challenge",
        "request_id": request_id,
        "sid": args.sid,
        "challenge_b64": b64e(challenge),
        "sample_count": args.samples,
        "response_topic": response_topic,
    }

    print(f"Sending deployment challenge for {args.sid} on {request_topic}")
    response = request_reply(
        broker=args.broker,
        port=args.port,
        request_topic=request_topic,
        response_topic=response_topic,
        payload=payload,
        client_id=f"gateway-deploy-{request_id}",
        timeout=args.timeout,
        validator=lambda data: data.get("request_id") == request_id and data.get("sid") == args.sid,
    )

    samples = readings_from_wire(response["samples"])
    profile = build_profile(challenge, samples, tolerance_multiplier=args.tolerance_multiplier)
    ki = profile_key_material(profile, sensor_secret_ks)
    save_sensor(args.db, args.sid, profile.challenge_b64, profile.to_json(), b64e(ki))
    audit(
        args.db,
        args.sid,
        "sensor_deployed",
        {"sample_count": len(samples), "profile": profile.canonical_response()},
    )

    publish_json(
        args.broker,
        args.port,
        secret_topic,
        {
            "type": "deployment_secret",
            "request_id": request_id,
            "sid": args.sid,
            "challenge_b64": profile.challenge_b64,
            "ks_b64": b64e(sensor_secret_ks),
            "puf_profile_json": profile.to_json(),
        },
        client_id=f"gateway-secret-{request_id}",
    )
    print(f"Sensor {args.sid} enrolled with {len(samples)} PUF samples")
    print(f"Stored gateway record: {{Sid_j={args.sid}, K_i={b64e(ki)}}}")


def cmd_serve(args: argparse.Namespace) -> None:
    import paho.mqtt.client as mqtt

    init_gateway_db(args.db)
    params = public_params(args.db)
    user_secret_s = b64d(get_required_config(args.db, "user_secret_s_b64"))
    private_key_pem = get_required_config(args.db, "private_key_pem")
    client = new_client(args.client_id)

    def publish_make_error(response_topic: str, session_id: str, message: str) -> None:
        client.publish(
            response_topic,
            json.dumps({"type": "make_error", "session_id": session_id, "error": message}),
            qos=1,
        )

    def handle_register_user(payload: dict[str, Any]) -> None:
        uid = str(payload["uid"])
        request_id = str(payload["request_id"])
        response_topic = str(payload.get("response_topic", f"psea/user/register/{request_id}/gateway"))
        x1 = h("X1", uid, user_secret_s)
        save_user_x1(args.db, uid, b64e(x1))
        sensor_ids = list_sensor_ids(args.db)
        response = {
            "type": "register_user_response",
            "request_id": request_id,
            "uid": uid,
            "x1_b64": b64e(x1),
            "sensor_ids": sensor_ids,
            "public_params": params,
        }
        client.publish(response_topic, json.dumps(response), qos=1)
        audit(args.db, uid, "user_registered", {"sensor_count": len(sensor_ids)})
        print(f"Registered user {uid} and returned smart-card seed data")

    def handle_make_m1(payload: dict[str, Any]) -> None:
        session_id = str(payload["session_id"])
        response_topic = str(payload["client_response_topic"])
        try:
            t1 = int(payload["t1"])
            if not check_fresh(t1, args.time_window):
                raise ValueError("M1 timestamp is outside the allowed time window")

            pk_u_pem = str(payload["pk_u_pem"])
            skug_x = shared_x_from_private_public(private_key_pem, pk_u_pem)
            x3_plain = decrypt_x3(skug_x, dict(payload["x3"]))
            uid = str(x3_plain["uid"])
            sid = str(x3_plain["sid"])
            t1_star = int(x3_plain["t1"])

            if t1_star != t1:
                raise ValueError("T1 inside X3 does not match M1.T1")

            user = get_user(args.db, uid)
            if user is None:
                raise ValueError(f"Unknown user {uid}")
            expected_x1_b64 = b64e(h("X1", uid, user_secret_s))
            if str(user["x1_b64"]) != expected_x1_b64:
                raise ValueError(f"Stored X1 does not match gateway secret for user {uid}")

            sensor = get_sensor(args.db, sid)
            if sensor is None:
                raise ValueError(f"Unknown MIoT sensor {sid}")

            ki = b64d(str(sensor["ki_b64"]))
            r2 = random_bytes(32)
            t2 = now_ts()
            m2 = {
                "type": "make_m2",
                "session_id": session_id,
                "sid": sid,
                "x4_b64": b64e(x4_from_ki(ki, r2)),
                "v1_b64": b64e(make_v1(sid, r2, t2)),
                "t2": t2,
            }
            m3 = {
                "type": "make_m3",
                "session_id": session_id,
                "uid": uid,
                "sid": sid,
                "x5_b64": b64e(x5_from_skug(skug_x, r2)),
                "v2_b64": b64e(make_v2(uid, r2, t2)),
                "t2": t2,
            }
            client.publish(f"psea/make/{sid}/m2", json.dumps(m2), qos=1)
            client.publish(response_topic, json.dumps(m3), qos=1)
            save_gateway_make_session(
                args.db,
                session_id,
                uid,
                sid,
                skug_x_b64=b64e(skug_x),
                ki_b64=str(sensor["ki_b64"]),
                status="m2_m3_sent",
            )
            audit(args.db, session_id, "make_m1_verified", {"uid": uid, "sid": sid})
            print(f"MAKE M1 verified for user {uid}; sent M2 to {sid} and M3 to user")
        except Exception as exc:
            publish_make_error(response_topic, session_id, str(exc))
            print(f"MAKE M1 failed for session {session_id}: {exc}")

    def handle_iot_proof(payload: dict[str, Any]) -> None:
        try:
            session_id = str(payload["session_id"])
            sid = str(payload["sid"])
            sensor = get_sensor(args.db, sid)
            if sensor is None:
                raise ValueError(f"Unknown MIoT sensor {sid}")
            profile = PUFProfile.from_json(str(sensor["puf_profile_json"]))
            reading = readings_from_wire([dict(payload["reading"])])[0]
            accepted, distances = verify_reading(reading, profile)
            audit(
                args.db,
                session_id,
                "iot_puf_threshold_checked",
                {"sid": sid, "accepted": accepted, "distances": distances},
            )
            status = "accepted" if accepted else "rejected"
            print(f"Gateway PUF threshold check for {sid} in MAKE {session_id}: {status}")
        except Exception as exc:
            print(f"Failed to verify IoT PUF proof: {exc}")

    def on_connect(client: mqtt.Client, userdata: object, flags: object, reason_code: object, properties: object | None = None) -> None:
        client.subscribe(
            [
                ("psea/user/register/request", 1),
                ("psea/make/request", 1),
                ("psea/make/+/iot-proof", 1),
            ]
        )
        client.publish("psea/gateway/public", json.dumps(params), qos=1, retain=True)
        print("Gateway service connected and waiting for registration/MAKE requests")

    def on_message(client: mqtt.Client, userdata: object, message: mqtt.MQTTMessage) -> None:
        try:
            payload = json.loads(message.payload.decode("utf-8"))
            message_type = payload.get("type")
            if message_type == "register_user":
                handle_register_user(payload)
            elif message_type == "make_m1":
                handle_make_m1(payload)
            elif message_type == "iot_puf_proof":
                handle_iot_proof(payload)
        except Exception as exc:  # pragma: no cover - MQTT service defensive path
            print(f"Failed to process message on {message.topic}: {exc}")

    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(args.broker, args.port, keepalive=60)
    try:
        client.loop_forever()
    except KeyboardInterrupt:
        print("Gateway service stopped")
    finally:
        client.disconnect()


def cmd_list(args: argparse.Namespace) -> None:
    init_gateway_db(args.db)
    print("Sensors:")
    for sid in list_sensor_ids(args.db):
        print(f"  - {sid}")
    print("Users:")
    for uid in list_users(args.db):
        print(f"  - {uid}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Gateway node for PSEA-MIoT setup phases")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="A. Initialization phase")
    init.add_argument("--db", default=DEFAULT_DB)
    init.add_argument("--force", action="store_true", help="rotate gateway secrets")
    init.set_defaults(func=cmd_init)

    params = sub.add_parser("public-params", help="Print broadcast public parameters")
    params.add_argument("--db", default=DEFAULT_DB)
    params.set_defaults(func=cmd_public_params)

    serve = sub.add_parser("serve", help="Serve user registration requests over MQTT")
    serve.add_argument("--db", default=DEFAULT_DB)
    serve.add_argument("--broker", default="localhost")
    serve.add_argument("--port", type=int, default=1883)
    serve.add_argument("--client-id", default=f"gateway-{int(time.time())}")
    serve.add_argument("--time-window", type=int, default=600, help="allowed timestamp drift in seconds")
    serve.set_defaults(func=cmd_serve)

    deploy = sub.add_parser("deploy-sensor", help="B. MIoT device deployment phase")
    deploy.add_argument("--db", default=DEFAULT_DB)
    deploy.add_argument("--broker", default="localhost")
    deploy.add_argument("--port", type=int, default=1883)
    deploy.add_argument("--sid", required=True, help="sensor/MIoT identity Sid_j")
    deploy.add_argument("--samples", type=int, default=8, help="PUF samples for enrollment")
    deploy.add_argument("--timeout", type=float, default=30.0)
    deploy.add_argument("--tolerance-multiplier", type=float, default=3.0)
    deploy.set_defaults(func=cmd_deploy_sensor)

    list_cmd = sub.add_parser("list", help="List registered sensors and users")
    list_cmd.add_argument("--db", default=DEFAULT_DB)
    list_cmd.set_defaults(func=cmd_list)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
