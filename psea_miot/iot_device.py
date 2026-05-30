from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from .crypto_utils import b64d, b64e
from .make_protocol import (
    bytes_from_b64_field,
    check_fresh,
    make_random,
    make_skusn,
    make_v1,
    make_v3,
    make_v5,
    make_x8,
    make_x9,
    now_ts,
    r2_from_x4,
    x6_from_x7,
)
from .mqtt_utils import new_client
from .puf import PUFProfile, SoftwarePUF, challenge_from_profile, profile_key_material, verify_reading
from .storage import (
    ensure_device_secret,
    get_iot_deployment,
    init_iot_db,
    save_iot_deployment,
    save_iot_make_session,
)


DEFAULT_DB = Path("data/iot_device.db")


def cmd_enroll(args: argparse.Namespace) -> None:
    import paho.mqtt.client as mqtt

    init_iot_db(args.db)
    device_secret = ensure_device_secret(args.db)
    puf = SoftwarePUF(device_secret)
    request_topic = f"psea/deploy/{args.sid}/request"
    secret_topic = f"psea/deploy/{args.sid}/secret"
    active: dict[str, str] = {}
    client = new_client(args.client_id)

    def on_connect(client: mqtt.Client, userdata: object, flags: object, reason_code: object, properties: object | None = None) -> None:
        client.subscribe([(request_topic, 1), (secret_topic, 1)])
        print(f"IoT device {args.sid} waiting for deployment on {request_topic}")

    def on_message(client: mqtt.Client, userdata: object, message: mqtt.MQTTMessage) -> None:
        try:
            payload = json.loads(message.payload.decode("utf-8"))
            if message.topic == request_topic and payload.get("type") == "deploy_challenge":
                challenge = b64d(str(payload["challenge_b64"]))
                request_id = str(payload["request_id"])
                response_topic = str(payload["response_topic"])
                sample_count = int(payload.get("sample_count", 8))
                samples = [sample.to_wire() for sample in puf.sample(challenge, sample_count)]
                active["request_id"] = request_id
                active["challenge_b64"] = str(payload["challenge_b64"])
                response = {
                    "type": "deploy_response",
                    "request_id": request_id,
                    "sid": args.sid,
                    "samples": samples,
                }
                client.publish(response_topic, json.dumps(response), qos=1)
                print(f"Sent {sample_count} PUF samples for deployment request {request_id}")
                return

            if message.topic == secret_topic and payload.get("type") == "deployment_secret":
                if active.get("request_id") and payload.get("request_id") != active["request_id"]:
                    return
                save_iot_deployment(
                    args.db,
                    args.sid,
                    str(payload["challenge_b64"]),
                    str(payload["ks_b64"]),
                    str(payload["puf_profile_json"]) if payload.get("puf_profile_json") else None,
                )
                print(f"Stored {{Sid_j={args.sid}, c, K_s}} in IoT database {args.db}")
                if args.once:
                    client.disconnect()
        except Exception as exc:  # pragma: no cover - MQTT service defensive path
            print(f"Failed to process message on {message.topic}: {exc}")

    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(args.broker, args.port, keepalive=60)
    try:
        client.loop_forever()
    except KeyboardInterrupt:
        print("IoT device enrollment stopped")
    finally:
        client.disconnect()


def cmd_read_puf(args: argparse.Namespace) -> None:
    init_iot_db(args.db)
    device_secret = ensure_device_secret(args.db)
    puf = SoftwarePUF(device_secret)
    reading = puf.read(b64d(args.challenge_b64))
    print(json.dumps(reading.to_wire(), indent=2))


def cmd_serve(args: argparse.Namespace) -> None:
    import paho.mqtt.client as mqtt

    init_iot_db(args.db)
    device_secret = ensure_device_secret(args.db)
    puf = SoftwarePUF(device_secret)
    pending: dict[str, dict[str, bytes]] = {}
    client = new_client(args.client_id)

    def load_ki_and_check_puf() -> tuple[bytes, dict[str, int], dict[str, float]]:
        deployment = get_iot_deployment(args.db, args.sid)
        if deployment is None:
            raise RuntimeError(f"No deployment record for {args.sid}; run iot_device enroll first")
        if not deployment.get("puf_profile_json"):
            raise RuntimeError(
                "Deployment is missing the PUF threshold profile. Copy the updated code and redeploy this sensor."
            )
        profile = PUFProfile.from_json(str(deployment["puf_profile_json"]))
        challenge = challenge_from_profile(profile)
        reading = puf.read(challenge)
        accepted, distances = verify_reading(reading, profile)
        if not accepted:
            raise RuntimeError(f"Live PUF reading is outside threshold: {distances}")
        ki = profile_key_material(profile, b64d(str(deployment["ks_b64"])))
        return ki, reading.to_wire(), distances

    def handle_m2(payload: dict[str, object]) -> None:
        session_id = str(payload["session_id"])
        t2 = int(payload["t2"])
        if not check_fresh(t2, args.time_window):
            raise ValueError("M2 timestamp is outside the allowed time window")

        ki, reading, distances = load_ki_and_check_puf()
        r2 = r2_from_x4(ki, bytes_from_b64_field(payload, "x4_b64"))
        if bytes_from_b64_field(payload, "v1_b64") != make_v1(args.sid, r2, t2):
            raise ValueError("V1 verification failed; gateway is not authenticated")

        pending[session_id] = {"r2": r2, "ki": ki}
        save_iot_make_session(args.db, session_id, args.sid, b64e(ki), None, "gateway_verified")
        client.publish(
            f"psea/make/{session_id}/iot-proof",
            json.dumps(
                {
                    "type": "iot_puf_proof",
                    "session_id": session_id,
                    "sid": args.sid,
                    "reading": reading,
                    "distances": distances,
                }
            ),
            qos=1,
        )
        print(f"MAKE M2 verified: gateway authenticated for session {session_id}")

    def handle_m4(payload: dict[str, object]) -> None:
        session_id = str(payload["session_id"])
        if session_id not in pending:
            raise ValueError(f"No pending M2 state for session {session_id}")
        t3 = int(payload["t3"])
        if not check_fresh(t3, args.time_window):
            raise ValueError("M4 timestamp is outside the allowed time window")

        r2 = pending[session_id]["r2"]
        x6 = x6_from_x7(r2, bytes_from_b64_field(payload, "x7_b64"))
        if bytes_from_b64_field(payload, "v3_b64") != make_v3(args.sid, x6, t3):
            raise ValueError("V3 verification failed; user is not authenticated")

        r4 = make_random()
        x8 = make_x8(args.sid, r4)
        skusn = make_skusn(x6, x8)
        t4 = now_ts()
        m5 = {
            "type": "make_m5",
            "session_id": session_id,
            "sid": args.sid,
            "x9_b64": b64e(make_x9(r2, x8)),
            "v5_b64": b64e(make_v5(args.sid, skusn, t4)),
            "t4": t4,
        }
        client.publish(str(payload["response_topic"]), json.dumps(m5), qos=1)
        save_iot_make_session(args.db, session_id, args.sid, b64e(pending[session_id]["ki"]), b64e(skusn), "complete")
        del pending[session_id]
        print(f"MAKE complete on IoT {args.sid}; SKusn stored for session {session_id}")

    def on_connect(client: mqtt.Client, userdata: object, flags: object, reason_code: object, properties: object | None = None) -> None:
        client.subscribe([(f"psea/make/{args.sid}/m2", 1), (f"psea/make/{args.sid}/m4", 1)])
        print(f"IoT MAKE service for {args.sid} waiting on psea/make/{args.sid}/m2 and /m4")

    def on_message(client: mqtt.Client, userdata: object, message: mqtt.MQTTMessage) -> None:
        payload: dict[str, object] = {}
        try:
            payload = json.loads(message.payload.decode("utf-8"))
            if payload.get("type") == "make_m2":
                handle_m2(payload)
            elif payload.get("type") == "make_m4":
                handle_m4(payload)
        except Exception as exc:  # pragma: no cover - MQTT service defensive path
            if payload.get("type") == "make_m4" and payload.get("response_topic"):
                client.publish(
                    str(payload["response_topic"]),
                    json.dumps(
                        {
                            "type": "make_error",
                            "session_id": str(payload.get("session_id", "")),
                            "error": str(exc),
                        }
                    ),
                    qos=1,
                )
            print(f"MAKE processing failed on {args.sid}: {exc}")

    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(args.broker, args.port, keepalive=60)
    try:
        client.loop_forever()
    except KeyboardInterrupt:
        print("IoT MAKE service stopped")
    finally:
        client.disconnect()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="MIoT device node for PSEA-MIoT")
    sub = parser.add_subparsers(dest="command", required=True)

    enroll = sub.add_parser("enroll", help="Listen for B. MIoT deployment")
    enroll.add_argument("--db", default=DEFAULT_DB)
    enroll.add_argument("--broker", required=True)
    enroll.add_argument("--port", type=int, default=1883)
    enroll.add_argument("--sid", required=True, help="sensor/MIoT identity Sid_j")
    enroll.add_argument("--client-id", default=f"iot-{int(time.time())}")
    enroll.add_argument(
        "--keep-running",
        action="store_false",
        dest="once",
        help="keep listening after one successful deployment",
    )
    enroll.set_defaults(func=cmd_enroll)

    read_puf = sub.add_parser("read-puf", help="Read one software PUF sample for diagnostics")
    read_puf.add_argument("--db", default=DEFAULT_DB)
    read_puf.add_argument("--challenge-b64", required=True)
    read_puf.set_defaults(func=cmd_read_puf)

    serve = sub.add_parser("serve", help="Serve D. MAKE messages for this MIoT device")
    serve.add_argument("--db", default=DEFAULT_DB)
    serve.add_argument("--broker", required=True)
    serve.add_argument("--port", type=int, default=1883)
    serve.add_argument("--sid", required=True, help="sensor/MIoT identity Sid_j")
    serve.add_argument("--client-id", default=f"iot-make-{int(time.time())}")
    serve.add_argument("--time-window", type=int, default=600, help="allowed timestamp drift in seconds")
    serve.set_defaults(func=cmd_serve)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
