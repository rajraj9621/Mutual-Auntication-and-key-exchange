from __future__ import annotations

import json
import threading
import time
from typing import Any, Callable

try:
    import paho.mqtt.client as mqtt
except ModuleNotFoundError:
    from .vendor import activate_local_vendor

    activate_local_vendor()
    import paho.mqtt.client as mqtt


JSONDict = dict[str, Any]
MessageValidator = Callable[[JSONDict], bool]


def new_client(client_id: str) -> mqtt.Client:
    if hasattr(mqtt, "CallbackAPIVersion"):
        return mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
    return mqtt.Client(client_id=client_id)


def parse_payload(payload: bytes) -> JSONDict:
    data = json.loads(payload.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("MQTT payload must be a JSON object")
    return data


def publish_json(
    broker: str,
    port: int,
    topic: str,
    payload: JSONDict,
    client_id: str,
    retain: bool = False,
) -> None:
    client = new_client(client_id)
    client.connect(broker, port, keepalive=60)
    client.loop_start()
    result = client.publish(topic, json.dumps(payload), qos=1, retain=retain)
    result.wait_for_publish(timeout=10)
    client.loop_stop()
    client.disconnect()


def request_reply(
    broker: str,
    port: int,
    request_topic: str,
    response_topic: str,
    payload: JSONDict,
    client_id: str,
    timeout: float,
    validator: MessageValidator | None = None,
) -> JSONDict:
    event = threading.Event()
    response: dict[str, JSONDict] = {}
    errors: list[Exception] = []
    connected = threading.Event()

    client = new_client(client_id)

    def on_connect(client: mqtt.Client, userdata: object, flags: object, reason_code: object, properties: object | None = None) -> None:
        client.subscribe(response_topic, qos=1)
        connected.set()

    def on_message(client: mqtt.Client, userdata: object, message: mqtt.MQTTMessage) -> None:
        try:
            data = parse_payload(message.payload)
            if validator is not None and not validator(data):
                return
            response["payload"] = data
            event.set()
        except Exception as exc:  # pragma: no cover - callback defensive path
            errors.append(exc)
            event.set()

    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(broker, port, keepalive=60)
    client.loop_start()

    if not connected.wait(timeout=10):
        client.loop_stop()
        client.disconnect()
        raise TimeoutError(f"Timed out subscribing to {response_topic}")

    result = client.publish(request_topic, json.dumps(payload), qos=1)
    result.wait_for_publish(timeout=10)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not event.is_set():
        time.sleep(0.05)

    client.loop_stop()
    client.disconnect()

    if errors:
        raise errors[0]
    if "payload" not in response:
        raise TimeoutError(f"Timed out waiting for MQTT response on {response_topic}")
    return response["payload"]
