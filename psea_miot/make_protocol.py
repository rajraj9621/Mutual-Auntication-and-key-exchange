from __future__ import annotations

import json
import time
from typing import Any

from .crypto_utils import (
    b64d,
    b64e,
    canonical_json_bytes,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    h,
    random_bytes,
    require_pycryptodome,
    xor_bytes,
)


COORDINATE_SIZE = 32


def now_ts() -> int:
    return int(time.time())


def check_fresh(timestamp: int, window_seconds: int) -> bool:
    return abs(now_ts() - int(timestamp)) <= window_seconds


def json_to_bytes(payload: dict[str, Any]) -> bytes:
    return canonical_json_bytes(payload)


def json_from_bytes(payload: bytes) -> dict[str, Any]:
    value = json.loads(payload.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Expected JSON object")
    return value


def fixed_xor(left: bytes, right: bytes) -> bytes:
    return xor_bytes(left, right)


def make_random() -> bytes:
    return random_bytes(32)


def h_b64(*parts: bytes | str | int) -> str:
    return b64e(h(*parts))


def xor_b64(left: bytes, right: bytes) -> str:
    return b64e(fixed_xor(left, right))


def derive_user_scalar(curve: str, uid: str, r1: bytes) -> int:
    require_pycryptodome()
    from Crypto.PublicKey import ECC

    probe = ECC.generate(curve=curve)
    order = int(probe._curve.order)
    scalar = int.from_bytes(h("make-user-scalar-v1", uid, r1), "big") % order
    return scalar or 1


def public_key_from_scalar(curve: str, scalar: int) -> str:
    require_pycryptodome()
    from Crypto.PublicKey import ECC

    key = ECC.construct(curve=curve, d=scalar)
    return key.public_key().export_key(format="PEM")


def shared_x_from_public_scalar(public_key_pem: str, scalar: int) -> bytes:
    require_pycryptodome()
    from Crypto.PublicKey import ECC

    public_key = ECC.import_key(public_key_pem)
    point = public_key.pointQ * scalar
    return int(point.x).to_bytes(COORDINATE_SIZE, "big")


def shared_x_from_private_public(private_key_pem: str, public_key_pem: str) -> bytes:
    require_pycryptodome()
    from Crypto.PublicKey import ECC

    private_key = ECC.import_key(private_key_pem)
    public_key = ECC.import_key(public_key_pem)
    point = public_key.pointQ * int(private_key.d)
    return int(point.x).to_bytes(COORDINATE_SIZE, "big")


def encrypt_x3(skug_x: bytes, uid: str, sid: str, t1: int) -> dict[str, str]:
    return encrypt_aes_gcm(skug_x, json_to_bytes({"uid": uid, "sid": sid, "t1": t1}))


def decrypt_x3(skug_x: bytes, bundle: dict[str, str]) -> dict[str, Any]:
    return json_from_bytes(decrypt_aes_gcm(skug_x, bundle))


def x4_from_ki(ki: bytes, r2: bytes) -> bytes:
    return fixed_xor(h(ki), r2)


def r2_from_x4(ki: bytes, x4: bytes) -> bytes:
    return fixed_xor(x4, h(ki))


def x5_from_skug(skug_x: bytes, r2: bytes) -> bytes:
    return fixed_xor(h(skug_x), r2)


def r2_from_x5(skug_x: bytes, x5: bytes) -> bytes:
    return fixed_xor(x5, h(skug_x))


def make_v1(sid: str, r2: bytes, t2: int) -> bytes:
    return h(sid, r2, t2)


def make_v2(uid: str, r2: bytes, t2: int) -> bytes:
    return h(uid, r2, t2)


def make_x6(uid: str, r3: bytes) -> bytes:
    return h(uid, r3)


def make_x7(r2: bytes, x6: bytes) -> bytes:
    return fixed_xor(h(r2), x6)


def x6_from_x7(r2: bytes, x7: bytes) -> bytes:
    return fixed_xor(x7, h(r2))


def make_v3(sid: str, x6: bytes, t3: int) -> bytes:
    return h(sid, x6, t3)


def make_x8(sid: str, r4: bytes) -> bytes:
    return h(sid, r4)


def make_x9(r2: bytes, x8: bytes) -> bytes:
    return fixed_xor(h(r2), x8)


def x8_from_x9(r2: bytes, x9: bytes) -> bytes:
    return fixed_xor(x9, h(r2))


def make_skusn(x6: bytes, x8: bytes) -> bytes:
    return h(x6, x8)


def make_v5(sid: str, skusn: bytes, t4: int) -> bytes:
    return h(sid, skusn, t4)


def bytes_from_b64_field(payload: dict[str, Any], field: str) -> bytes:
    return b64d(str(payload[field]))
