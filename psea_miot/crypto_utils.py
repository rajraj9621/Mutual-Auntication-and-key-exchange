from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from typing import Any


class MissingCryptoDependency(RuntimeError):
    """Raised when a PyCryptodome-only operation is requested."""


def require_pycryptodome() -> None:
    try:
        import Crypto  # noqa: F401
    except ModuleNotFoundError as exc:
        from .vendor import activate_local_vendor

        activate_local_vendor()
        try:
            import Crypto  # noqa: F401
        except ModuleNotFoundError:
            raise MissingCryptoDependency(
                "PyCryptodome is required for this command. Install it with: "
                "python -m pip install -r requirements.txt"
            ) from exc


def to_bytes(value: bytes | str | int) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, int):
        size = max(1, (value.bit_length() + 7) // 8)
        return value.to_bytes(size, "big")
    raise TypeError(f"Unsupported value type for byte conversion: {type(value)!r}")


def framed_concat(*parts: bytes | str | int) -> bytes:
    framed = []
    for part in parts:
        data = to_bytes(part)
        framed.append(len(data).to_bytes(4, "big"))
        framed.append(data)
    return b"".join(framed)


def h(*parts: bytes | str | int) -> bytes:
    """One-way hash h(.), using SHA-256 over length-framed concatenation."""

    return hashlib.sha256(framed_concat(*parts)).digest()


def h_hex(*parts: bytes | str | int) -> str:
    return h(*parts).hex()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def random_bytes(length: int = 32) -> bytes:
    return secrets.token_bytes(length)


def xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError("xor_bytes requires equal-length inputs")
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


@dataclass(frozen=True)
class GatewayKeyMaterial:
    curve: str
    public_key_pem: str
    private_key_pem: str
    user_secret_s: bytes
    sensor_secret_ks: bytes


def generate_gateway_key_material() -> GatewayKeyMaterial:
    """Generate the gateway's ECC and symmetric secrets for initialization."""

    require_pycryptodome()
    from Crypto.PublicKey import ECC

    key = ECC.generate(curve="P-256")
    return GatewayKeyMaterial(
        curve="P-256",
        public_key_pem=key.public_key().export_key(format="PEM"),
        private_key_pem=key.export_key(format="PEM"),
        user_secret_s=random_bytes(32),
        sensor_secret_ks=random_bytes(32),
    )


def encrypt_aes_gcm(key: bytes, plaintext: bytes, aad: bytes = b"") -> dict[str, str]:
    """Symmetric Ek[.] with AES-256-GCM for later protocol phases."""

    require_pycryptodome()
    from Crypto.Cipher import AES

    if len(key) != 32:
        key = h(key)
    nonce = random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    if aad:
        cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return {"nonce": b64e(nonce), "ciphertext": b64e(ciphertext), "tag": b64e(tag)}


def decrypt_aes_gcm(key: bytes, bundle: dict[str, str], aad: bytes = b"") -> bytes:
    """Symmetric Dk[.] with AES-256-GCM for later protocol phases."""

    require_pycryptodome()
    from Crypto.Cipher import AES

    if len(key) != 32:
        key = h(key)
    cipher = AES.new(key, AES.MODE_GCM, nonce=b64d(bundle["nonce"]))
    if aad:
        cipher.update(aad)
    return cipher.decrypt_and_verify(b64d(bundle["ciphertext"]), b64d(bundle["tag"]))


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def biometric_gen(biometric_sample: str) -> tuple[bytes, bytes]:
    """Demo Gen(Bio): returns sigma and tau.

    A production biometric system should use a real fuzzy extractor. For this
    prototype, tau is a random helper value and sigma is a stable hash of the
    supplied biometric sample plus tau.
    """

    tau = random_bytes(16)
    sigma = h("bio-gen-v1", biometric_sample, tau)
    return sigma, tau


def biometric_rep(biometric_sample: str, tau: bytes) -> bytes:
    """Demo Rep(Bio, tau), matching biometric_gen for the same sample."""

    return h("bio-gen-v1", biometric_sample, tau)


def login_mask(uid: str, password: str, sigma: bytes) -> bytes:
    return h("login-mask-v1", uid, password, sigma)


def login_verifier(x1: bytes, uid: str, password: str, sigma: bytes) -> bytes:
    return h("login-verifier-v1", x1, uid, password, sigma)
