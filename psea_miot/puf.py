from __future__ import annotations

import json
import math
import os
import statistics
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from .crypto_utils import b64d, b64e, canonical_json_bytes, h


FEATURES = ("clock_jitter_ns", "memory_noise_ns", "temperature_mc")


@dataclass(frozen=True)
class PUFReading:
    clock_jitter_ns: int
    memory_noise_ns: int
    temperature_mc: int

    def to_wire(self) -> dict[str, int]:
        return asdict(self)


@dataclass(frozen=True)
class PUFProfile:
    challenge_b64: str
    means: dict[str, float]
    tolerances: dict[str, float]
    sample_count: int

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    @classmethod
    def from_json(cls, payload: str) -> "PUFProfile":
        data = json.loads(payload)
        return cls(
            challenge_b64=data["challenge_b64"],
            means={key: float(value) for key, value in data["means"].items()},
            tolerances={key: float(value) for key, value in data["tolerances"].items()},
            sample_count=int(data["sample_count"]),
        )

    def canonical_response(self) -> dict[str, int | str]:
        return {
            "challenge_b64": self.challenge_b64,
            "features": {
                key: int(round(self.means[key]))
                for key in FEATURES
            },
        }


def read_cpu_temperature_mc() -> int:
    override = os.getenv("PSEA_TEMP_MC")
    if override:
        return int(override)

    thermal_path = Path("/sys/class/thermal/thermal_zone0/temp")
    if thermal_path.exists():
        try:
            return int(thermal_path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pass

    # Fallback for laptops without a readable thermal sensor.
    drift = int((time.perf_counter_ns() % 5000) - 2500)
    return 45000 + drift


class SoftwarePUF:
    """Software PUF simulator using timing jitter, memory timing, and temperature.

    The local device secret gives each Raspberry Pi a stable personality. The
    live timing and temperature readings make each execution slightly different,
    so the gateway must authenticate against an enrolled range instead of a
    single exact value.
    """

    def __init__(self, device_secret: bytes) -> None:
        self.device_secret = device_secret

    def _stable_offset(self, challenge: bytes, label: str, modulus: int) -> int:
        digest = h("software-puf-offset-v1", self.device_secret, challenge, label)
        return int.from_bytes(digest[:8], "big") % modulus

    def read(self, challenge: bytes) -> PUFReading:
        clock_jitter = self._measure_clock_jitter(challenge)
        memory_noise = self._measure_memory_noise(challenge)
        temperature = read_cpu_temperature_mc() + self._stable_offset(challenge, "temp", 301) - 150
        return PUFReading(clock_jitter, memory_noise, temperature)

    def sample(self, challenge: bytes, count: int) -> list[PUFReading]:
        return [self.read(challenge) for _ in range(count)]

    def _measure_clock_jitter(self, challenge: bytes) -> int:
        rounds = 96
        previous = time.perf_counter_ns()
        deltas: list[int] = []
        for _ in range(rounds):
            current = time.perf_counter_ns()
            deltas.append(current - previous)
            previous = current
        jitter = int(statistics.pstdev(deltas))
        return jitter + self._stable_offset(challenge, "clock", 1000)

    def _measure_memory_noise(self, challenge: bytes) -> int:
        size = 4096
        offset = self._stable_offset(challenge, "memory", 256)
        buf = bytearray(size)
        start = time.perf_counter_ns()
        for idx in range(size):
            buf[idx] = (idx + offset) & 0xFF
        checksum = sum(buf) & 0xFFFF
        elapsed = time.perf_counter_ns() - start
        return int(elapsed + checksum + self._stable_offset(challenge, "mem-elapsed", 20000))


def build_profile(
    challenge: bytes,
    samples: list[PUFReading],
    tolerance_multiplier: float = 3.0,
) -> PUFProfile:
    if not samples:
        raise ValueError("At least one PUF sample is required")

    min_tolerances = {
        "clock_jitter_ns": 750.0,
        "memory_noise_ns": 25000.0,
        "temperature_mc": 7000.0,
    }
    means: dict[str, float] = {}
    tolerances: dict[str, float] = {}
    for feature in FEATURES:
        values = [float(getattr(sample, feature)) for sample in samples]
        mean = statistics.fmean(values)
        stdev = statistics.pstdev(values) if len(values) > 1 else 0.0
        means[feature] = mean
        tolerances[feature] = max(min_tolerances[feature], math.ceil(stdev * tolerance_multiplier))

    return PUFProfile(
        challenge_b64=b64e(challenge),
        means=means,
        tolerances=tolerances,
        sample_count=len(samples),
    )


def profile_key_material(profile: PUFProfile, sensor_secret_ks: bytes) -> bytes:
    return h("sensor-key-v1", canonical_json_bytes(profile.canonical_response()), sensor_secret_ks)


def verify_reading(reading: PUFReading, profile: PUFProfile) -> tuple[bool, dict[str, float]]:
    distances: dict[str, float] = {}
    accepted = True
    for feature in FEATURES:
        distance = abs(float(getattr(reading, feature)) - profile.means[feature])
        distances[feature] = distance
        if distance > profile.tolerances[feature]:
            accepted = False
    return accepted, distances


def readings_from_wire(payload: list[dict[str, int]]) -> list[PUFReading]:
    return [
        PUFReading(
            clock_jitter_ns=int(item["clock_jitter_ns"]),
            memory_noise_ns=int(item["memory_noise_ns"]),
            temperature_mc=int(item["temperature_mc"]),
        )
        for item in payload
    ]


def challenge_from_profile(profile: PUFProfile) -> bytes:
    return b64d(profile.challenge_b64)
