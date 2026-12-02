"""IEEE-754 input/expected-output pairs for public ArduPilot Rover 4.6.3."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import random
import struct

PUBLISHED_SHA256 = "727ee51a36d5dca2f4c5f190f23731841a16e04fd558dfce31acdab6e73f08c8"
OBJECT = 0x30030000
SAMPLE = 0x30030100
STACK = 0x30001FF0


@dataclass
class Vector:
    name: str
    start: int
    registers: dict[str, int]
    memory: dict[int, bytes]
    expected: dict[str, str]

    def ghidra_row(self):
        regs = ",".join(f"{name}={value:x}" for name, value in self.registers.items())
        memory = ",".join(f"{address:x}={data.hex()}" for address, data in self.memory.items())
        return "\t".join((self.name, f"{self.start:x}", regs, memory, ",".join(self.expected)))


def f32(number):
    return ctypes.c_float(number).value


def bits(number):
    return f"{struct.unpack('<I', struct.pack('<f', number))[0]:x}"


def floats(*values):
    return struct.pack(f"<{len(values)}f", *values)


def vectors(entries, seed, samples):
    targets = {
        key: next(start for start, (_, name) in entries.items() if name.startswith(prefix))
        for key, prefix in (
            ("polynomial", "AP_InertialSensor_TCal::polynomial_eval("),
            ("notch", "NotchFilter<float>::apply("),
            ("lowpass", "LowPassFilter2p<float>::apply("),
        )
    }
    # Use the host's independent C math implementation for correctly rounded binary32 FMA.
    fma = ctypes.CDLL(None).fmaf
    fma.argtypes = [ctypes.c_float] * 3
    fma.restype = ctypes.c_float
    rng = random.Random(seed)
    registers = {"r0": OBJECT, "r1": SAMPLE, "sp": STACK}
    for i in range(samples):
        sample = f32(rng.uniform(-2, 2))
        coefficients = [f32(rng.uniform(-2, 2)) for _ in range(9)]
        # The linked calibration vectors are XYZ triples, one triple per polynomial order.
        scale = f32(1.0e-6)
        output = [
            f32(f32(fma(fma(coefficients[axis + 6], sample, coefficients[axis + 3]),
                         sample, coefficients[axis]) * sample) * scale)
            for axis in range(3)
        ]
        yield Vector(f"polynomial/{i}", targets["polynomial"], {**registers, "s0": int(bits(sample), 16)},
                     {SAMPLE: floats(*coefficients)},
                     {f"s{axis}": bits(value) for axis, value in enumerate(output)})

        gains = [f32(rng.uniform(-0.7, 0.7)) for _ in range(5)]
        x1, x2, y1, y2 = (f32(rng.uniform(-2, 2)) for _ in range(4))
        reset = i % 6 == 1
        initialized = i % 6 != 0
        state = bytearray(52)
        state[:2] = bytes((initialized, reset))
        state[4:24] = floats(*gains)
        state[36:52] = floats(x1, x2, y2, y1)
        b0, b1, b2, a1, a2 = gains
        if not initialized or reset:
            value = sample
            history = floats(sample, sample, sample, sample)
        else:
            value = fma(-y2, a2, fma(-y1, a1, fma(x2, b2, fma(sample, b0, f32(x1 * b1)))))
            history = floats(sample, x1, y1, value)
        yield Vector(f"notch/{i}", targets["notch"], registers, {OBJECT: bytes(state), SAMPLE: floats(sample)},
                     {"s0": bits(value), f"{OBJECT + 1:x}/1": "00", f"{OBJECT + 36:x}/16": history.hex()})

        a1, a2, b0, b1, b2 = gains
        d1, d2 = x1, x2
        initialized = i % 6 != 1
        state = bytearray(37)
        # Also exercise a disabled filter and an unordered floating-point comparison.
        cutoff = {0: 0.0, 2: float("nan")}.get(i % 6, 40.0)
        state[:36] = floats(cutoff, 1000.0, a1, a2, b0, b1, b2, d1, d2)
        state[36] = initialized
        if not cutoff >= f32(2 ** -23):
            value = sample
            history = floats(d1, d2)
        else:
            if not initialized:
                inverse = f32(1.0 / f32(f32(a1 + 1.0) + a2))
                d1 = d2 = f32(sample * inverse)
            d0 = fma(-a2, d2, fma(-a1, d1, sample))
            value = fma(b2, d2, fma(d0, b0, f32(d1 * b1)))
            history = floats(d0, d1)
            initialized = True
        yield Vector(f"lowpass/{i}", targets["lowpass"], registers, {OBJECT: bytes(state), SAMPLE: floats(sample)},
                     {"s0": bits(value), f"{OBJECT + 28:x}/9": (history + bytes((initialized,))).hex()})
