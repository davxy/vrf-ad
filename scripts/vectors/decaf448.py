#!/usr/bin/env python3
"""Fixed vectors of the Decaf448 suite.

    scripts/vectors/decaf448.py          write the vector file
    scripts/vectors/decaf448.py --check  compare the vector file with the output
"""

import hashlib

from schemes import HASH_TO_GROUP, EdwardsCurve, Suite, write_vectors


class Decaf448Shake256(Suite):
    """The group of RFC 9496, section 5, with the names of the RFC."""

    suite_id = b"Decaf448-SHAKE256-v1"
    security_len = 28
    encoded_len = 56
    order = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
    modulus = 2**448 - 2**224 - 1
    curve = EdwardsCurve(modulus, 1, -39081)

    ONE_MINUS_D = 39082
    ONE_MINUS_TWO_D = 78163

    def __init__(self):
        self.sqrt_minus_d = self.sqrt_ratio_m1(39081, 1)[1]
        self.invsqrt_minus_d = self.sqrt_ratio_m1(1, 39081)[1]
        self.generator = self.decode(b"\x66" * 28 + b"\x33" * 28)

    def absolute(self, value):
        value %= self.modulus
        return self.modulus - value if value % 2 == 1 else value

    def sqrt_ratio_m1(self, u, v):
        root = u * pow(u * v, (self.modulus - 3) // 4, self.modulus)
        was_square = (v * root * root - u) % self.modulus == 0
        return was_square, self.absolute(root)

    def decode(self, encoding):
        s = int.from_bytes(encoding, "little")
        ss = s * s
        u1 = 1 + ss
        u2 = u1 * u1 + 4 * 39081 * ss
        was_square, invsqrt = self.sqrt_ratio_m1(1, u2 * u1 * u1)
        if s >= self.modulus or s % 2 == 1 or not was_square:
            raise ValueError("not an element")
        u3 = self.absolute(2 * s * invsqrt * u1 * self.sqrt_minus_d)
        x = u3 * invsqrt * u2 * self.invsqrt_minus_d % self.modulus
        y = (1 - ss) * invsqrt * u1 % self.modulus
        return x, y, 1, x * y % self.modulus

    def encode(self, element):
        x0, _, z0, t0 = element
        u1 = (x0 + t0) * (x0 - t0)
        _, invsqrt = self.sqrt_ratio_m1(1, u1 * self.ONE_MINUS_D * x0 * x0)
        ratio = self.absolute(invsqrt * u1 * self.sqrt_minus_d)
        u2 = self.invsqrt_minus_d * ratio * z0 - t0
        return self.absolute(self.ONE_MINUS_D * invsqrt * x0 * u2).to_bytes(56, "little")

    def map(self, encoding):
        t = int.from_bytes(encoding, "little") % self.modulus
        r = -t * t
        u0 = -39081 * (r - 1)
        u1 = (u0 + 1) * (u0 - r)
        was_square, v = self.sqrt_ratio_m1(self.ONE_MINUS_TWO_D, (r + 1) * u1)
        v_prime, sign = (v, 1) if was_square else (t * v, -1)
        s = v_prime * (r + 1)
        w0 = 2 * self.absolute(s)
        w1 = s * s + 1
        w2 = s * s - 1
        w3 = v_prime * s * (r - 1) * self.ONE_MINUS_TWO_D + sign
        return tuple(value % self.modulus for value in (w0 * w3, w2 * w1, w1 * w3, w0 * w2))

    def derive_element(self, uniform):
        return self.curve.add(self.map(uniform[:56]), self.map(uniform[56:]))

    def xof(self, data, length):
        return hashlib.shake_256(data).digest(length)

    def hash_to_group(self, data):
        """`expand_message_xof` of RFC 9380, then the element derivation."""
        dst = self.suite_id + HASH_TO_GROUP
        suffix = (112).to_bytes(2, "big") + dst + bytes([len(dst)])
        return self.derive_element(hashlib.shake_256(data + suffix).digest(112))


if __name__ == "__main__":
    write_vectors("vrf-ad-decaf448/data/vectors/decaf448_shake256.json", Decaf448Shake256())
