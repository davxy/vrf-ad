#!/usr/bin/env python3
"""Fixed vectors of the Bandersnatch suites.

    scripts/vectors/bandersnatch.py          write the vector files
    scripts/vectors/bandersnatch.py --check  compare the vector files with the output
"""

import hashlib

import snark
from schemes import HASH_TO_GROUP, EdwardsCurve, Suite, u64, write_vectors


class BandersnatchSha512Ell2(Suite):
    """Bandersnatch with the encoding and the Elligator2 map of arkworks 0.6.

    `pad_len` is the length of `Z_pad` in `expand_message_xmd`: RFC 9380 has the
    block length of SHA-512, and arkworks 0.6 has the length of a field element.
    """

    security_len = 16
    encoded_len = 32
    order = 13108968793781547619861935127046491459309155893440570251786403306729687672801
    modulus = 52435875175126190479447740508185965837690552500527637822603658699938581184513
    curve = EdwardsCurve(
        modulus, -5, 45022363124591815672509500913686876175488063829319466900776701791074614335719
    )
    cofactor = 4
    field_element_len = 48
    generator_x = 18886178867200960497001835917649091219057080094937609519140440539760939937304
    generator_y = 19188667384257783945677642223292697773471335439753913231509108946878080696678
    montgomery_a = 29978822694968839326280996386011761570173833766074948509196803838190355340952
    montgomery_b = 25465760566081946422412445027709227188579564747101592991722834452325077642517
    elligator_z = 5

    def __init__(self, suite_id, pad_len):
        self.suite_id = suite_id
        self.pad_len = pad_len
        self.generator = self.from_affine(self.generator_x, self.generator_y)

    def from_affine(self, x, y):
        return x, y, 1, x * y % self.modulus

    def to_affine(self, element):
        x, y, z, _ = element
        inverse = pow(z, -1, self.modulus)
        return x * inverse % self.modulus, y * inverse % self.modulus

    def encode(self, element):
        x, y = self.to_affine(element)
        sign = x > self.modulus // 2
        return (y | sign << 255).to_bytes(32, "little")

    def is_square(self, value):
        return pow(value, (self.modulus - 1) // 2, self.modulus) in (0, 1)

    def sqrt(self, square):
        """Tonelli-Shanks. `elligator_z` is not a square."""
        odd, twos = self.modulus - 1, 0
        while odd % 2 == 0:
            odd, twos = odd // 2, twos + 1
        generator = pow(self.elligator_z, odd, self.modulus)
        root = pow(square, (odd + 1) // 2, self.modulus)
        error = pow(square, odd, self.modulus)
        for level in reversed(range(twos - 1)):
            if pow(error, 2**level, self.modulus) != 1:
                root = root * generator % self.modulus
                error = error * generator * generator % self.modulus
            generator = generator * generator % self.modulus
        assert root * root % self.modulus == square % self.modulus
        return root

    def map(self, encoding):
        """Elligator 2 of RFC 9380, section 6.7.1, to the twisted Edwards form."""

        def inverse(value):
            return pow(value, -1, self.modulus)

        u = int.from_bytes(encoding, "big") % self.modulus
        ratio = self.montgomery_a * inverse(self.montgomery_b)

        def curve_equation(x):
            return x**3 + ratio * x * x + x * inverse(self.montgomery_b**2)

        x = -ratio * inverse(1 + self.elligator_z * u * u) % self.modulus
        first = self.is_square(curve_equation(x))
        if not first:
            x = (-x - ratio) % self.modulus
        y = self.sqrt(curve_equation(x))
        if y % 2 != int(first):
            y = -y
        s, t = x * self.montgomery_b, y * self.montgomery_b
        point = self.from_affine(
            s * inverse(t) % self.modulus, (s - 1) * inverse(s + 1) % self.modulus
        )
        return self.curve.multiply(point, self.cofactor)

    def xof(self, data, length):
        """SHA-512 in counter mode."""
        seed = hashlib.sha512(data).digest()
        block_count = -(-length // 64)
        blocks = (hashlib.sha512(seed + u64(counter)).digest() for counter in range(block_count))
        return b"".join(blocks)[:length]

    def hash_to_group(self, data):
        """`expand_message_xmd` of RFC 9380 with `pad_len`, then the sum of two maps."""
        dst = self.suite_id + HASH_TO_GROUP
        dst += bytes([len(dst)])
        length = 2 * self.field_element_len
        first_input = bytes(self.pad_len) + data + length.to_bytes(2, "big") + b"\x00" + dst
        first = hashlib.sha512(first_input).digest()
        uniform, block = b"", bytes(64)
        for counter in range(1, -(-length // 64) + 1):
            mixed = bytes(left ^ right for left, right in zip(first, block))
            block = hashlib.sha512(mixed + bytes([counter]) + dst).digest()
            uniform += block
        middle = self.field_element_len
        return self.curve.add(self.map(uniform[:middle]), self.map(uniform[middle:length]))

    def membership_proofs(self, keys, index, blinding):
        ring_commitment, proof = snark.prove(self, keys, index, blinding)
        return {
            **super().membership_proofs(keys, index, blinding),
            "ring_pks_com": ring_commitment.hex(),
            "snark_proof": proof.hex(),
        }


if __name__ == "__main__":
    write_vectors(
        "vrf-ad-bandersnatch/data/vectors/bandersnatch_sha-512_ell2.json",
        BandersnatchSha512Ell2(
            b"Bandersnatch-SHA512-ELL2-v1", BandersnatchSha512Ell2.field_element_len
        ),
    )
    write_vectors(
        "vrf-ad-bandersnatch/data/vectors/bandersnatch_v2_sha-512_ell2.json",
        BandersnatchSha512Ell2(b"Bandersnatch-SHA512-ELL2-v2", hashlib.sha512().block_size),
    )
