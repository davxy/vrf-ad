"""The schemes and the vector files, for the suites in the other files.

This is a second implementation of `vrf-ad`. It uses only the standard library,
and nothing in it runs in constant time.
"""

import json
import sys
from concurrent.futures import ProcessPoolExecutor
from itertools import repeat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

TINY_VRF = b"\x00"
THIN_VRF = b"\x01"
PEDERSEN_VRF = b"\x02"
RING_PROOF = b"\x03"
NONCE_EXPAND = b"\x10"
NONCE = b"\x11"
PEDERSEN_BLINDING = b"\x12"
RING_NONCE = b"\x14"
OUTPUT_HASH = b"\x20"
DELINEARIZE = b"\x30"
CHALLENGE = b"\x40"
HASH_TO_GROUP = b"\x60"

OOM_BASE = 4


def u64(value):
    return value.to_bytes(8, "little")


class EdwardsCurve:
    """Curve `a x^2 + y^2 = 1 + d x^2 y^2`, with points `(X, Y, Z, T)`."""

    IDENTITY = (0, 1, 1, 0)

    def __init__(self, modulus, coeff_a, coeff_d):
        self.modulus = modulus
        self.coeff_a = coeff_a
        self.coeff_d = coeff_d

    def add(self, left, right):
        x1, y1, z1, t1 = left
        x2, y2, z2, t2 = right
        xx, yy, zz = x1 * x2, y1 * y2, z1 * z2
        dtt = self.coeff_d * t1 * t2
        cross = (x1 + y1) * (x2 + y2) - xx - yy
        low, high, diagonal = zz - dtt, zz + dtt, yy - self.coeff_a * xx
        products = (cross * low, high * diagonal, low * high, cross * diagonal)
        return tuple(product % self.modulus for product in products)

    def multiply(self, point, scalar):
        product = self.IDENTITY
        for bit in bin(scalar)[2:]:
            product = self.add(product, product)
            if bit == "1":
                product = self.add(product, point)
        return product


class Suite:
    """A subclass gives the curve, the constants, `encode`, `xof` and `hash_to_group`."""

    def multiply(self, element, scalar):
        return self.curve.multiply(element, scalar % self.order)

    def combine(self, terms):
        total = self.curve.IDENTITY
        for element, scalar in terms:
            total = self.curve.add(total, self.multiply(element, scalar))
        return total

    def encode_scalar(self, scalar):
        return (scalar % self.order).to_bytes(self.encoded_len, "little")

    def encode_all(self, elements, scalars=()):
        parts = [self.encode(element) for element in elements]
        return b"".join(parts + [self.encode_scalar(scalar) for scalar in scalars])

    def nonce(self, secret, transcript):
        expanded = self.xof(transcript + NONCE_EXPAND + self.encode_scalar(secret), 64)
        uniform_len = -(-(self.order.bit_length() + 8 * self.security_len) // 8)
        uniform = self.xof(transcript + NONCE + expanded, uniform_len)
        return int.from_bytes(uniform, "little") % self.order

    def secret_from_seed(self, seed):
        return self.nonce(int.from_bytes(seed, "little"), self.suite_id + seed)

    def output_hash(self, output):
        return self.xof(self.suite_id + OUTPUT_HASH + self.encode(output), 32)

    def statement(self, scheme, pairs, ad):
        elements = self.encode_all(element for pair in pairs for element in pair)
        return self.suite_id + scheme + u64(len(pairs)) + elements + u64(len(ad)) + ad

    def merged_input(self, transcript, pairs):
        size = self.security_len
        stream = self.xof(transcript + DELINEARIZE, size * len(pairs))
        weights = [1]
        for start in range(0, len(stream), size):
            weights.append(int.from_bytes(stream[start : start + size], "little"))
        return self.combine((pair[0], weight) for pair, weight in zip(pairs, weights))

    def challenge(self, transcript, commitments):
        transcript += CHALLENGE + self.encode_all(commitments)
        return int.from_bytes(self.xof(transcript, self.security_len), "little")

    def prove_schnorr(self, scheme, secret, pairs, ad):
        """The commitment, the challenge and the response of Tiny and Thin VRF."""
        key_pair = (self.generator, self.multiply(self.generator, secret))
        pairs = [key_pair] + pairs
        transcript = self.statement(scheme, pairs, ad)
        nonce = self.nonce(secret, transcript)
        commitment = self.multiply(self.merged_input(transcript, pairs), nonce)
        challenge = self.challenge(transcript, [commitment])
        return commitment, challenge, nonce + challenge * secret

    def prove_tiny(self, secret, pairs, ad):
        _, challenge, response = self.prove_schnorr(TINY_VRF, secret, pairs, ad)
        return challenge.to_bytes(self.security_len, "little") + self.encode_scalar(response)

    def prove_thin(self, secret, pairs, ad):
        commitment, _, response = self.prove_schnorr(THIN_VRF, secret, pairs, ad)
        return self.encode_all([commitment], [response])

    def prove_pedersen(self, secret, pairs, ad):
        """The proof, and the blinding factor of its key commitment."""
        blinding_base = self.hash_to_group(b"pedersen-blinding")
        transcript = self.statement(PEDERSEN_VRF, pairs, ad)
        blinding = self.nonce(secret, transcript + PEDERSEN_BLINDING)
        key_commitment = self.combine([(self.generator, secret), (blinding_base, blinding)])
        transcript += self.encode(key_commitment)
        key_nonce = self.nonce(secret, transcript)
        blinding_nonce = self.nonce(blinding, transcript)
        commitment = self.combine([(self.generator, key_nonce), (blinding_base, blinding_nonce)])
        output_commitment = self.multiply(self.merged_input(transcript, pairs), key_nonce)
        challenge = self.challenge(transcript, [commitment, output_commitment])
        responses = [key_nonce + challenge * secret, blinding_nonce + challenge * blinding]
        proof = self.encode_all([key_commitment, commitment, output_commitment], responses)
        return proof, blinding

    def prove_oom(self, keys, index, blinding):
        """One-out-of-many proof that `keys[index] + blinding * B` is a blinded key."""
        blinding_base = self.hash_to_group(b"pedersen-blinding")
        padding = self.hash_to_group(b"ring-padding")
        digit_count = 1
        while OOM_BASE**digit_count < len(keys):
            digit_count += 1
        slots = keys + [padding] * (OOM_BASE**digit_count - len(keys))
        bases = [
            self.hash_to_group(b"ring-generator" + u64(position))
            for position in range(OOM_BASE * digit_count)
        ]

        key_commitment = self.combine([(keys[index], 1), (blinding_base, blinding)])
        statement = self.suite_id + RING_PROOF + u64(len(keys))
        statement += self.encode_all(keys + [key_commitment])

        def digits(slot):
            return [slot // OOM_BASE**position % OOM_BASE for position in range(digit_count)]

        nonce_count = 0

        def next_nonce():
            nonlocal nonce_count
            transcript = statement + RING_NONCE + u64(index) + u64(nonce_count)
            nonce_count += 1
            return self.nonce(blinding, transcript)

        selectors = [int(value == digit) for digit in digits(index) for value in range(OOM_BASE)]
        masks = []
        for _ in range(digit_count):
            row = [next_nonce() for _ in range(OOM_BASE - 1)]
            masks += [-sum(row)] + row
        masks_nonce, selectors_nonce, cross_nonce, squares_nonce = (next_nonce() for _ in range(4))
        coefficient_nonces = [next_nonce() for _ in range(digit_count)]

        def commit(values, nonce):
            return self.combine(list(zip(bases, values)) + [(blinding_base, nonce)])

        commitments = [
            commit(masks, masks_nonce),
            commit(selectors, selectors_nonce),
            commit([a * (1 - 2 * d) for a, d in zip(masks, selectors)], cross_nonce),
            commit([-a * a for a in masks], squares_nonce),
        ]

        polynomials = []
        for slot in range(len(slots)):
            polynomial = [1]
            for position, value in enumerate(digits(slot)):
                entry = OOM_BASE * position + value
                constant = [masks[entry] * coefficient for coefficient in polynomial] + [0]
                linear = [0] + [selectors[entry] * coefficient for coefficient in polynomial]
                polynomial = [low + high for low, high in zip(constant, linear)]
            polynomials.append(polynomial)
        for degree, nonce in enumerate(coefficient_nonces):
            key_terms = [(key, -poly[degree]) for key, poly in zip(slots, polynomials)]
            commitments.append(self.combine(key_terms + [(blinding_base, nonce)]))

        challenge = self.challenge(statement, commitments)
        responses = [
            selectors[entry] * challenge + masks[entry]
            for entry in range(OOM_BASE * digit_count)
            if entry % OOM_BASE != 0
        ]
        key_opening = blinding * challenge**digit_count
        for degree, nonce in enumerate(coefficient_nonces):
            key_opening -= nonce * challenge**degree
        openings = [
            selectors_nonce * challenge + masks_nonce,
            cross_nonce * challenge + squares_nonce,
            key_opening,
        ]
        return self.encode_all(commitments, responses + openings)

    def membership_proofs(self, keys, index, blinding):
        """The fields of a vector for the membership proofs of the suite."""
        return {"oom_proof": self.prove_oom(keys, index, blinding).hex()}


# The inputs, the additional data, the number of keys in the ring and the index of the prover. The
# rings have 1, 1, 2 and 3 digits, and the second ring has no padding.
CASES = [
    ([], b"", 1, 0),
    ([b""], b"", 4, 2),
    ([b"sample"], b"additional data", 5, 4),
    ([b"", b"sample", bytes(range(200))], bytes(range(64)), 17, 9),
]


def vector(suite, name, case):
    inputs, ad, ring_len, index = case
    seeds = [bytes([number]) * 32 for number in range(1, ring_len + 1)]
    secrets = [suite.secret_from_seed(seed) for seed in seeds]
    keys = [suite.multiply(suite.generator, secret) for secret in secrets]
    secret = secrets[index]
    hashed_inputs = [suite.hash_to_group(data) for data in inputs]
    pairs = [(element, suite.multiply(element, secret)) for element in hashed_inputs]
    outputs = [output for _, output in pairs]
    pedersen_proof, blinding = suite.prove_pedersen(secret, pairs, ad)
    return {
        "comment": name,
        "seed": seeds[index].hex(),
        "sk": suite.encode_scalar(secret).hex(),
        "pk": suite.encode(keys[index]).hex(),
        "alpha": ",".join(data.hex() for data in inputs),
        "ad": ad.hex(),
        "h": suite.encode_all(hashed_inputs).hex(),
        "gamma": suite.encode_all(outputs).hex(),
        "beta": b"".join(suite.output_hash(output) for output in outputs).hex(),
        "tiny_proof": suite.prove_tiny(secret, pairs, ad).hex(),
        "thin_proof": suite.prove_thin(secret, pairs, ad).hex(),
        "blinding": suite.encode_scalar(blinding).hex(),
        "pedersen_proof": pedersen_proof.hex(),
        "ring_pks": suite.encode_all(keys).hex(),
        **suite.membership_proofs(keys, index, blinding),
    }


def write_vectors(name, suite):
    """Write the vector file `name` of `suite`, or compare it with `--check`."""
    path = ROOT / name
    names = [f"{path.stem} - vector-{number}" for number in range(1, len(CASES) + 1)]
    with ProcessPoolExecutor() as pool:
        vectors = list(pool.map(vector, repeat(suite), names, CASES))
    text = json.dumps(vectors, indent=2) + "\n"
    if "--check" not in sys.argv:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    elif path.read_text() != text:
        sys.exit(f"{path} is different")
