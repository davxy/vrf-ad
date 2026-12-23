"""The SNARK membership proof: PLONK with KZG commitments on BLS12-381.

The protocol is https://github.com/davxy/ring-proof-spec. The specification does
not fix the root of unity, the transcript and the encodings. Here they are those
of `w3f-ring-proof` 0.0.11. The prover does not blind, so its proofs show the prover.
"""

import hashlib
from functools import cache
from itertools import zip_longest

from schemes import ROOT

BLS_PARAMETER = -0xD201000000010000
MODULUS = BLS_PARAMETER**4 - BLS_PARAMETER**2 + 1
G1_MODULUS = (BLS_PARAMETER - 1) ** 2 * MODULUS // 3 + BLS_PARAMETER
MULTIPLICATIVE_GENERATOR = 7

G1_IDENTITY = (0, 1, 0)
G1_COORDINATE_LEN = 48
G1_LEN = 2 * G1_COORDINATE_LEN
G2_LEN = 2 * G1_LEN
MSM_WINDOW = 8

DOMAIN_SIZE = 512
BLINDING_ROWS = 3


@cache
def srs():
    """The G1 powers, and the KZG verifier key: one G1 power and two G2 powers."""
    path = ROOT / "vrf-ad-bandersnatch/data/srs/bls12-381-srs-2-11-uncompressed-zcash.bin"
    data = path.read_bytes()
    g1_powers = data[8 : 8 + G1_LEN * int.from_bytes(data[:8], "little")]
    powers = []
    for start in range(0, len(g1_powers), G1_LEN):
        x, y = g1_powers[start:][:G1_COORDINATE_LEN], g1_powers[start:][G1_COORDINATE_LEN:G1_LEN]
        powers.append((int.from_bytes(x, "big"), int.from_bytes(y, "big"), 1))
    return powers, g1_powers[:G1_LEN] + data[-2 * G2_LEN :]


def g1_add(left, right):
    """Complete addition on `y^2 = x^3 + 4` (https://eprint.iacr.org/2015/1060, algorithm 7)."""
    x1, y1, z1 = left
    x2, y2, z2 = right
    xx, yy, zz = x1 * x2, y1 * y2, 12 * z1 * z2
    xy, yz, xz = x1 * y2 + x2 * y1, y1 * z2 + y2 * z1, x1 * z2 + x2 * z1
    low, high = yy - zz, yy + zz
    return (
        (xy * low - 12 * yz * xz) % G1_MODULUS,
        (high * low + 36 * xx * xz) % G1_MODULUS,
        (yz * high + 3 * xx * xy) % G1_MODULUS,
    )


def commit(polynomial):
    """KZG commitment as an affine point, with the bucket method."""
    powers, _ = srs()
    assert not any(polynomial[len(powers) :])
    total = G1_IDENTITY
    for shift in reversed(range(0, MODULUS.bit_length(), MSM_WINDOW)):
        for _ in range(MSM_WINDOW):
            total = g1_add(total, total)
        buckets = [G1_IDENTITY] * 2**MSM_WINDOW
        for coefficient, power in zip(polynomial, powers):
            digit = (coefficient >> shift) % 2**MSM_WINDOW
            if digit != 0:
                buckets[digit] = g1_add(buckets[digit], power)
        bucket_sum = G1_IDENTITY
        for bucket in reversed(buckets[1:]):
            bucket_sum = g1_add(bucket_sum, bucket)
            total = g1_add(total, bucket_sum)
    x, y, z = total
    inverse = pow(z, -1, G1_MODULUS)
    return x * inverse % G1_MODULUS, y * inverse % G1_MODULUS


def encode_uncompressed(points):
    coordinates = (coordinate for point in points for coordinate in point)
    return b"".join(value.to_bytes(G1_COORDINATE_LEN, "big") for value in coordinates)


def encode_compressed(points):
    encodings = []
    for x, y in points:
        flags = 0b100 | (y > G1_MODULUS // 2)
        encodings.append((flags << 381 | x).to_bytes(G1_COORDINATE_LEN, "big"))
    return b"".join(encodings)


def encode_scalars(scalars):
    return b"".join(scalar.to_bytes(32, "little") for scalar in scalars)


def root_of_unity(size):
    return pow(MULTIPLICATIVE_GENERATOR, (MODULUS - 1) // size, MODULUS)


def fft(values, root):
    if len(values) == 1:
        return values
    even = fft(values[::2], root * root % MODULUS)
    odd = fft(values[1::2], root * root % MODULUS)
    low, high, power = [], [], 1
    for left, right in zip(even, odd):
        right = right * power % MODULUS
        low.append((left + right) % MODULUS)
        high.append((left - right) % MODULUS)
        power = power * root % MODULUS
    return low + high


def interpolate(values):
    size = len(values)
    coefficients = fft(values, pow(root_of_unity(size), -1, MODULUS))
    return [coefficient * pow(size, -1, MODULUS) % MODULUS for coefficient in coefficients]


def evaluate(polynomial, point):
    value = 0
    for coefficient in reversed(polynomial):
        value = (value * point + coefficient) % MODULUS
    return value


def combine(polynomials, weights):
    return [
        sum(coefficient * weight for coefficient, weight in zip(coefficients, weights)) % MODULUS
        for coefficients in zip_longest(*polynomials, fillvalue=0)
    ]


def divide_by_vanishing(polynomial, size):
    """Quotient by `X^size - 1`. The division must be exact."""
    quotient = polynomial[size:]
    for degree in reversed(range(len(quotient) - size)):
        quotient[degree] = (quotient[degree] + quotient[degree + size]) % MODULUS
    assert all((low + high) % MODULUS == 0 for low, high in zip(polynomial[:size], quotient))
    return quotient


def open_at(polynomial, point):
    """KZG proof: the commitment to `(f(X) - f(point)) / (X - point)`."""
    quotient, value = [], 0
    for coefficient in reversed(polynomial[1:]):
        value = (value * point + coefficient) % MODULUS
        quotient.append(value)
    return commit(quotient[::-1])


class Transcript:
    """`ark-transcript` 0.0.6: SHAKE128, with the length after each item."""

    def __init__(self, label):
        self.data = self.item(label)

    def item(self, data):
        return data + len(data).to_bytes(4, "big")

    def absorb(self, label, data):
        self.data += self.item(label) + self.item(data)

    def challenge(self, label):
        self.data += self.item(label)
        uniform = hashlib.shake_128(self.data + b"challenge").digest(48)
        self.data += self.item(b"challenge")
        return int.from_bytes(uniform, "big") % MODULUS


def prove(suite, keys, index, blinding, size=DOMAIN_SIZE):
    """The commitment to the ring `keys`, and the proof for `keys[index] + blinding * B`."""
    bit_count = suite.order.bit_length()
    last_row = size - BLINDING_ROWS - 1
    key_rows = last_row - bit_count
    blinding_base = suite.hash_to_group(b"pedersen-blinding")
    padding = suite.hash_to_group(b"ring-padding")
    seed = suite.hash_to_group(b"ring-accumulator")

    points = keys + [padding] * (key_rows - len(keys))
    points += [suite.multiply(blinding_base, 2**position) for position in range(bit_count)]
    bits = [int(row == index) for row in range(key_rows)]
    bits += [blinding >> position & 1 for position in range(bit_count)]
    selector = [1] * key_rows + [0] * bit_count
    sums, key_counts = [seed], [0]
    for point, bit, selected in zip(points, bits, selector):
        sums.append(suite.curve.add(sums[-1], point) if bit else sums[-1])
        key_counts.append(key_counts[-1] + bit * selected)

    def interpolate_rows(rows):
        return interpolate(rows + [0] * (size - len(rows)))

    points_x, points_y = zip(*map(suite.to_affine, points))
    sums_x, sums_y = zip(*map(suite.to_affine, sums))
    fixed = [interpolate_rows(list(rows)) for rows in (points_x, points_y, selector)]
    witness = [interpolate_rows(list(rows)) for rows in (bits, key_counts, sums_x, sums_y)]
    ring_commitments = [commit(column) for column in fixed]
    witness_commitments = [commit(column) for column in witness]

    result = suite.combine([(keys[index], 1), (blinding_base, blinding)])
    transcript = Transcript(suite.suite_id)
    transcript.absorb(b"vk", srs()[1] + encode_uncompressed(ring_commitments))
    transcript.absorb(b"instance", encode_scalars(suite.to_affine(result)))
    transcript.absorb(b"committed_cols", encode_uncompressed(witness_commitments))
    alphas = [transcript.challenge(b"constraints_aggregation") for _ in range(7)]

    root = root_of_unity(size)
    first_selector = interpolate_rows([1])
    last_selector = interpolate_rows([0] * last_row + [1])
    seed_x, seed_y = suite.to_affine(seed)
    end_x, end_y = suite.to_affine(suite.curve.add(seed, result))
    coeff_a = suite.curve.coeff_a

    # The constraints have a degree below `4 * size`.
    wide_root = root_of_unity(4 * size)
    wide_columns = [
        fft(column + [0] * (3 * size), wide_root)
        for column in fixed + witness + [first_selector, last_selector]
    ]
    wide_rows = list(zip(*wide_columns))
    constraints = []
    for row, values in enumerate(wide_rows):
        px, py, selected, bit, count, x, y, is_first, is_last = values
        *_, next_count, next_x, next_y, _, _ = wide_rows[(row + 4) % len(wide_rows)]
        not_last = pow(wide_root, row, MODULUS) - pow(root, last_row, MODULUS)
        add_x = next_x * (y * py + coeff_a * x * px) - x * y - px * py
        add_y = next_y * (x * py - px * y) - x * y + px * py
        terms = [
            (next_count - count - bit * selected) * not_last,
            (bit * add_x + (1 - bit) * (next_x - x)) * not_last,
            (bit * add_y + (1 - bit) * (next_y - y)) * not_last,
            bit * (1 - bit),
            (x - seed_x) * is_first + (x - end_x) * is_last,
            (y - seed_y) * is_first + (y - end_y) * is_last,
            count * is_first + (count - 1) * is_last,
        ]
        constraints.append(sum(alpha * term for alpha, term in zip(alphas, terms)) % MODULUS)
    numerator = interpolate(constraints)
    for row in range(size - BLINDING_ROWS, size):
        numerator = combine([[0] + numerator, numerator], [1, -pow(root, row, MODULUS)])
    quotient = divide_by_vanishing(numerator, size)
    quotient_commitment = commit(quotient)

    transcript.absorb(b"quotient", encode_uncompressed([quotient_commitment]))
    zeta = transcript.challenge(b"evaluation_point")
    evaluations = [evaluate(column, zeta) for column in fixed + witness]
    px, py, _, bit, _, x, y = evaluations
    not_last = zeta - pow(root, last_row, MODULUS)
    next_weights = [
        alphas[0] * not_last,
        alphas[1] * not_last * (bit * (y * py + coeff_a * x * px) + 1 - bit),
        alphas[2] * not_last * (bit * (x * py - px * y) + 1 - bit),
    ]
    linearization = combine(witness[1:], next_weights)
    next_zeta = zeta * root % MODULUS
    next_evaluation = evaluate(linearization, next_zeta)

    transcript.absorb(b"register_evaluations", encode_scalars(evaluations))
    transcript.absorb(b"shifted_linearization_evaluation", encode_scalars([next_evaluation]))
    nus = [transcript.challenge(b"kzg_aggregation") for _ in range(8)]
    openings = [
        open_at(combine(fixed + witness + [quotient], nus), zeta),
        open_at(linearization, next_zeta),
    ]
    proof = encode_compressed(witness_commitments) + encode_scalars(evaluations)
    proof += encode_compressed([quotient_commitment]) + encode_scalars([next_evaluation])
    proof += encode_compressed(openings)
    return encode_compressed(ring_commitments), proof
