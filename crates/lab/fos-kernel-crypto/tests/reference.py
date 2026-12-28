"""The primitives of `fos-kernel-crypto` a second time (`fos-ihggk`), written from their
specifications with Python's big integers and `hashlib`, so that no limb arithmetic is shared.

Prints one case per line: the primitive, its inputs and last the right answer, all in hex and `-`
for no bytes. `vectors.rs` compares the crate with every line. The seed is fixed; an argument
replaces it.
"""
import hashlib
import hmac
import random
import sys
from struct import pack, unpack

RANDOM = random.Random(sys.argv[1] if len(sys.argv) > 1 else "fos-ihggk")
some = RANDOM.randbytes


def case(name, *fields):
    print(name, *(field.hex() or "-" for field in fields))


def number(raw):
    return int.from_bytes(raw, "little")


def raw32(n):
    return n.to_bytes(32, "little")


# HMAC (RFC 2104) and HKDF (RFC 5869) with SHA-256.
def extract(salt, ikm):
    return hmac.digest(salt or bytes(32), ikm, "sha256")


def expand(prk, info, size):
    out = last = b""
    for n in range(1, -(-size // 32) + 1):
        last = hmac.digest(prk, last + info + bytes([n]), "sha256")
        out += last
    return out[:size]


# ChaCha20, Poly1305 and their AEAD (RFC 8439). BLAKE3 mixes the same words with other rotations.
MIXED = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)]
MIXED += [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]


def left(word, by):
    word &= 0xFFFFFFFF
    return (word << by | word >> (32 - by)) & 0xFFFFFFFF


def chacha20_block(key, counter, nonce):
    start = unpack("<16I", b"expand 32-byte k" + key + pack("<I", counter) + nonce)
    s = list(start)
    for _ in range(10):
        for a, b, c, d in MIXED:
            for by_d, by_b in (16, 12), (8, 7):
                s[a] += s[b]
                s[d] = left(s[d] ^ s[a], by_d)
                s[c] += s[d]
                s[b] = left(s[b] ^ s[c], by_b)
    return pack("<16I", *((x + y) & 0xFFFFFFFF for x, y in zip(s, start)))


def chacha20(key, counter, nonce, message):
    stream = b"".join(chacha20_block(key, counter + n, nonce) for n in range(-(-len(message) // 64)))
    return bytes(x ^ y for x, y in zip(message, stream))


CLAMP, Q = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF, 2**130 - 5


def poly1305(key, message):
    r, total = number(key[:16]) & CLAMP, 0
    for at in range(0, len(message), 16):
        total = (total + number(message[at:at + 16] + b"\1")) * r % Q
    return ((total + number(key[16:])) % 2**128).to_bytes(16, "little")


def seal(key, nonce, aad, message):
    sealed = chacha20(key, 1, nonce, message)
    signed = b"".join(part + bytes(-len(part) % 16) for part in (aad, sealed))
    signed += pack("<QQ", len(aad), len(sealed))
    return sealed + poly1305(chacha20_block(key, 0, nonce)[:32], signed)


# X25519 (RFC 7748).
P = 2**255 - 19


def clamped(scalar):
    return number(scalar) & ~7 & (2**255 - 1) | 2**254


def x25519(scalar, u):
    return raw32(ladder(clamped(scalar), number(u) % 2**255 % P))


def ladder(k, u):
    x2, z2, x3, z3 = 1, 0, u, 1
    for bit in range(254, -1, -1):
        swap = k >> bit & 1
        if swap:
            x2, z2, x3, z3 = x3, z3, x2, z2
        a, b = x2 + z2, x2 - z2
        da, cb = (x3 - z3) * a, (x3 + z3) * b
        x3, z3 = (da + cb) ** 2 % P, u * (da - cb) ** 2 % P
        aa, bb = a * a % P, b * b % P
        x2, z2 = aa * bb % P, (aa - bb) * (aa + 121665 * (aa - bb)) % P
        if swap:
            x2, z2, x3, z3 = x3, z3, x2, z2
    return x2 * pow(z2, P - 2, P) % P


# Ed25519 (RFC 8032). The crate also refuses keys and signature points of small order.
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
ZERO = (0, 1, 1, 0)


def add(p, q):
    a, b = (p[1] - p[0]) * (q[1] - q[0]) % P, (p[1] + p[0]) * (q[1] + q[0]) % P
    c, d = 2 * p[3] * q[3] * D % P, 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def times(n, p):
    q = ZERO
    while n:
        if n & 1:
            q = add(q, p)
        p, n = add(p, p), n >> 1
    return q


def same(p, q):
    return (p[0] * q[2] - q[0] * p[2]) % P == 0 == (p[1] * q[2] - q[1] * p[2]) % P


def small(p):
    return same(times(8, p), ZERO)


def packed(p):
    z = pow(p[2], -1, P)
    return raw32(p[1] * z % P | (p[0] * z % P & 1) << 255)


def root(square):
    x = pow(square, (P + 3) // 8, P)
    if (x * x - square) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    return None if (x * x - square) % P else x


def point(raw):
    y, sign = number(raw) % 2**255, raw[31] >> 7
    if y >= P:
        return None
    x = root((y * y - 1) * pow(D * y * y + 1, -1, P) % P)
    if x is None or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE = point(raw32(4 * pow(5, -1, P) % P))


def challenge(r, key, message):
    return number(hashlib.sha512(r + key + message).digest()) % L


def verdict(key, message, signature):
    """0 for a good signature, or the place of the crate's `VerifyError`, counted from 1."""
    r_raw, s = signature[:32], number(signature[32:])
    if s >= L:
        return 2
    a = point(key)
    if a is None or small(a):
        return 1
    r = point(r_raw)
    if r is None or small(r):
        return 3
    right = add(r, times(challenge(r_raw, key, message), a))
    return 0 if same(times(s, BASE), right) else 4


# BLAKE3 (its paper, sections 2.1 to 2.6). A node is what `compress` takes.
IV = pack("<8I", *(int(2**32 * (prime**0.5 % 1)) for prime in (2, 3, 5, 7, 11, 13, 17, 19)))
ORDER = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
CHUNK_START, CHUNK_END, PARENT, ROOT, KEYED, CONTEXT, MATERIAL = (1 << n for n in range(7))


def compress(chain, block, counter, size, flags):
    s = list(unpack("<16I", chain + IV[:16] + pack("<QII", counter, size, flags)))
    words = unpack("<16I", block.ljust(64, b"\0"))
    for _ in range(7):
        for n, (a, b, c, d) in enumerate(MIXED):
            for word, by_d, by_b in (words[2 * n], 16, 20), (words[2 * n + 1], 24, 25):
                s[a] += s[b] + word
                s[d] = left(s[d] ^ s[a], by_d)
                s[c] += s[d]
                s[b] = left(s[b] ^ s[c], by_b)
        words = [words[n] for n in ORDER]
    s = [word & 0xFFFFFFFF for word in s]
    first = [x ^ y for x, y in zip(s, s[8:])]
    return pack("<16I", *first, *(x ^ y for x, y in zip(s[8:], unpack("<8I", chain))))


def node(message, key, flags, chunk):
    if len(message) <= 1024:
        blocks = [message[at:at + 64] for at in range(0, len(message), 64)] or [b""]
        chain = key
        for n, block in enumerate(blocks):
            ends = CHUNK_START * (n == 0) | CHUNK_END * (n == len(blocks) - 1)
            last = chain, block, chunk, len(block), flags | ends
            chain = compress(*last)[:32]
        return last
    cut = 1024
    while 2 * cut < len(message):
        cut *= 2
    parts = (message[:cut], chunk), (message[cut:], chunk + cut // 1024)
    below = b"".join(compress(*node(part, key, flags, at))[:32] for part, at in parts)
    return key, below, 0, 64, flags | PARENT


def blake3(message, size=32, key=IV, flags=0):
    chain, block, _, length, ends = node(message, key, flags, 0)
    blocks = range(-(-size // 64))
    return b"".join(compress(chain, block, n, length, ends | ROOT) for n in blocks)[:size]


# HPKE's base mode with X25519, HKDF-SHA256 and ChaCha20-Poly1305 (RFC 9180).
KEM, SUITE = b"KEM" + pack(">H", 0x20), b"HPKE" + pack(">3H", 0x20, 1, 3)


def labeled_extract(suite, salt, label, ikm):
    return extract(salt, b"HPKE-v1" + suite + label + ikm)


def labeled_expand(suite, prk, label, info, size):
    return expand(prk, pack(">H", size) + b"HPKE-v1" + suite + label + info, size)


def hpke(receiver, info, ikm):
    """The sender's public key, and the key, the first nonce and the exporter's secret."""
    secret = labeled_expand(KEM, labeled_extract(KEM, b"", b"dkp_prk", ikm), b"sk", b"", 32)
    enc = x25519(secret, raw32(9))
    shared = labeled_extract(KEM, b"", b"eae_prk", x25519(secret, receiver))
    shared = labeled_expand(KEM, shared, b"shared_secret", enc + receiver, 32)
    hashes = (b"psk_id_hash", b""), (b"info_hash", info)
    context = b"\0" + b"".join(labeled_extract(SUITE, b"", *what) for what in hashes)
    secret = labeled_extract(SUITE, shared, b"secret", b"")
    sizes = (b"key", 32), (b"base_nonce", 12), (b"exp", 32)
    return enc, *(labeled_expand(SUITE, secret, label, context, size) for label, size in sizes)


def cases():
    for size in [*range(260), 1000, 4096, 10007]:
        message = some(size)
        case("sha256", message, hashlib.sha256(message).digest())
        case("sha512", message, hashlib.sha512(message).digest())
    for size in 0, 1, 31, 32, 33, 63, 64, 65, 128, 200:
        for length in 0, 1, 55, 56, 64, 119, 300:
            key, message = some(size), some(length)
            case("hmac", key, message, hmac.digest(key, message, "sha256"))
            wanted = RANDOM.choice([1, 31, 32, 33, 64, 100, 255 * 32])
            info = some(length % 57)
            case("hkdf", key, message, info, expand(extract(key, message), info, wanted))

    sizes = [n * 64 + d for n in (0, 1, 2, 15) for d in (0, 1, 63)]
    sizes += [n * 1024 + d for n in (1, 2, 3, 4, 5, 7, 8, 16) for d in (0, 1)] + [31 * 1024, 65537]
    for size in sizes:
        message, key, context = some(size), some(32), f"fos-ihggk {size} context".encode()
        wanted = RANDOM.choice([32, 1, 63, 64, 65, 131, 200])
        material = blake3(context, flags=CONTEXT)
        case("blake3", b"", b"", message, blake3(message, wanted))
        case("blake3", key, b"", message, blake3(message, wanted, key, KEYED))
        case("blake3", b"", context, message, blake3(message, wanted, material, MATERIAL))

    for size in [*range(0, 200, 7), 63, 64, 65, 128, 1000]:
        key, nonce, message, aad = some(32), some(12), some(size), some(RANDOM.randrange(40))
        counter = RANDOM.choice([0, 1, 2**31, 2**32 - 1 - size // 64])
        case("chacha20", key, pack("<I", counter), nonce, message, chacha20(key, counter, nonce, message))
        case("aead", key, nonce, aad, message, seal(key, nonce, aad, message))

    # Sums at the edges of 2**130 - 5 and of 2**128, where a lost carry shows.
    full = b"\xff" * 16
    halves = bytes(16), full, b"\1" + bytes(15), b"\2" + bytes(15), b"\4" + bytes(15)
    blocks = bytes(16), full, *(bytes([low]) + full[1:] for low in (0xFA, 0xFB, 0xFC, 0xFE)), b"\5" + bytes(15)
    for n in range(500):
        r, s = (RANDOM.choice([*halves, some(16)]) for _ in range(2))
        message = b"".join(RANDOM.choice([*blocks, some(16)]) for _ in range(RANDOM.randrange(7)))
        message += RANDOM.choice([b"", b"", full[:n % 16], some(n % 16)])
        case("poly1305", r + s, message, poly1305(r + s, message))

    # Limbs hold a product as this small remainder plus the prime, and the last carries run through
    # all of them. Or one limb alone keeps it below the prime. Random inputs do not get there. So
    # these inputs are computed from the remainder.
    def remainders(limb, prime):
        lows = [*range(22), *range(2**limb - 6, 2**limb)]
        above = [n << limb | low for n in range(8) for low in lows]
        return above + [prime - (n << limb * k) for k in range(1, 5) for n in range(1, 41)]

    for wanted in remainders(26, Q):
        block = 0
        while block >> 128 != 1:
            key = some(32)
            block = wanted * pow(number(key[:16]) & CLAMP, -1, Q) % Q or 1 << 128
        message = block.to_bytes(17, "little")[:16]
        case("poly1305", key, message, poly1305(key, message))

    # A point of order 8, its multiples, and the same points as X25519 coordinates.
    tries = (point(raw32(y)) for y in range(2, 100))
    eighth = next(t for t in (times(L, p) for p in tries if p) if not same(times(4, t), ZERO))
    torsion = [times(n, eighth) for n in range(8)]

    edges = [0, 1, 2, 9, 2**255 - 1, 2**255, 2**256 - 1, *(n * P + d for n in (1, 2) for d in range(-2, 3))]
    edges += [2 ** (51 * n) - d for n in range(1, 5) for d in (0, 1, 19)]
    edges += [(z + y) * pow(z - y, P - 2, P) % P for _, y, z, _ in torsion]
    for u in edges:
        for scalar in bytes(32), b"\xff" * 32, some(32):
            case("x25519", scalar, raw32(u), x25519(scalar, raw32(u)))
    for _ in range(150):
        scalar, u = some(32), some(32)
        case("x25519", scalar, u, x25519(scalar, u))
    for wanted in remainders(51, P):
        if wanted and ladder(L, wanted) == 0:
            scalar = some(32)
            u = raw32(ladder(pow(clamped(scalar), -1, L), wanted))
            case("x25519", scalar, u, x25519(scalar, u))

    def judged(key, message, signature):
        case("ed25519", key, message, signature, bytes([verdict(key, message, signature)]))

    def signed(message, twist=ZERO):
        """A key, with a part of small order if `twist` is one, and its signature of `message`."""
        a, r = RANDOM.randrange(1, L), RANDOM.randrange(1, L)
        key, r_raw = packed(add(times(a, BASE), twist)), packed(times(r, BASE))
        return key, r_raw, (r + challenge(r_raw, key, message) * a) % L

    for size in range(60):
        message = some(size * 3)
        key, r_raw, s = signed(message)
        signature = r_raw + raw32(s)
        judged(key, message, signature)
        judged(key, message, r_raw + raw32(s + L))
        judged(key, message, r_raw + raw32(RANDOM.choice([0, 1, L - 1, L, L + 1, 2**253, 2**256 - 1])))
        whole = bytearray(key + signature)
        bit = RANDOM.randrange(len(whole) * 8)
        whole[bit // 8] ^= 1 << bit % 8
        judged(bytes(whole[:32]), message, bytes(whole[32:]))
        judged(some(32), message, signature)
        judged(key, message, some(32) + raw32(s))
        # The equation holds without its cofactor, so a twisted key passes for one message in 2 to 8.
        key, r_raw, s = signed(message, torsion[size % 8])
        judged(key, message, r_raw + raw32(s))
    message = b"edge"
    key, r_raw, s = signed(message)
    odd = [packed(p) for p in torsion] + [raw32(P + n) for n in range(19)] + [raw32(1), raw32(P - 1)]
    for raw in odd:
        for sign in 0, 0x80:
            raw = raw[:31] + bytes([raw[31] ^ sign])
            judged(raw, message, r_raw + raw32(s))
            judged(key, message, raw + raw32(s))
    for wanted in remainders(51, P):
        y = root(wanted + 1)
        if y is not None:
            judged(raw32(y), message, r_raw + raw32(s))

    for size in range(0, 200, 5):
        secret, ikm, info, aad = some(32), some(32 + size % 33), some(size), some(size % 21)
        receiver, first, second = x25519(secret, raw32(9)), some(size), some(200 - size)
        enc, key, nonce, exporter = hpke(receiver, info, ikm)
        after = nonce[:11] + bytes([nonce[11] ^ 1])
        out = enc + seal(key, nonce, aad, first) + seal(key, after, aad, second)
        out += labeled_expand(SUITE, exporter, b"sec", aad, 48)
        case("hpke", receiver, secret, info, ikm, aad, first, second, out)


cases()
