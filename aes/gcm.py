import hmac

from aes.core import encrypt_block
from aes.util import xor

R = 0xE1 << 120
MAX_LENGTH = (2**32 - 2) * 16


def gf128_mul(x, y):
    x = int.from_bytes(x, "big")
    v = int.from_bytes(y, "big")
    z = 0
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v >>= 1
    return z.to_bytes(16, "big")


def zero_pad(data):
    return data + bytes(-len(data) % 16)


def ghash(h, aad, ciphertext):
    aad_bits = (len(aad) * 8).to_bytes(8, "big")
    ciphertext_bits = (len(ciphertext) * 8).to_bytes(8, "big")
    data = zero_pad(aad) + zero_pad(ciphertext) + aad_bits + ciphertext_bits

    y = bytes(16)
    for i in range(0, len(data), 16):
        y = gf128_mul(xor(y, data[i : i + 16]), h)
    return y


def inc32(block):
    counter = int.from_bytes(block[12:], "big")
    counter = (counter + 1) % 2**32
    return block[:12] + counter.to_bytes(4, "big")


def ctr(key, counter, data):
    blocks = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        keystream = encrypt_block(key, counter)
        blocks.append(xor(chunk, keystream[: len(chunk)]))
        counter = inc32(counter)
    return b"".join(blocks)


def setup(key, iv):
    if len(iv) != 12:
        raise ValueError("only 12-byte IVs are supported")
    h = encrypt_block(key, bytes(16))
    j0 = iv + b"\x00\x00\x00\x01"
    return h, j0


def compute_tag(key, h, j0, aad, ciphertext):
    return xor(encrypt_block(key, j0), ghash(h, aad, ciphertext))


def gcm_encrypt(key, iv, plaintext, aad=b""):
    if len(plaintext) > MAX_LENGTH:
        raise ValueError("message too long for GCM")
    h, j0 = setup(key, iv)
    ciphertext = ctr(key, inc32(j0), plaintext)
    tag = compute_tag(key, h, j0, aad, ciphertext)
    return ciphertext + tag


def gcm_decrypt(key, iv, data, aad=b""):
    if len(data) < 16:
        raise ValueError("ciphertext too short to contain a tag")
    h, j0 = setup(key, iv)
    ciphertext, tag = data[:-16], data[-16:]

    expected = compute_tag(key, h, j0, aad, ciphertext)
    if not hmac.compare_digest(tag, expected):
        raise ValueError("authentication failed")

    return ctr(key, inc32(j0), ciphertext)
