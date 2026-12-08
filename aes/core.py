from functools import lru_cache

from aes.gf import gmul, xtime


def inverse(a):
    if a == 0:
        return 0
    for b in range(1, 256):
        if gmul(a, b) == 1:
            return b


def rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def affine(b):
    return b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63


SBOX = [affine(inverse(x)) for x in range(256)]
INV_SBOX = [SBOX.index(y) for y in range(256)]


@lru_cache(maxsize=32)
def expand_key(key):
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        temp = words[i - 1][:]
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= rcon
            rcon = xtime(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], temp)])
    return tuple(
        bytes(b for w in words[r * 4 : r * 4 + 4] for b in w) for r in range(11)
    )


def sub_bytes(s):
    return [SBOX[b] for b in s]


def shift_rows(s):
    return [s[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]


def mix_column(col):
    a, b, c, d = col
    return [
        gmul(a, 2) ^ gmul(b, 3) ^ c ^ d,
        a ^ gmul(b, 2) ^ gmul(c, 3) ^ d,
        a ^ b ^ gmul(c, 2) ^ gmul(d, 3),
        gmul(a, 3) ^ b ^ c ^ gmul(d, 2),
    ]


def mix_columns(s):
    return [x for c in range(4) for x in mix_column(s[4 * c : 4 * c + 4])]


def add_round_key(s, round_key):
    return [a ^ b for a, b in zip(s, round_key)]


def encrypt_block(key, block):
    round_keys = expand_key(key)
    s = add_round_key(list(block), round_keys[0])
    for r in range(1, 10):
        s = sub_bytes(s)
        s = shift_rows(s)
        s = mix_columns(s)
        s = add_round_key(s, round_keys[r])
    s = sub_bytes(s)
    s = shift_rows(s)
    s = add_round_key(s, round_keys[10])
    return bytes(s)
