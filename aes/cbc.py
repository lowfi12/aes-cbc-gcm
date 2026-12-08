import os

from aes.core import decrypt_block, encrypt_block


def pad(data):
    missing = 16 - len(data) % 16
    return data + bytes([missing]) * missing


def unpad(data):
    if not data or len(data) % 16:
        raise ValueError("bad padding")
    n = data[-1]
    if n < 1 or n > 16 or data[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return data[:-n]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_encrypt_raw(key, iv, data):
    blocks = []
    previous = iv
    for i in range(0, len(data), 16):
        mixed = xor(data[i : i + 16], previous)
        previous = encrypt_block(key, mixed)
        blocks.append(previous)
    return b"".join(blocks)


def cbc_decrypt_raw(key, iv, data):
    blocks = []
    previous = iv
    for i in range(0, len(data), 16):
        block = data[i : i + 16]
        plain = xor(decrypt_block(key, block), previous)
        blocks.append(plain)
        previous = block
    return b"".join(blocks)


def cbc_encrypt(key, plaintext):
    iv = os.urandom(16)
    return iv + cbc_encrypt_raw(key, iv, pad(plaintext))


def cbc_decrypt(key, data):
    iv, ciphertext = data[:16], data[16:]
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("ciphertext length must be a multiple of 16")
    return unpad(cbc_decrypt_raw(key, iv, ciphertext))
