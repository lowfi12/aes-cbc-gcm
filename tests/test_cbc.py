import os
import random

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from aes.cbc import cbc_decrypt, cbc_encrypt, cbc_encrypt_raw, pad, unpad


def library_encrypt(key, iv, plaintext):
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def library_decrypt(key, iv, ciphertext):
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def test_nist_sp800_38a_f21():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710"
    )
    expected = (
        "7649abac8119b246cee98e9b12e9197d"
        "5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516"
        "3ff1caa1681fac09120eca307586e1a7"
    )
    assert cbc_encrypt_raw(key, iv, plaintext).hex() == expected


def test_padding():
    assert pad(b"") == b"\x10" * 16
    assert pad(b"A" * 15) == b"A" * 15 + b"\x01"
    assert pad(b"A" * 16) == b"A" * 16 + b"\x10" * 16
    for length in range(50):
        data = os.urandom(length)
        assert unpad(pad(data)) == data


def test_bad_padding_raises():
    for bad in [
        b"A" * 15 + b"\x00",
        b"A" * 15 + b"\x11",
        b"A" * 14 + b"\x01\x02",
        b"A" * 10,
    ]:
        with pytest.raises(ValueError):
            unpad(bad)


def test_our_encrypt_library_decrypt():
    for _ in range(50):
        key = os.urandom(16)
        plaintext = os.urandom(random.randint(0, 200))
        data = cbc_encrypt(key, plaintext)
        assert library_decrypt(key, data[:16], data[16:]) == plaintext


def test_library_encrypt_our_decrypt():
    for length in range(50):
        key = os.urandom(16)
        iv = os.urandom(16)
        plaintext = os.urandom(length)
        ciphertext = library_encrypt(key, iv, plaintext)
        assert cbc_decrypt(key, iv + ciphertext) == plaintext
