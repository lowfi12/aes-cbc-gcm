import os
import random

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aes.gcm import gcm_decrypt, gcm_encrypt, inc32


def test_nist_case_1_empty_message():
    key = bytes(16)
    iv = bytes(12)
    assert gcm_encrypt(key, iv, b"").hex() == "58e2fccefa7e3061367f1d57a4e7455a"


def test_nist_case_2_one_zero_block():
    key = bytes(16)
    iv = bytes(12)
    out = gcm_encrypt(key, iv, bytes(16))
    assert out[:16].hex() == "0388dace60b6a392f328c2b971b2fe78"
    assert out[16:].hex() == "ab6e47d42cec13bdf53a67b21257bddf"


def test_inc32_only_touches_last_four_bytes():
    assert inc32(b"\xaa" * 12 + b"\x00\x00\x00\x01") == b"\xaa" * 12 + b"\x00\x00\x00\x02"
    assert inc32(b"\xaa" * 12 + b"\xff\xff\xff\xff") == b"\xaa" * 12 + b"\x00\x00\x00\x00"


def test_matches_library():
    for _ in range(50):
        key = os.urandom(16)
        iv = os.urandom(12)
        plaintext = os.urandom(random.randint(0, 200))
        aad = os.urandom(random.randint(0, 50))
        expected = AESGCM(key).encrypt(iv, plaintext, aad)
        assert gcm_encrypt(key, iv, plaintext, aad) == expected
        assert gcm_decrypt(key, iv, expected, aad) == plaintext


def test_any_flipped_bit_is_rejected():
    key = os.urandom(16)
    iv = os.urandom(12)
    aad = b"header"
    data = gcm_encrypt(key, iv, b"amount=0100;user=eri", aad)
    for i in range(len(data)):
        tampered = bytearray(data)
        tampered[i] ^= 1
        with pytest.raises(ValueError):
            gcm_decrypt(key, iv, bytes(tampered), aad)
    with pytest.raises(ValueError):
        gcm_decrypt(key, iv, data, b"Header")


def test_rejects_wrong_iv_length():
    with pytest.raises(ValueError):
        gcm_encrypt(bytes(16), bytes(16), b"hi")