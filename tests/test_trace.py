import os

from aes.cbc import cbc_encrypt, cbc_encrypt_raw, pad
from aes.core import encrypt_block
from aes.gcm import gcm_encrypt
from aes.trace import aes_steps, cbc_steps, gcm_steps, padding_oracle_steps


def test_aes_steps_end_at_real_ciphertext():
    key = os.urandom(16)
    block = os.urandom(16)
    steps = aes_steps(key, block)
    assert len(steps) == 1 + 1 + 9 * 4 + 3
    assert steps[-1]["state"] == encrypt_block(key, block).hex()


def test_cbc_steps_match_real_cbc():
    for length in range(40):
        key = os.urandom(16)
        iv = os.urandom(16)
        plaintext = os.urandom(length)
        steps = cbc_steps(key, iv, plaintext)
        assert steps["ciphertext"] == cbc_encrypt_raw(key, iv, pad(plaintext)).hex()


def test_gcm_steps_match_real_gcm():
    for length in range(40):
        key = os.urandom(16)
        iv = os.urandom(12)
        plaintext = os.urandom(length)
        aad = os.urandom(length % 7)
        steps = gcm_steps(key, iv, plaintext, aad)
        real = gcm_encrypt(key, iv, plaintext, aad)
        assert steps["ciphertext"] + steps["tag"] == real.hex()


def test_padding_oracle_steps_recover_everything():
    key = os.urandom(16)
    secret = b"short secret"
    found = padding_oracle_steps(key, cbc_encrypt(key, secret))
    recovered = bytes(f["byte"] for f in sorted(found, key=lambda f: f["index"]))
    assert recovered == pad(secret)
