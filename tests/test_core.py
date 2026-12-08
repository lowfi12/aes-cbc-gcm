import os

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from aes.core import (
    INV_SBOX,
    SBOX,
    decrypt_block,
    encrypt_block,
    expand_key,
    inv_mix_column,
    inv_shift_rows,
    mix_column,
    shift_rows,
)


def test_sbox_known_values():
    assert SBOX[0x00] == 0x63
    assert SBOX[0x01] == 0x7C
    assert SBOX[0x53] == 0xED
    assert SBOX[0xFF] == 0x16


def test_sbox_uses_every_byte_once():
    assert sorted(SBOX) == list(range(256))


def test_inverse_undoes_sbox():
    for x in range(256):
        assert INV_SBOX[SBOX[x]] == x


def test_key_expansion_fips_a1():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    round_keys = expand_key(key)
    assert len(round_keys) == 11
    assert round_keys[0] == key
    assert round_keys[1].hex() == "a0fafe1788542cb123a339392a6c7605"
    assert round_keys[10].hex() == "d014f9a8c9ee2589e13f0cc8b6630ca6"


def test_shift_rows_moves_the_right_bytes():
    assert shift_rows(list(range(16))) == [
        0,
        5,
        10,
        15,
        4,
        9,
        14,
        3,
        8,
        13,
        2,
        7,
        12,
        1,
        6,
        11,
    ]


def test_mix_column_example():
    assert mix_column([0xDB, 0x13, 0x53, 0x45]) == [0x8E, 0x4D, 0xA1, 0xBC]


def test_encrypt_fips_c1():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert encrypt_block(key, plaintext).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"


def test_encrypt_matches_library():
    for _ in range(200):
        key = os.urandom(16)
        block = os.urandom(16)
        expected = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(block)
        assert encrypt_block(key, block) == expected


def test_inverse_steps_undo_the_forward_steps():
    state = list(range(16))
    assert inv_shift_rows(shift_rows(state)) == state
    for _ in range(100):
        col = list(os.urandom(4))
        assert inv_mix_column(mix_column(col)) == col


def test_decrypt_fips_c1():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    ciphertext = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    assert decrypt_block(key, ciphertext).hex() == "00112233445566778899aabbccddeeff"


def test_decrypt_undoes_encrypt():
    for _ in range(200):
        key = os.urandom(16)
        block = os.urandom(16)
        assert decrypt_block(key, encrypt_block(key, block)) == block


def test_rejects_wrong_key_size():
    for size in [0, 15, 17, 24, 32]:
        with pytest.raises(ValueError):
            encrypt_block(bytes(size), bytes(16))


def test_rejects_wrong_block_size():
    for size in [0, 15, 17]:
        with pytest.raises(ValueError):
            encrypt_block(bytes(16), bytes(size))
        with pytest.raises(ValueError):
            decrypt_block(bytes(16), bytes(size))


def test_bytearray_key_works():
    key = os.urandom(16)
    block = os.urandom(16)
    assert encrypt_block(bytearray(key), block) == encrypt_block(key, block)
