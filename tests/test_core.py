from aes.core import SBOX, INV_SBOX, expand_key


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