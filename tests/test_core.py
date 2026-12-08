from aes.core import SBOX, INV_SBOX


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