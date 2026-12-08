import pytest

from aes.util import xor


def test_xor():
    assert xor(b"\x0f\xf0", b"\xff\xff") == b"\xf0\x0f"


def test_xor_refuses_different_lengths():
    with pytest.raises(ValueError):
        xor(bytes(16), bytes(3))
