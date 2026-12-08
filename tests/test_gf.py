from aes.gf import gmul, xtime


def test_fips_examples():
    assert gmul(0x57, 0x83) == 0xC1
    assert gmul(0x57, 0x13) == 0xFE


def test_xtime_chain():
    assert xtime(0x57) == 0xAE
    assert xtime(0xAE) == 0x47
    assert xtime(0x47) == 0x8E
    assert xtime(0x8E) == 0x07


def test_multiply_by_one():
    for x in range(256):
        assert gmul(x, 1) == x


def test_order_does_not_matter_and_stays_a_byte():
    for a in range(256):
        for b in range(256):
            r = gmul(a, b)
            assert r == gmul(b, a)
            assert 0 <= r <= 255
