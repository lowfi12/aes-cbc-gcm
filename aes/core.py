from aes.gf import gmul, xtime

def inverse(a):
    if a==0:
        return 0
    for b in range(1,256):
        if gmul(a,b)==1:
            return b

def rot18(x,n):
    return ((x << n) | (x >> (8-n))) & 0xFF

def affine (b):
    return b ^ rot18(b,1) ^ rot18(b,2) ^ rot18(b,3) ^ rot18(b,4) ^ 0x63

SBOX = [affine(inverse(x)) for x in range(256)]
INV_SBOX=[SBOX.index(y) for y in range(256)]

def expand_key(key):
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        temp = words[i - 1][:]
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= rcon
            rcon = xtime(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], temp)])
    return [bytes(b for w in words[r * 4:r * 4 + 4] for b in w) for r in range(11)]