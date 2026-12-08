from aes.gf import gmul 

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