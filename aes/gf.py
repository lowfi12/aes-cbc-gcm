def xtime(a):
    a<<=1
    if a & 0x100:
        a ^= 0x11b
    return a

def gmul (a,b):
    result = 0 
    while b:
        if b & 1: 
            result ^= a
        a = xtime(a)
        b >>= 1
    return result

