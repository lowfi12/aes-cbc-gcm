import os

from aes.cbc import xor
from aes.gcm import gcm_encrypt

key = os.urandom(16)
iv = os.urandom(12)

first = b"meeting moved to 18:00, room 204"
second = b"the wifi password is hunter2!!!!"

c1 = gcm_encrypt(key, iv, first)[:-16]
c2 = gcm_encrypt(key, iv, second)[:-16]

print("c1 xor c2 == p1 xor p2:", xor(c1, c2) == xor(first, second))

recovered = xor(xor(c1, c2), first)
print("attacker knows the first message and recovers the second without the key:")
print("   ", recovered)
