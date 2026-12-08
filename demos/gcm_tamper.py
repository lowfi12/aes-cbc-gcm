import os

from aes.gcm import ctr, gcm_decrypt, gcm_encrypt, inc32, setup

key = os.urandom(16)
iv = os.urandom(12)
message = b"amount=0100;user=eri"

data = bytearray(gcm_encrypt(key, iv, message))
print("original:  ", message)

position = message.index(b"0100")
data[position] ^= ord("0") ^ ord("9")

ciphertext = bytes(data[:-16])
_, j0 = setup(key, iv)
without_tag_check = ctr(key, inc32(j0), ciphertext)

try:
    gcm_decrypt(key, iv, bytes(data))
    print("decrypted anyway?? something is wrong")
except ValueError as error:
    print("real GCM decrypt:", error)
