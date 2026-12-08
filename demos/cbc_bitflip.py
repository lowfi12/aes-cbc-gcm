import os

from aes.cbc import cbc_decrypt, cbc_encrypt

key = os.urandom(16)
message = b"amount=0100;user=eri"

data = bytearray(cbc_encrypt(key, message))
print("original:  ", message)

position = message.index(b"0100")
data[position] ^= ord("0") ^ ord("9")

result = cbc_decrypt(key, bytes(data))
print("tampered:  ", result)
print("no error, the receiver has no idea the message was changed")
