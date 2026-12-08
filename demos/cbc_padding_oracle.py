import itertools
import os

from aes.cbc import cbc_decrypt, cbc_encrypt, unpad


class Server:
    def __init__(self, key):
        self.key = key
        self.questions = 0

    def padding_ok(self, data):
        self.questions += 1
        try:
            cbc_decrypt(self.key, data)
            return True
        except ValueError:
            return False


def crack_block(server, previous, block):
    intermediate = [0] * 16

    for position in range(15, -1, -1):
        padding_value = 16 - position
        forged = bytearray(16)
        for j in range(position + 1, 16):
            forged[j] = intermediate[j] ^ padding_value

        for guess in range(256):
            forged[position] = guess
            if not server.padding_ok(bytes(forged) + block):
                continue

            if position == 15:
                forged[14] ^= 1
                lucky_match = not server.padding_ok(bytes(forged) + block)
                forged[14] ^= 1
                if lucky_match:
                    continue

            intermediate[position] = guess ^ padding_value
            break

    return bytes(i ^ p for i, p in zip(intermediate, previous))


key = os.urandom(16)
server = Server(key)

secret = b"the exam answers are in the blue folder"
data = cbc_encrypt(key, secret)

blocks = [data[i : i + 16] for i in range(0, len(data), 16)]
recovered = b""
for previous, block in itertools.pairwise(blocks):
    recovered += crack_block(server, previous, block)
    print("so far:", recovered)

recovered = unpad(recovered)
print()
print("recovered:", recovered)
print("matches the secret:", recovered == secret)
print("questions asked:", server.questions, "- the attacker never touched the key")
