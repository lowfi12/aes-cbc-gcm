from itertools import pairwise

from aes.cbc import cbc_decrypt, pad
from aes.core import (
    add_round_key,
    encrypt_block,
    expand_key,
    mix_columns,
    shift_rows,
    sub_bytes,
)
from aes.gcm import gf128_mul, inc32, setup, zero_pad
from aes.util import xor


def aes_steps(key, block):
    round_keys = expand_key(key)
    s = list(block)
    steps = [{"round": 0, "name": "Input", "state": bytes(s).hex()}]

    s = add_round_key(s, round_keys[0])
    steps.append(
        {
            "round": 0,
            "name": "AddRoundKey",
            "state": bytes(s).hex(),
            "key": round_keys[0].hex(),
        }
    )

    for r in range(1, 11):
        s = sub_bytes(s)
        steps.append({"round": r, "name": "SubBytes", "state": bytes(s).hex()})
        s = shift_rows(s)
        steps.append({"round": r, "name": "ShiftRows", "state": bytes(s).hex()})
        if r < 10:
            s = mix_columns(s)
            steps.append({"round": r, "name": "MixColumns", "state": bytes(s).hex()})
        s = add_round_key(s, round_keys[r])
        steps.append(
            {
                "round": r,
                "name": "AddRoundKey",
                "state": bytes(s).hex(),
                "key": round_keys[r].hex(),
            }
        )

    return steps


def cbc_steps(key, iv, plaintext):
    padded = pad(plaintext)
    blocks = []
    previous = iv
    for i in range(0, len(padded), 16):
        plain = padded[i : i + 16]
        mixed = xor(plain, previous)
        cipher = encrypt_block(key, mixed)
        blocks.append(
            {
                "plain": plain.hex(),
                "previous": previous.hex(),
                "mixed": mixed.hex(),
                "cipher": cipher.hex(),
            }
        )
        previous = cipher

    ciphertext = b"".join(bytes.fromhex(b["cipher"]) for b in blocks)
    return {
        "plaintext": plaintext.hex(),
        "padding": len(padded) - len(plaintext),
        "padded": padded.hex(),
        "iv": iv.hex(),
        "blocks": blocks,
        "ciphertext": ciphertext.hex(),
    }


def gcm_steps(key, iv, plaintext, aad=b""):
    h, j0 = setup(key, iv)

    chunks = []
    counter = inc32(j0)
    for i in range(0, len(plaintext), 16):
        plain = plaintext[i : i + 16]
        keystream = encrypt_block(key, counter)
        cipher = xor(plain, keystream[: len(plain)])
        chunks.append(
            {
                "counter": counter.hex(),
                "keystream": keystream.hex(),
                "plain": plain.hex(),
                "cipher": cipher.hex(),
            }
        )
        counter = inc32(counter)
    ciphertext = b"".join(bytes.fromhex(c["cipher"]) for c in chunks)

    aad_bits = (len(aad) * 8).to_bytes(8, "big")
    ciphertext_bits = (len(ciphertext) * 8).to_bytes(8, "big")
    labelled = []
    for label, data in [("AAD", zero_pad(aad)), ("Ciphertext", zero_pad(ciphertext))]:
        labelled += [(label, data[i : i + 16]) for i in range(0, len(data), 16)]
    labelled.append(("Lengths", aad_bits + ciphertext_bits))

    ghash = []
    y = bytes(16)
    for label, block in labelled:
        y = gf128_mul(xor(y, block), h)
        ghash.append({"label": label, "block": block.hex(), "y": y.hex()})

    mask = encrypt_block(key, j0)
    tag = xor(mask, y)
    return {
        "h": h.hex(),
        "j0": j0.hex(),
        "chunks": chunks,
        "ghash": ghash,
        "mask": mask.hex(),
        "tag": tag.hex(),
        "ciphertext": ciphertext.hex(),
    }


def padding_oracle_steps(key, data):
    questions = 0

    def padding_ok(attempt):
        nonlocal questions
        questions += 1
        try:
            cbc_decrypt(key, attempt)
            return True
        except ValueError:
            return False

    found = []
    blocks = [data[i : i + 16] for i in range(0, len(data), 16)]
    for index, (previous, block) in enumerate(pairwise(blocks)):
        intermediate = [0] * 16
        for position in range(15, -1, -1):
            padding_value = 16 - position
            forged = bytearray(16)
            for j in range(position + 1, 16):
                forged[j] = intermediate[j] ^ padding_value

            for guess in range(256):
                forged[position] = guess
                if not padding_ok(bytes(forged) + block):
                    continue
                if position == 15:
                    forged[14] ^= 1
                    lucky_match = not padding_ok(bytes(forged) + block)
                    forged[14] ^= 1
                    if lucky_match:
                        continue
                intermediate[position] = guess ^ padding_value
                break

            found.append(
                {
                    "index": index * 16 + position,
                    "byte": intermediate[position] ^ previous[position],
                    "questions": questions,
                }
            )

    return found
