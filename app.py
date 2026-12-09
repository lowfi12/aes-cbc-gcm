import os

from flask import Flask, jsonify, render_template, request

from aes import trace
from aes.cbc import cbc_decrypt, cbc_encrypt, cbc_encrypt_raw, pad
from aes.core import encrypt_block
from aes.gcm import compute_tag, gcm_decrypt, gcm_encrypt, setup
from aes.util import xor

app = Flask(__name__)


def text(name, limit=200):
    value = request.json.get(name, "").encode()
    if len(value) > limit:
        raise ValueError(f"{name} is too long, keep it under {limit} characters")
    return value


def hex_field(name, size):
    raw = request.json.get(name, "").replace(" ", "")
    try:
        value = bytes.fromhex(raw)
    except ValueError:
        raise ValueError(f"{name} must be written in hex: only 0-9 and a-f") from None
    if len(value) != size:
        raise ValueError(f"{name} must be {size} bytes ({size * 2} hex characters)")
    return value


def readable(data):
    return data.decode("utf-8", errors="replace")


@app.errorhandler(ValueError)
def bad_input(error):
    return jsonify(error=str(error)), 400


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/random")
def random_bytes():
    return jsonify(value=os.urandom(int(request.json["size"])).hex())


@app.post("/api/aes")
def aes():
    key = hex_field("key", 16)
    if request.json.get("block_hex"):
        block = hex_field("block_hex", 16)
    else:
        block = text("block", 16).ljust(16, b"\x00")
    steps = trace.aes_steps(key, block)
    real = encrypt_block(key, block).hex()
    return jsonify(
        steps=steps,
        block=block.hex(),
        ciphertext=real,
        matches=steps[-1]["state"] == real,
    )


@app.post("/api/cbc")
def cbc():
    key = hex_field("key", 16)
    iv = hex_field("iv", 16)
    message = text("message")
    result = trace.cbc_steps(key, iv, message)
    result["matches"] = (
        result["ciphertext"] == cbc_encrypt_raw(key, iv, pad(message)).hex()
    )
    result["decrypted"] = readable(
        cbc_decrypt(key, iv + bytes.fromhex(result["ciphertext"]))
    )
    return jsonify(result)


@app.post("/api/gcm")
def gcm():
    key = hex_field("key", 16)
    iv = hex_field("iv", 12)
    message = text("message")
    aad = text("aad", 64)
    result = trace.gcm_steps(key, iv, message, aad)
    sealed = bytes.fromhex(result["ciphertext"] + result["tag"])
    result["matches"] = sealed == gcm_encrypt(key, iv, message, aad)
    result["decrypted"] = readable(gcm_decrypt(key, iv, sealed, aad))
    return jsonify(result)


@app.post("/api/tamper")
def tamper():
    message = text("message")
    position = int(request.json["position"])
    new_char = text("new_char", 1)
    if not 0 <= position < len(message) or len(new_char) != 1:
        raise ValueError(
            "pick a position inside the message and exactly one new character"
        )
    diff = message[position] ^ new_char[0]
    key = os.urandom(16)

    cbc_sent = cbc_encrypt(key, message)
    cbc_tampered = bytearray(cbc_sent)
    cbc_tampered[position] ^= diff
    cbc_result = cbc_decrypt(key, bytes(cbc_tampered))

    iv = os.urandom(12)
    gcm_sent = gcm_encrypt(key, iv, message)
    gcm_tampered = bytearray(gcm_sent)
    gcm_tampered[position] ^= diff
    h, j0 = setup(key, iv)
    expected_tag = compute_tag(key, h, j0, b"", bytes(gcm_tampered[:-16]))
    try:
        gcm_decrypt(key, iv, bytes(gcm_tampered))
        gcm_error = None
    except ValueError as error:
        gcm_error = str(error)

    return jsonify(
        original=message.hex(),
        position=position,
        cbc_sent=cbc_sent.hex(),
        cbc_tampered=bytes(cbc_tampered).hex(),
        cbc_result=cbc_result.hex(),
        gcm_sent=gcm_sent.hex(),
        gcm_tampered=bytes(gcm_tampered).hex(),
        received_tag=gcm_sent[-16:].hex(),
        expected_tag=expected_tag.hex(),
        gcm_error=gcm_error,
    )


@app.post("/api/nonce")
def nonce():
    first = text("first")
    second = text("second")
    length = min(len(first), len(second))
    if length == 0:
        raise ValueError("both messages need at least one character")
    first, second = first[:length], second[:length]

    key = os.urandom(16)
    iv = os.urandom(12)
    c1 = gcm_encrypt(key, iv, first)[:-16]
    c2 = gcm_encrypt(key, iv, second)[:-16]
    leaked = xor(c1, c2)
    recovered = xor(leaked, first)
    return jsonify(
        first=first.hex(),
        second=second.hex(),
        c1=c1.hex(),
        c2=c2.hex(),
        leaked=leaked.hex(),
        plain_xor=xor(first, second).hex(),
        recovered=recovered.hex(),
        recovered_text=readable(recovered),
    )


@app.post("/api/oracle")
def oracle():
    secret = text("secret", 64)
    if not secret:
        raise ValueError("type a secret first")
    key = os.urandom(16)
    data = cbc_encrypt(key, secret)
    return jsonify(
        ciphertext=data.hex(),
        found=trace.padding_oracle_steps(key, data),
        length=len(secret),
    )


if __name__ == "__main__":
    app.run(debug=True)
