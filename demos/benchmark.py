import csv
import os
import statistics
import time

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aes.cbc import cbc_encrypt
from aes.gcm import gcm_encrypt

RUNS = 5
OURS_SIZE = 64 * 1024
LIBRARY_SIZE = 10 * 1024 * 1024

key = os.urandom(16)


def library_cbc(data):
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def library_gcm(data):
    return AESGCM(key).encrypt(os.urandom(12), data, None)


def ours_cbc(data):
    return cbc_encrypt(key, data)


def ours_gcm(data):
    return gcm_encrypt(key, os.urandom(12), data)


def measure(encrypt, size):
    data = os.urandom(size)
    times = []
    for _ in range(RUNS):
        start = time.perf_counter()
        encrypt(data)
        times.append(time.perf_counter() - start)
    seconds = statistics.median(times)
    return size / seconds / 1024 / 1024


cases = [
    ("ours", "CBC", ours_cbc, OURS_SIZE),
    ("ours", "GCM", ours_gcm, OURS_SIZE),
    ("library", "CBC", library_cbc, LIBRARY_SIZE),
    ("library", "GCM", library_gcm, LIBRARY_SIZE),
]

rows = []
print(f"{'impl':<10}{'mode':<6}{'size':>10}{'MB/s':>12}")
for impl, mode, encrypt, size in cases:
    speed = measure(encrypt, size)
    rows.append((impl, mode, size, round(speed, 4)))
    print(f"{impl:<10}{mode:<6}{size // 1024:>8} KB{speed:>12.3f}")

with open("results.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["implementation", "mode", "bytes", "mb_per_s"])
    writer.writerows(rows)

ours = {mode: speed for impl, mode, _, speed in rows if impl == "ours"}
library = {mode: speed for impl, mode, _, speed in rows if impl == "library"}
print()
for mode in ["CBC", "GCM"]:
    print(f"library is about {library[mode] / ours[mode]:,.0f}x faster at {mode}")
print("saved results.csv")
