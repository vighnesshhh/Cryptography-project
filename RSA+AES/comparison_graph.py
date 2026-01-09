# comparison_graph.py
"""
Compare RSA-only vs Hybrid RSA+AES encryption times
and plot a graph.

You can use the generated graph in your report/PPT
to show why hybrid is more practical.
"""

import os
import time
import base64
import string
import random

import matplotlib.pyplot as plt

from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.backends import default_backend


# ========= Helper: random plaintext ========= #

def random_text(length: int) -> str:
    chars = string.ascii_letters + string.digits + " "
    return "".join(random.choice(chars) for _ in range(length))


# ========= RSA key generation ========= #

def generate_rsa_keypair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key


# ========= RSA-only encryption ========= #

def rsa_only_encrypt(plaintext: str, public_key) -> bytes:
    """
    Encrypt plaintext directly using RSA-OAEP.
    NOTE: plaintext length must be within RSA limit (~190 bytes for 2048-bit RSA with SHA-256 OAEP).
    """
    plaintext_bytes = plaintext.encode("utf-8")
    ciphertext = public_key.encrypt(
        plaintext_bytes,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        ),
    )
    return ciphertext


# ========= AES (for hybrid) ========= #

def generate_aes_key_iv(key_size_bits: int = 256):
    if key_size_bits not in (128, 192, 256):
        raise ValueError("AES key size must be 128, 192, or 256 bits")
    key_len = key_size_bits // 8
    key = os.urandom(key_len)
    iv = os.urandom(16)  # 16 bytes = 128-bit IV for CBC
    return key, iv


def aes_encrypt(plaintext: str, key: bytes, iv: bytes) -> bytes:
    plaintext_bytes = plaintext.encode("utf-8")

    # PKCS7 padding
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext_bytes) + padder.finalize()

    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return ciphertext


# ========= Hybrid encryption ========= #

def hybrid_encrypt(plaintext: str, public_key) -> dict:
    """
    Hybrid:
    - Generate AES key + IV
    - AES-encrypt plaintext
    - RSA-encrypt AES key
    """
    aes_key, iv = generate_aes_key_iv(256)
    ciphertext_bytes = aes_encrypt(plaintext, aes_key, iv)

    enc_aes_key = public_key.encrypt(
        aes_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        ),
    )

    return {
        "enc_aes_key": base64.b64encode(enc_aes_key).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext_bytes).decode("utf-8"),
    }


# ========= Benchmark helpers ========= #

def measure_time(func, *args, repeats: int = 50):
    """
    Measure average time (in milliseconds) for calling func(*args).
    """
    start = time.perf_counter()
    for _ in range(repeats):
        func(*args)
    end = time.perf_counter()
    avg_seconds = (end - start) / repeats
    return avg_seconds * 1000.0  # ms


def main():
    # Generate single RSA keypair for all tests
    private_key, public_key = generate_rsa_keypair()

    # Message sizes in bytes that are safe for RSA-only with OAEP + SHA-256
    message_sizes = [16, 64, 128, 180]  # all < ~190 bytes limit

    rsa_times = []
    hybrid_times = []

    print("Benchmarking... (this may take a few seconds)")
    for size in message_sizes:
        plaintext = random_text(size)

        # Measure RSA-only encryption time
        rsa_time_ms = measure_time(rsa_only_encrypt, plaintext, public_key, repeats=50)
        rsa_times.append(rsa_time_ms)

        # Measure Hybrid RSA+AES encryption time
        hybrid_time_ms = measure_time(hybrid_encrypt, plaintext, public_key, repeats=50)
        hybrid_times.append(hybrid_time_ms)

        print(f"Size {size} bytes -> RSA-only: {rsa_time_ms:.3f} ms, Hybrid: {hybrid_time_ms:.3f} ms")

    # ========= Plotting ========= #

    plt.figure()
    plt.plot(message_sizes, rsa_times, marker="o", label="RSA-only encryption")
    plt.plot(message_sizes, hybrid_times, marker="o", label="Hybrid RSA+AES encryption")

    plt.xlabel("Message size (bytes)")
    plt.ylabel("Average encryption time (ms)")
    plt.title("RSA-only vs Hybrid RSA+AES Encryption Time")
    plt.legend()
    plt.grid(True)

    plt.tight_layout()
    plt.show()


if __name__ == "__main__":
    main()
