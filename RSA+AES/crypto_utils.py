# crypto_utils.py
"""
Handles:
- RSA sign / verify
- AES key generation, encrypt, decrypt
- Hybrid encryption: AES for data + RSA for AES key
"""

import os
import base64

from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.backends import default_backend


# ========= RSA SIGN / VERIFY ========= #

def sign_message(plaintext: str, private_key) -> str:
    """
    Sign the plaintext using the sender's private RSA key.
    Returns Base64-encoded signature.
    """
    plaintext_bytes = plaintext.encode("utf-8")

    signature = private_key.sign(
        plaintext_bytes,
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    return base64.b64encode(signature).decode("utf-8")


def verify_signature(plaintext: str, signature_b64: str, public_key) -> bool:
    """
    Verify the signature for a plaintext using the sender's public RSA key.
    Returns True if signature is valid, False otherwise.
    """
    plaintext_bytes = plaintext.encode("utf-8")
    signature = base64.b64decode(signature_b64.encode("utf-8"))

    try:
        public_key.verify(
            signature,
            plaintext_bytes,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


# ========= AES HELPERS ========= #

def generate_aes_key_iv(key_size_bits: int = 256):
    """
    Generate a random AES key and IV.
    - key_size_bits: 128, 192, or 256.
    For CBC mode we use 16-byte (128-bit) IV.
    """
    if key_size_bits not in (128, 192, 256):
        raise ValueError("AES key size must be 128, 192, or 256 bits")

    key_bytes_len = key_size_bits // 8  # 256 bits -> 32 bytes
    key = os.urandom(key_bytes_len)
    iv = os.urandom(16)  # AES block size is 16 bytes (128 bits)
    return key, iv


def aes_encrypt(plaintext: str, key: bytes, iv: bytes) -> bytes:
    """
    Encrypt plaintext using AES-CBC with PKCS7 padding.
    Returns ciphertext bytes.
    """
    plaintext_bytes = plaintext.encode("utf-8")

    # Pad to AES block size (128 bits)
    padder = sym_padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext_bytes) + padder.finalize()

    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    return ciphertext


def aes_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> str:
    """
    Decrypt ciphertext bytes using AES-CBC with PKCS7 unpadding.
    Returns plaintext string.
    """
    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    # Remove padding
    unpadder = sym_padding.PKCS7(128).unpadder()
    plaintext_bytes = unpadder.update(padded_plaintext) + unpadder.finalize()

    return plaintext_bytes.decode("utf-8")


# ========= HYBRID RSA + AES ========= #

def hybrid_encrypt(plaintext: str, receiver_public_key) -> dict:
    """
    Hybrid encryption:
    - Generate random AES key + IV
    - AES-encrypt the plaintext
    - RSA-encrypt the AES key with receiver's public key

    Returns a dict with Base64-encoded:
    {
        "enc_aes_key": ...,
        "iv": ...,
        "ciphertext": ...
    }
    """
    # 1. Generate AES key + IV
    aes_key, iv = generate_aes_key_iv(256)  # AES-256

    # 2. AES encrypt plaintext
    ciphertext_bytes = aes_encrypt(plaintext, aes_key, iv)

    # 3. RSA encrypt AES key
    enc_aes_key_bytes = receiver_public_key.encrypt(
        aes_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        ),
    )

    # 4. Convert to Base64 for JSON storage
    enc_aes_key_b64 = base64.b64encode(enc_aes_key_bytes).decode("utf-8")
    iv_b64 = base64.b64encode(iv).decode("utf-8")
    ciphertext_b64 = base64.b64encode(ciphertext_bytes).decode("utf-8")

    return {
        "enc_aes_key": enc_aes_key_b64,
        "iv": iv_b64,
        "ciphertext": ciphertext_b64,
    }


def hybrid_decrypt(enc_aes_key_b64: str, iv_b64: str,
                   ciphertext_b64: str, receiver_private_key) -> str:
    """
    Reverse of hybrid_encrypt:
    - RSA-decrypt AES key using receiver's private key
    - AES-decrypt ciphertext using recovered AES key + IV
    Returns plaintext string.
    """
    # Decode Base64 values
    enc_aes_key_bytes = base64.b64decode(enc_aes_key_b64.encode("utf-8"))
    iv = base64.b64decode(iv_b64.encode("utf-8"))
    ciphertext_bytes = base64.b64decode(ciphertext_b64.encode("utf-8"))

    # 1. RSA-decrypt AES key
    aes_key = receiver_private_key.decrypt(
        enc_aes_key_bytes,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        ),
    )

    # 2. AES-decrypt ciphertext
    plaintext = aes_decrypt(ciphertext_bytes, aes_key, iv)
    return plaintext
