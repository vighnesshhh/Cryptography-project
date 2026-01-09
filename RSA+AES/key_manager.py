# key_manager.py
"""
Handles:
- RSA key generation
- Saving keys to 'keys/' directory
- Loading keys back from files
"""

from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

# Directory where keys will be stored
KEYS_DIR = Path("RSA+AES/keys")
KEYS_DIR.mkdir(exist_ok=True)


def generate_keys(username: str):
    """
    Generate an RSA public/private key pair for the given username
    and save them as PEM files.
    """
    username = username.strip().lower()

    # Generate private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048  # 2048 bits is standard
    )
    public_key = private_key.public_key()

    # Serialize private key (no password for simplicity)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    # Serialize public key
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # File paths
    private_path = KEYS_DIR / f"{username}_private.pem"
    public_path = KEYS_DIR / f"{username}_public.pem"

    # Save to files
    with open(private_path, "wb") as f:
        f.write(private_pem)

    with open(public_path, "wb") as f:
        f.write(public_pem)

    return private_path, public_path


def load_private_key(username: str):
    """
    Load a user's private key from PEM file.
    """
    username = username.strip().lower()
    private_path = KEYS_DIR / f"{username}_private.pem"

    if not private_path.exists():
        raise FileNotFoundError(f"No private key found for user '{username}'")

    with open(private_path, "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=None
        )

    return private_key


def load_public_key(username: str):
    """
    Load a user's public key from PEM file.
    """
    username = username.strip().lower()
    public_path = KEYS_DIR / f"{username}_public.pem"

    if not public_path.exists():
        raise FileNotFoundError(f"No public key found for user '{username}'")

    with open(public_path, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    return public_key
