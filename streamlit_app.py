"""
Streamlit UI for the crypto demos.

Features:
- Separate Sender and Receiver tabs.
- Choose scheme: RSA-only or Hybrid RSA+AES.
- Generate keys, send messages, list/decrypt/verify messages.
"""

import json
import sys
from datetime import datetime
from pathlib import Path
import importlib.util

import streamlit as st


BASE_DIR = Path(__file__).resolve().parent
RSA_DIR = BASE_DIR / "RSA"
HYBRID_DIR = BASE_DIR / "RSA+AES"

RSA_MESSAGES_DIR = RSA_DIR / "messages"
HYBRID_MESSAGES_DIR = HYBRID_DIR / "messages"
RSA_MESSAGES_DIR.mkdir(exist_ok=True, parents=True)
HYBRID_MESSAGES_DIR.mkdir(exist_ok=True, parents=True)


def load_module(name: str, path: Path):
    """Dynamically load a module from a file path with a unique name."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


# Load RSA modules
rsa_key_manager = load_module("rsa_key_manager", RSA_DIR / "key_manager.py")
rsa_crypto = load_module("rsa_crypto_utils", RSA_DIR / "crypto_utils.py")

# Load Hybrid modules
hybrid_key_manager = load_module("hybrid_key_manager", HYBRID_DIR / "key_manager.py")
hybrid_crypto = load_module("hybrid_crypto_utils", HYBRID_DIR / "crypto_utils.py")


def list_message_files(scheme: str):
    if scheme == "RSA":
        return sorted(RSA_MESSAGES_DIR.glob("msg_*.json"))
    return sorted(HYBRID_MESSAGES_DIR.glob("msg_*.json"))


def send_message(scheme: str, sender: str, receiver: str, plaintext: str):
    now_ts = int(datetime.now().timestamp())
    now_iso = datetime.now().isoformat(timespec="seconds")

    if scheme == "RSA":
        receiver_public = rsa_key_manager.load_public_key(receiver)
        sender_private = rsa_key_manager.load_private_key(sender)
        signature_b64 = rsa_crypto.sign_message(plaintext, sender_private)
        ciphertext_b64 = rsa_crypto.encrypt_message(plaintext, receiver_public)

        msg_package = {
            "sender": sender,
            "receiver": receiver,
            "ciphertext": ciphertext_b64,
            "signature": signature_b64,
            "timestamp": now_iso,
            "scheme": "RSA-2048 OAEP + PSS",
        }
        filename = f"msg_{sender}_to_{receiver}_{now_ts}.json"
        filepath = RSA_MESSAGES_DIR / filename
    else:
        receiver_public = hybrid_key_manager.load_public_key(receiver)
        sender_private = hybrid_key_manager.load_private_key(sender)
        signature_b64 = hybrid_crypto.sign_message(plaintext, sender_private)
        hybrid_data = hybrid_crypto.hybrid_encrypt(plaintext, receiver_public)

        msg_package = {
            "sender": sender,
            "receiver": receiver,
            "enc_aes_key": hybrid_data["enc_aes_key"],
            "iv": hybrid_data["iv"],
            "ciphertext": hybrid_data["ciphertext"],
            "signature": signature_b64,
            "timestamp": now_iso,
            "scheme": "RSA-2048 + AES-256-CBC + PSS",
        }
        filename = f"msg_{sender}_to_{receiver}_{now_ts}.json"
        filepath = HYBRID_MESSAGES_DIR / filename

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(msg_package, f, indent=4)

    return filepath


def decrypt_and_verify(scheme: str, receiver: str, file_path: Path):
    with open(file_path, "r", encoding="utf-8") as f:
        msg_package = json.load(f)

    sender = msg_package.get("sender", "")
    receiver_in_file = msg_package.get("receiver", "")
    signature_b64 = msg_package.get("signature", "")

    if scheme == "RSA":
        receiver_private = rsa_key_manager.load_private_key(receiver)
        plaintext = rsa_crypto.decrypt_message(msg_package["ciphertext"], receiver_private)
        sender_public = rsa_key_manager.load_public_key(sender)
        signature_valid = rsa_crypto.verify_signature(plaintext, signature_b64, sender_public)
    else:
        receiver_private = hybrid_key_manager.load_private_key(receiver)
        plaintext = hybrid_crypto.hybrid_decrypt(
            msg_package["enc_aes_key"],
            msg_package["iv"],
            msg_package["ciphertext"],
            receiver_private,
        )
        sender_public = hybrid_key_manager.load_public_key(sender)
        signature_valid = hybrid_crypto.verify_signature(plaintext, signature_b64, sender_public)

    return {
        "plaintext": plaintext,
        "sender": sender,
        "receiver_in_file": receiver_in_file,
        "signature_valid": signature_valid,
        "raw": msg_package,
    }


st.set_page_config(page_title="Crypto Messenger", page_icon="🔐", layout="wide")
st.title("Secure Messenger (RSA & Hybrid RSA+AES)")
st.caption("Generate keys, send, decrypt, and verify messages.")

tabs = st.tabs(["📤 Sender", "📥 Receiver", "ℹ️ About"])

# === Sender Tab === #
with tabs[0]:
    st.subheader("Send a Secure Message")
    scheme = st.radio("Choose scheme", ["RSA", "Hybrid RSA+AES"], horizontal=True)

    with st.expander("Generate keys for a user"):
        key_user = st.text_input("Username for new keypair", key="gen_user")
        if st.button("Generate keys"):
            if key_user.strip():
                km = rsa_key_manager if scheme == "RSA" else hybrid_key_manager
                private_path, public_path = km.generate_keys(key_user.strip())
                st.success(f"Keys created for '{key_user}'.")
                st.code(f"Private: {private_path}\nPublic : {public_path}")
            else:
                st.warning("Please enter a username.")

    sender = st.text_input("Sender username", key="sender_name")
    receiver = st.text_input("Receiver username", key="receiver_name")
    plaintext = st.text_area("Message", height=120)

    if st.button("Send message", type="primary"):
        try:
            if not sender.strip() or not receiver.strip():
                st.error("Sender and receiver usernames are required.")
            elif not plaintext.strip():
                st.error("Message cannot be empty.")
            else:
                filepath = send_message(
                    "RSA" if scheme == "RSA" else "Hybrid",
                    sender.strip().lower(),
                    receiver.strip().lower(),
                    plaintext.strip(),
                )
                st.success("Message encrypted, signed, and saved.")
                st.code(f"Saved as: {filepath}")
        except FileNotFoundError as e:
            st.error(f"Key error: {e}")
        except Exception as e:
            st.error(f"Error sending message: {e}")

# === Receiver Tab === #
with tabs[1]:
    st.subheader("Read a Secure Message")
    scheme = st.radio("Choose scheme", ["RSA", "Hybrid RSA+AES"], key="recv_scheme", horizontal=True)
    receiver = st.text_input("Your username (receiver)", key="recv_user")

    files = list_message_files("RSA" if scheme == "RSA" else "Hybrid")
    file_choices = {f.name: f for f in files}
    if not files:
        st.info("No message files found.")
    else:
        selected_name = st.selectbox("Select message file", list(file_choices.keys()))
        if st.button("Decrypt & verify", type="primary"):
            if not receiver.strip():
                st.error("Receiver username is required.")
            else:
                try:
                    result = decrypt_and_verify(
                        "RSA" if scheme == "RSA" else "Hybrid",
                        receiver.strip().lower(),
                        file_choices[selected_name],
                    )
                    st.success("Decrypted successfully.")
                    st.write(f"From: **{result['sender']}**")
                    st.write(f"To  : **{result['receiver_in_file']}**")
                    st.write("Message:")
                    st.info(result["plaintext"])

                    if result["signature_valid"]:
                        st.success("Signature valid (authentic & intact).")
                    else:
                        st.error("Signature invalid or could not be verified.")

                    with st.expander("Raw message package"):
                        st.json(result["raw"])
                except FileNotFoundError as e:
                    st.error(f"Key error: {e}")
                except Exception as e:
                    st.error(f"Error decrypting or verifying: {e}")

# === About Tab === #
with tabs[2]:
    st.markdown(
        """
        **How it works**
        - RSA: plaintext encrypted with receiver's RSA public key; signed with sender's private key.
        - Hybrid: plaintext AES-256-CBC encrypted; AES key wrapped with RSA-OAEP; signature with RSA-PSS.

        **Notes**
        - Keys are stored as unencrypted PEMs under `RSA/keys` or `RSA+AES/keys`.
        - Messages are JSON files under `RSA/messages` or `RSA+AES/messages`.
        - Use the same username strings when generating keys and sending/reading.
        """
    )

