# Streamlit UI for Hybrid RSA + AES messaging
import json
from pathlib import Path
from datetime import datetime

import streamlit as st

from key_manager import generate_keys, load_private_key, load_public_key
from crypto_utils import (
    hybrid_encrypt,
    hybrid_decrypt,
    sign_message,
    verify_signature,
)

# Directory where messages will be stored
MESSAGES_DIR = Path("RSA+AES/messages")
MESSAGES_DIR.mkdir(exist_ok=True)


def list_message_files():
    """Return a list of message file paths in the messages directory."""
    return sorted(MESSAGES_DIR.glob("msg_*.json"))


def load_message(filepath: Path) -> dict:
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def ui_generate_keys():
    st.subheader("🔑 Generate RSA keys")
    with st.form("generate_keys_form"):
        username = st.text_input("Username (e.g. alice, bob)").strip().lower()
        submitted = st.form_submit_button("Generate keys")

    if submitted:
        if not username:
            st.error("Username cannot be empty.")
            return
        try:
            private_path, public_path = generate_keys(username)
            st.success(f"Keys generated for **{username}**.")
            st.write(f"Private key: `{private_path}`")
            st.write(f"Public key: `{public_path}`")
        except Exception as exc:
            st.error(f"Error generating keys: {exc}")


def ui_send_message():
    st.subheader("📤 Send secure message")
    with st.form("send_message_form"):
        sender = st.text_input("Sender username").strip().lower()
        receiver = st.text_input("Receiver username").strip().lower()
        plaintext = st.text_area("Message (plaintext)", height=150)
        submitted = st.form_submit_button("Encrypt & save")

    if not submitted:
        return

    if not sender or not receiver:
        st.error("Sender and receiver usernames cannot be empty.")
        return
    if not plaintext.strip():
        st.error("Message cannot be empty.")
        return

    try:
        receiver_public = load_public_key(receiver)
        sender_private = load_private_key(sender)
    except FileNotFoundError as exc:
        st.error(f"Key error: {exc}")
        return
    except Exception as exc:
        st.error(f"Unexpected error loading keys: {exc}")
        return

    try:
        signature_b64 = sign_message(plaintext, sender_private)
        hybrid_data = hybrid_encrypt(plaintext, receiver_public)

        msg_package = {
            "sender": sender,
            "receiver": receiver,
            "enc_aes_key": hybrid_data["enc_aes_key"],
            "iv": hybrid_data["iv"],
            "ciphertext": hybrid_data["ciphertext"],
            "signature": signature_b64,
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "scheme": "RSA-2048 + AES-256-CBC",
        }

        filename = (
            f"msg_{sender}_to_{receiver}_{int(datetime.now().timestamp())}.json"
        )
        filepath = MESSAGES_DIR / filename
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(msg_package, f, indent=4)

        st.success("Message encrypted, key protected, and signed.")
        st.write(f"Saved as `{filepath}`")
        with st.expander("View stored payload"):
            st.json(msg_package)
    except Exception as exc:
        st.error(f"Error while sending message: {exc}")


def ui_read_message():
    st.subheader("📥 Read secure message")
    files = list_message_files()
    if not files:
        st.info("No message files found in `RSA+AES/messages`.")
        return

    filenames = [f.name for f in files]
    selected_name = st.selectbox("Select a message file", filenames)
    selected_file = files[filenames.index(selected_name)]
    msg_package = load_message(selected_file)

    st.write("Message metadata:")
    st.write(
        f"- From: **{msg_package.get('sender')}**\n"
        f"- To: **{msg_package.get('receiver')}**\n"
        f"- Scheme: {msg_package.get('scheme', 'Hybrid RSA+AES')}\n"
        f"- File: `{selected_file.name}`\n"
        f"- Timestamp: {msg_package.get('timestamp')}"
    )

    with st.form("decrypt_form"):
        receiver = st.text_input(
            "Your username (must match the receiver to decrypt)"
        ).strip().lower()
        do_decrypt = st.form_submit_button("Decrypt and verify")

    if not do_decrypt:
        return

    if not receiver:
        st.error("Username cannot be empty.")
        return

    if receiver != msg_package.get("receiver"):
        st.warning("This message is not addressed to the provided username.")

    try:
        receiver_private = load_private_key(receiver)
    except FileNotFoundError as exc:
        st.error(f"Key error: {exc}")
        return
    except Exception as exc:
        st.error(f"Unexpected error loading private key: {exc}")
        return

    try:
        plaintext = hybrid_decrypt(
            msg_package["enc_aes_key"],
            msg_package["iv"],
            msg_package["ciphertext"],
            receiver_private,
        )
    except Exception as exc:
        st.error(f"Error decrypting the message: {exc}")
        return

    try:
        sender_public = load_public_key(msg_package["sender"])
        signature_valid = verify_signature(
            plaintext, msg_package["signature"], sender_public
        )
    except FileNotFoundError:
        signature_valid = False
        st.warning("Sender public key not found; cannot verify signature.")
    except Exception as exc:
        signature_valid = False
        st.warning(f"Error verifying signature: {exc}")

    st.success("Message decrypted.")
    st.code(plaintext, language="text")
    if signature_valid:
        st.success("Signature is VALID (sender authentic, message intact).")
    else:
        st.error("Signature is INVALID or could not be verified.")


def main():
    st.set_page_config(
        page_title="Hybrid RSA + AES Messenger",
        page_icon="🛡️",
        layout="centered",
    )
    st.title("Secure Communication System (Hybrid RSA + AES)")
    st.caption("Generate keys, send encrypted messages, and read/decrypt them.")

    tabs = st.tabs(["Generate Keys", "Send Message", "Read Message"])
    with tabs[0]:
        ui_generate_keys()
    with tabs[1]:
        ui_send_message()
    with tabs[2]:
        ui_read_message()


if __name__ == "__main__":
    main()


