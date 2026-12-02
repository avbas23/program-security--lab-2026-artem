import os
import json
import secrets
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

KEY_FILE = Path.home() / ".securevault_e2ee.key"
AAD = b"SecureVault:E2EE:v1"


def load_key():
    if not KEY_FILE.exists():
        with KEY_FILE.open("xb") as file:
            file.write(AESGCM.generate_key(bit_length=256))

    key = KEY_FILE.read_bytes()

    if len(key) != 32:
        raise ValueError("Invalid key length")

    return key


def encrypt(message, key):
    nonce = secrets.token_bytes(12)

    ciphertext = AESGCM(key).encrypt(
        nonce,
        message.encode("utf-8"),
        AAD
    )

    return {
        "version": 1,
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex()
    }


def decrypt(payload, key):
    if payload["version"] != 1:
        raise ValueError("Unsupported version")

    return AESGCM(key).decrypt(
        bytes.fromhex(payload["nonce"]),
        bytes.fromhex(payload["ciphertext"]),
        AAD
    ).decode("utf-8")


def main():
    key = load_key()

    message = "SecureVault confidential record"

    print("=== CLIENT A ===")
    print("Original:", message)

    payload = encrypt(message, key)

    print("\n=== SERVER PAYLOAD ===")
    print(json.dumps(payload, indent=4))

    print("\n=== CLIENT B ===")
    print("Decrypted:", decrypt(payload, key))

    print("\n=== WRONG KEY TEST ===")

    try:
        decrypt(payload, os.urandom(32))
        print("ERROR: Wrong key accepted")
    except InvalidTag:
        print("PASS: Wrong key rejected")

    print("\n=== TAMPERING TEST ===")

    modified = payload.copy()
    data = bytearray.fromhex(modified["ciphertext"])
    data[0] ^= 1
    modified["ciphertext"] = data.hex()

    try:
        decrypt(modified, key)
        print("ERROR: Modified data accepted")
    except InvalidTag:
        print("PASS: Modified data rejected")


if __name__ == "__main__":
    main()