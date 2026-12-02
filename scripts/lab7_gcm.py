import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

text = "2026_КБЗІ-23-1_Бас_Артьом_варіант:01"

key = AESGCM.generate_key(bit_length=256)
nonce = secrets.token_bytes(12)

aes = AESGCM(key)

encrypted = aes.encrypt(
    nonce, text.encode("utf-8"), None
)

ciphertext = encrypted[:-16]
tag = encrypted[-16:]

print("=== AES-256-GCM Integrity ===")
print("Key:", key.hex())
print("Nonce:", nonce.hex())
print("Ciphertext:", ciphertext.hex())
print("Tag:", tag.hex())

original = aes.decrypt(nonce, encrypted, None)

print()
print("Original decryption:", original.decode("utf-8"))

modified = bytearray(encrypted)
modified[0] ^= 1

print("Modified ciphertext:", modified[:-16].hex())

try:
    aes.decrypt(nonce, bytes(modified), None)
    print("Integrity verification: PASSED")
except InvalidTag:
    print("Integrity verification: FAILED")
    print("Tampered data rejected")