import hashlib
import hmac
import secrets

text1 = "2026_КБЗІ-23-1_Бас_Артьом_варіант:01"
text2 = "2026_КБЗІ-23-1_Бас_Артьом_варіант:02"

key1 = secrets.token_bytes(32)

hmac1 = hmac.digest(key1, text1.encode("utf-8"), "sha256")

print("=== HMAC-SHA-256 ===")
print("Key #1:", key1.hex())
print("HMAC #1:", hmac1.hex())

original = hmac.digest(key1, text1.encode("utf-8"), "sha256")
modified = hmac.digest(key1, text2.encode("utf-8"), "sha256")

print()
print("Original message:", hmac.compare_digest(hmac1, original))
print("Modified message:", hmac.compare_digest(hmac1, modified))

key2 = bytearray(key1)
key2[0] ^= 1
key2 = bytes(key2)

hmac2 = hmac.digest(key2, text1.encode("utf-8"), "sha256")

different_bits = sum(
    (a ^ b).bit_count()
    for a, b in zip(hmac1, hmac2)
)

print()
print("Key #2:", key2.hex())
print("HMAC #2:", hmac2.hex())
print("Modified key verification:", hmac.compare_digest(hmac1, hmac2))
print("Different key bits: 1")
print("Different HMAC bits:", different_bits, "/ 256")
print("Difference:", round(different_bits / 256 * 100, 2), "%")