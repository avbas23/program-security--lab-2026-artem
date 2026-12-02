import hashlib

text1 = "2026_КБЗІ-23-1_Бас_Артьом_варіант:01"
text2 = "2026_КБЗІ-23-1_Бас_Артьом_варіант:02"

hash1 = hashlib.sha256(text1.encode("utf-8")).digest()
hash2 = hashlib.sha256(text2.encode("utf-8")).digest()

different_bits = sum(
    (a ^ b).bit_count()
    for a, b in zip(hash1, hash2)
)

print("=== SHA-256 Avalanche Effect ===")
print("Original text:", text1)
print("Modified text:", text2)
print()
print("Hash #1:", hash1.hex())
print("Hash #2:", hash2.hex())
print()
print("Different bits:", different_bits, "/ 256")
print("Difference:", round(different_bits / 256 * 100, 2), "%")