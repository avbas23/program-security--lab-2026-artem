import bcrypt
import hashlib
import time
import secrets
import string

base = "2026_КБЗІ-23-1_Бас_1_"
base += "_" * (72 - len(base.encode("utf-8")))

suffix = "".join(
    secrets.choice(string.ascii_letters + string.digits)
    for _ in range(10)
)

rows = [
    base,
    base + "1",
    base + suffix,
    base[:-1]
]

def legacy_bytes(value):
    return value.encode("utf-8")[:72]

print("=== BCRYPT: 72 BYTE LIMIT ===")

hashes = []

for i, row in enumerate(rows, 1):
    data = row.encode("utf-8")
    print(f"\nInput {i}: {row}")
    print(f"Bytes: {len(data)}")

    try:
        h = bcrypt.hashpw(data, bcrypt.gensalt(rounds=12))
    except ValueError:
        print("bcrypt 5: password exceeds 72 bytes")
        print("Demonstrating legacy truncation")
        h = bcrypt.hashpw(
            legacy_bytes(row),
            bcrypt.gensalt(rounds=12)
        )

    hashes.append(h)
    print(f"Hash {i}: {h.decode()}")

print("\n=== VERIFICATION MATRIX (LEGACY) ===")
print("Input    H1     H2     H3     H4")

for i, row in enumerate(rows, 1):
    results = [
        bcrypt.checkpw(legacy_bytes(row), h)
        for h in hashes
    ]
    print(f"{i}       " + "  ".join(map(str, results)))

print("\n=== SHA-256 AND BCRYPT ===")

password = "pass: Бас"

h5 = hashlib.sha256(password.encode()).hexdigest()
h6 = bcrypt.hashpw(
    password.encode(),
    bcrypt.gensalt(rounds=12)
)

print("Hash 5:", h5)
print("Hash 6:", h6.decode())

print("\n=== CONCLUSION ===")
print("SHA-256 is a fast hash function.")
print("bcrypt uses salt and adjustable cost.")
print("Passwords over 72 bytes must be rejected.")