import hashlib
import bcrypt
import time

password = "pass: Бас"

candidates = [
    f"test_password_{i}" for i in range(1, 20)
]
candidates.append(password)

sha_hash = hashlib.sha256(password.encode()).hexdigest()
bcrypt_hash = bcrypt.hashpw(
    password.encode(),
    bcrypt.gensalt(rounds=12)
)

print("=== LAB 4: PASSWORD HASH BENCHMARK ===")
print("Dictionary size:", len(candidates))

print("\n=== SHA-256 ===")
print("Hash:", sha_hash)

start = time.perf_counter()

for i, candidate in enumerate(candidates, 1):
    if hashlib.sha256(candidate.encode()).hexdigest() == sha_hash:
        print("Found:", candidate)
        print("Attempts:", i)
        break

sha_time = time.perf_counter() - start
print(f"Time: {sha_time:.8f} seconds")

print("\n=== BCRYPT (COST 12) ===")
print("Hash:", bcrypt_hash.decode())

start = time.perf_counter()

for i, candidate in enumerate(candidates, 1):
    if bcrypt.checkpw(candidate.encode(), bcrypt_hash):
        print("Found:", candidate)
        print("Attempts:", i)
        break

bcrypt_time = time.perf_counter() - start
print(f"Time: {bcrypt_time:.8f} seconds")

print("\n=== COMPARISON ===")
print(f"SHA-256: {sha_time:.8f} s")
print(f"bcrypt:  {bcrypt_time:.8f} s")
print(f"bcrypt is {bcrypt_time / sha_time:.2f} times slower")