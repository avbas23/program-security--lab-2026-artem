import hashlib
import json


def calculate_hash(block):
    content = {
        "index": block["index"],
        "data": block["data"],
        "previous_hash": block["previous_hash"]
    }

    return hashlib.sha256(
        json.dumps(content, sort_keys=True).encode("utf-8")
    ).hexdigest()


def create_block(index, data, previous_hash):
    block = {
        "index": index,
        "data": data,
        "previous_hash": previous_hash
    }

    block["hash"] = calculate_hash(block)
    return block


def verify_chain(chain):
    if not chain:
        return False

    for i, block in enumerate(chain):
        if block["index"] != i:
            return False

        if block["hash"] != calculate_hash(block):
            print(f"Invalid hash: block {i}")
            return False

        expected = "0" * 64 if i == 0 else chain[i - 1]["hash"]

        if block["previous_hash"] != expected:
            print(f"Invalid link: block {i}")
            return False

    return True


chain = [create_block(0, "Genesis Block", "0" * 64)]

for i in range(1, 6):
    chain.append(
        create_block(
            i,
            f"SecureVault record {i}",
            chain[-1]["hash"]
        )
    )

print("=== ORIGINAL BLOCKCHAIN ===")

for block in chain:
    print(f"\nBlock: {block['index']}")
    print(f"Data: {block['data']}")
    print(f"Previous: {block['previous_hash']}")
    print(f"Hash: {block['hash']}")

print("\nChain valid:", verify_chain(chain))

original_hash = chain[2]["hash"]
original_head = chain[-1]["hash"]

print("\n=== DATA MODIFICATION ===")

chain[2]["data"] = "Modified record"

print("Original hash:", original_hash)
print("Modified hash:", calculate_hash(chain[2]))
print("Chain valid:", verify_chain(chain))

print("\n=== RECALCULATE ONE BLOCK ===")

chain[2]["hash"] = calculate_hash(chain[2])
print("Chain valid:", verify_chain(chain))

print("\n=== REBUILD BLOCKCHAIN ===")

for i in range(2, len(chain)):
    chain[i]["previous_hash"] = chain[i - 1]["hash"]
    chain[i]["hash"] = calculate_hash(chain[i])

print("Chain valid:", verify_chain(chain))
print("Original head:", original_head)
print("New head:", chain[-1]["hash"])
print("History changed:", original_head != chain[-1]["hash"])