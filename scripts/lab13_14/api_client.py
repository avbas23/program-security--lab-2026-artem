import json
import urllib.request
import getpass

from e2ee_client import load_key, encrypt, decrypt

BASE_URL = "http://127.0.0.1:3000"


def request(path, method="GET", data=None, token=None):
    headers = {"Content-Type": "application/json"}

    if token:
        headers["Authorization"] = f"Bearer {token}"

    body = None

    if data is not None:
        body = json.dumps(data).encode("utf-8")

    req = urllib.request.Request(
        BASE_URL + path,
        data=body,
        headers=headers,
        method=method
    )

    with urllib.request.urlopen(req) as response:
        return json.loads(response.read())


def main():
    username = input("Username: ")
    password = getpass.getpass("Password: ")

    auth = request(
        "/auth/token",
        "POST",
        {
            "username": username,
            "password": password
        }
    )

    token = auth["access_token"]
    key = load_key()

    print("\n=== AUTHENTICATION SUCCESS ===")

    message = "SecureVault confidential record"
    payload = encrypt(message, key)

    print("\n=== CLIENT ENCRYPTION ===")
    print("Original:", message)
    print(json.dumps(payload, indent=4))

    result = request(
        "/api/records",
        "POST",
        payload,
        token
    )

    print("\n=== SERVER RESPONSE ===")
    print(json.dumps(result, indent=4))

    records = request(
        "/api/records",
        token=token
    )

    print("\n=== ENCRYPTED RECORDS ===")
    print(json.dumps(records, indent=4))

    print("\n=== CLIENT DECRYPTION ===")

    for record in records["records"]:
        try:
            print("Decrypted:", decrypt(record, key))
        except Exception:
            print("Record decryption failed")

    chain = request(
        "/api/chain/verify",
        token=token
    )

    print("\n=== BLOCKCHAIN VERIFICATION ===")
    print(json.dumps(chain, indent=4))


if __name__ == "__main__":
    main()