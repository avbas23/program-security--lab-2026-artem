import json
import urllib.request
from getpass import getpass

BASE_URL = "http://127.0.0.1:8080"


def request(path, token=None, data=None):
    headers = {"Content-Type": "application/json"}

    if token:
        headers["Authorization"] = f"Bearer {token}"

    body = json.dumps(data).encode() if data else None

    req = urllib.request.Request(
        BASE_URL + path,
        data=body,
        headers=headers
    )

    with urllib.request.urlopen(req) as response:
        return json.load(response)


auth = request("/auth/token", data={
    "client_id": "rose-01",
    "client_secret": getpass("Client secret: ")
})

token = auth["access_token"]

print("Authentication successful")
print("Token expires in:", auth["expires_in"])

for path in [
    "/whoami",
    "/api/books",
    "/api/loans",
    "/api/summary"
]:
    print("\nEndpoint:", path)
    result = request(path, token)
    print(json.dumps(result, indent=2, ensure_ascii=False))