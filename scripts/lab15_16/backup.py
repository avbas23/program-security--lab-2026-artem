import hashlib
import io
import json
import os
import secrets
import zipfile

from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[2]
BACKUP_DIR = Path.home() / "SecureVault_Backups"
KEY_FILE = Path.home() / ".securevault_backup.key"

AAD = b"SecureVault:Backup:v1"

REQUIRED_FILES = [
    "users.json",
    "users.hmac",
    "data/blockchain.json",
    "scripts/lab8/license.json",
    "scripts/lab8/license.sig",
    "scripts/lab8/public.pem"
]


def load_key():
    if not KEY_FILE.exists():
        with KEY_FILE.open("xb") as file:
            file.write(AESGCM.generate_key(bit_length=256))

    key = KEY_FILE.read_bytes()

    if len(key) != 32:
        raise ValueError("Invalid backup key")

    return key


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def create_backup():
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)

    key = load_key()
    files = []

    for name in REQUIRED_FILES:
        path = ROOT / name

        if not path.is_file():
            raise FileNotFoundError(name)

        files.append(path)

    logs = ROOT / "logs"

    if logs.exists():
        files.extend(logs.glob("*.jsonl"))

    buffer = io.BytesIO()
    manifest = {}

    print("=== SECUREVAULT BACKUP ===")

    with zipfile.ZipFile(
        buffer, "w", zipfile.ZIP_DEFLATED
    ) as archive:

        for path in files:
            name = path.relative_to(ROOT).as_posix()
            data = path.read_bytes()

            manifest[name] = sha256(data)
            archive.writestr(name, data)

            print("Included:", name)

        archive.writestr(
            "manifest.json",
            json.dumps(manifest, indent=4)
        )

    nonce = secrets.token_bytes(12)

    encrypted = nonce + AESGCM(key).encrypt(
        nonce,
        buffer.getvalue(),
        AAD
    )

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    backup = BACKUP_DIR / f"securevault_{timestamp}.enc"

    with backup.open("xb") as file:
        file.write(encrypted)

    checksum = sha256(encrypted)

    backup.with_suffix(".sha256").write_text(
        checksum,
        encoding="utf-8"
    )

    print("\n=== BACKUP CREATED ===")
    print("File:", backup)
    print("Size:", backup.stat().st_size, "bytes")
    print("SHA-256:", checksum)

    print("\n=== INTEGRITY VERIFICATION ===")

    saved = backup.read_bytes()

    expected = backup.with_suffix(".sha256").read_text(
        encoding="utf-8"
    ).strip()

    if sha256(saved) != expected:
        raise ValueError("Backup checksum mismatch")

    decrypted = AESGCM(key).decrypt(
        saved[:12],
        saved[12:],
        AAD
    )

    with zipfile.ZipFile(io.BytesIO(decrypted)) as archive:
        manifest = json.loads(
            archive.read("manifest.json")
        )

        for name, expected_hash in manifest.items():
            actual_hash = sha256(archive.read(name))

            if actual_hash != expected_hash:
                raise ValueError(f"Invalid file: {name}")

            print("PASS:", name)

    print("\nBackup integrity: VERIFIED")
    print("Encryption: AES-256-GCM")
    print("Backup completed successfully")


if __name__ == "__main__":
    create_backup()