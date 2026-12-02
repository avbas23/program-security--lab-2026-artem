import io
import json
import zipfile
import time

from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backup import (
    ROOT,
    BACKUP_DIR,
    KEY_FILE,
    REQUIRED_FILES,
    AAD,
    sha256
)


def restore_backup():
    start = time.perf_counter()

    backups = sorted(BACKUP_DIR.glob("*.enc"))

    if not backups:
        raise FileNotFoundError("No backups found")

    backup = backups[-1]

    print("=== SECUREVAULT RESTORE ===")
    print("Backup:", backup.name)

    encrypted = backup.read_bytes()

    expected = backup.with_suffix(".sha256").read_text(
        encoding="utf-8"
    ).strip()

    if sha256(encrypted) != expected:
        raise ValueError("Backup checksum mismatch")

    print("SHA-256: VERIFIED")

    key = KEY_FILE.read_bytes()

    decrypted = AESGCM(key).decrypt(
        encrypted[:12],
        encrypted[12:],
        AAD
    )

    print("AES-GCM authentication: VERIFIED")

    verified = {}

    with zipfile.ZipFile(io.BytesIO(decrypted)) as archive:
        manifest = json.loads(
            archive.read("manifest.json")
        )

        if not set(REQUIRED_FILES).issubset(manifest):
            raise ValueError("Incomplete backup")

        for name, expected_hash in manifest.items():
            path = Path(name)

            allowed = (
                name in REQUIRED_FILES
                or (
                    path.parent == Path("logs")
                    and path.suffix == ".jsonl"
                )
            )

            if not allowed:
                raise ValueError("Unexpected file")

            destination = (ROOT / path).resolve()

            if not destination.is_relative_to(ROOT):
                raise ValueError("Invalid destination")

            data = archive.read(name)

            if sha256(data) != expected_hash:
                raise ValueError(f"Invalid file: {name}")

            verified[destination] = data

    print("\n=== RESTORING FILES ===")

    for destination, data in verified.items():
        destination.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        temporary = destination.with_name(
            destination.name + ".restore.tmp"
        )

        temporary.write_bytes(data)
        temporary.replace(destination)

        print("RESTORED:", destination.relative_to(ROOT))

    for destination, data in verified.items():
        if sha256(destination.read_bytes()) != sha256(data):
            raise ValueError("Restored file mismatch")

    elapsed = time.perf_counter() - start

    print("\n=== RESTORE RESULT ===")
    print("Files restored:", len(verified))
    print("Integrity: VERIFIED")
    print(f"Restore time: {elapsed:.4f} seconds")
    print("Recovery completed successfully")


if __name__ == "__main__":
    restore_backup()