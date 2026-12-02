# Backup and Disaster Recovery

## Backup policy

- Backup type: full.
- Frequency: every 24 hours.
- Retention: 30 days.
- Encryption: AES-256-GCM.
- Integrity verification: SHA-256.
- Target RPO: 24 hours.
- Target RTO: 30 minutes.

## Backup contents

- User database and HMAC signature.
- Encrypted blockchain records.
- Security logs.
- License files and public key.

Cryptographic keys require separate secure storage.
Build artifacts and temporary files are excluded.

## Backup procedure

Stop the server and execute:

py scripts/lab15_16/backup.py

## Recovery procedure

1. Stop the server.
2. Execute restore.py.
3. Verify restored files.
4. Start the server.
5. Verify authentication and access control.
6. Verify blockchain integrity and decryption.

## Recovery testing

Nine files were successfully restored.
File restoration time: 0.0327 seconds.

Authentication, existing record decryption
and new record creation were verified.

## Limitations

The 3-2-1 backup strategy is planned.
Only local backup storage has been tested.

Automatic scheduling, retention enforcement
and separate key backups are not implemented.

Full disaster recovery time was not measured.