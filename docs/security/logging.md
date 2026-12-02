# Logging and Monitoring

## Log structure

SecureVault uses structured JSONL security logs.

Each record contains:
- UTC timestamp;
- severity level;
- component;
- event;
- user;
- action;
- result.

HTTP events include request ID, response status
and execution time.

## Severity levels

- INFO: successful operations.
- WARNING: authentication and access failures.
- ERROR: internal errors.
- CRITICAL: critical system failures.

## Security events

- Server startup and shutdown.
- License verification.
- Integrity verification errors.
- Successful and failed authentication.
- Access granted and denied.
- Administrative access.
- HTTP requests.

## Monitoring

A security alert is generated after five failed
login attempts for the same username within
a 60-second monitoring window.

HTTP status codes and request duration are recorded.

## Sensitive data

Passwords, access tokens and cryptographic keys
are not intentionally recorded.

## Log rotation and retention

Logs are stored in logs/security.jsonl.

Rotation occurs when the file reaches 1 MiB.
Archived files contain timestamps in their names.

The proposed retention period is 30 days.
Archive deletion is performed manually.

The logs directory is excluded from Git.

## Limitations

Monitoring counters are stored in memory.
Monitoring generates alerts without blocking users.
Automatic archive deletion is not implemented.
Log integrity protection and centralized storage
are not implemented.