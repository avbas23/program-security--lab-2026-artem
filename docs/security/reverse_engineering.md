# Reverse Engineering Protection

## Protected components

- License validation and RSA-PSS verification.
- Authentication and access control.
- AES-256-GCM encryption.
- HMAC integrity verification.

## Protection methods

- Release build optimization.
- Link-time optimization (LTO).
- Removal of debugging information and symbols.
- Runtime generation of encryption keys.
- External storage of the HMAC key.
- Digital signature verification.

## Obfuscation experiment

The Python demonstration uses identifier renaming, string fragmentation, character encoding and indexed result selection.

## Testing results

- Debug executable: 1,563,648 bytes.
- Release executable: 533,504 bytes.
- File size reduction: 65.88%.
- Regression tests: 20 passed, 0 failed.
- License verification: successful.

## Limitations

These mechanisms increase the difficulty of reverse engineering but do not prevent it completely. Full application obfuscation and anti-debugging mechanisms are not implemented.