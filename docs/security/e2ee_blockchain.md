# End-to-End Encryption and Blockchain

## End-to-End Encryption

SecureVault protects confidential records using
AES-256-GCM encryption.

Encryption and decryption are performed on the
client side.

The server receives only ciphertext, nonce,
protocol version and ownership metadata.

The 256-bit encryption key is stored locally
on the client and is not transmitted to the server.

Each encryption operation uses a random
96-bit nonce.

## Blockchain

Encrypted records are stored in a SHA-256
hash-linked chain.

Each block contains:
- index;
- timestamp;
- encrypted record data;
- previous block hash;
- current block hash.

The chain is stored in data/blockchain.json.

## REST API

- POST /api/records
- GET /api/records
- GET /api/chain/verify

Authentication and access control are required.

## Security testing

- Encryption and decryption: passed.
- Incorrect encryption key: rejected.
- Modified ciphertext: rejected.
- Blockchain modification: detected.
- Writing to corrupted storage: rejected.
- Recovery from backup: passed.

## Limitations

The blockchain is centralized and does not
implement distributed consensus.

Complete history rewriting requires an external
trusted checkpoint to be reliably detected.

The encryption key is stored in a local file.
Secure key distribution and rotation are not
implemented.

The REST API uses local HTTP without TLS.