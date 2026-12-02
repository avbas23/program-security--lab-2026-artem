# SecureVault REST API

## Architecture

The server is implemented in Rust using Axum and Tokio. It listens on 127.0.0.1:3000.

## API endpoints

| Method | Endpoint | Access |
|---|---|---|
| GET | /health | Public |
| POST | /auth/token | Credentials |
| GET | /whoami | Bearer token |
| GET | /api/admin | Admin |

## Security mechanisms

- Password verification using bcrypt.
- Random 256-bit access tokens.
- Token lifetime of 1800 seconds.
- RBAC authorization.
- HMAC verification of user data.
- RSA-PSS license verification at startup.

## Testing results

- Server startup: successful.
- Administrator authentication: successful.
- Operator access to administrative endpoint: denied (403).
- Server module tests: 15 passed, 0 failed.

## Limitations

The server is intended for local educational use. HTTPS, API rate limiting, token revocation and encrypted record endpoints are not implemented. Token expiration is implemented but has not been experimentally tested.