# Software Licensing

## Distribution model

SecureVault uses the Trialware distribution model with a 30-day trial period.

## License conditions

The license contains the product identifier, owner, unique license ID, validity period and permitted features.

Available features:
- Authentication.
- Encrypted records.
- Integrity protection.
- Role management.

## License protection

The license is signed using RSA-3072 with RSA-PSS and SHA-256. The public key is embedded in the application. The private key is stored separately and excluded from Git.

The application verifies the digital signature, product identifier, validity period and permitted features. Invalid licenses block application startup.

## Artifact protection

Executables, installation packages and updates should be digitally signed before distribution.

## Limitations

License verification is performed locally. Device binding and online activation are not implemented. System clock manipulation and executable modification remain potential risks.

Server-side activation and license revocation may be implemented in future versions.

## Testing

- Valid license: accepted.
- Modified license: rejected.
- Unauthorized startup: blocked.
- Regression tests: 20 passed, 0 failed.