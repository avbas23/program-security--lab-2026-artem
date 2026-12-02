# Release and Long-Term Maintenance

## Release

Product: SecureVault
Version: 1.0.0
Platform: Windows x64
Release type: educational

Release builds use Cargo.lock and release mode.
Artifact integrity is verified using SHA-256.

## Vulnerability management

Run cargo audit weekly.
Monitor RustSec security advisories.
Review GitHub security reports.

The rsa dependency was replaced with ring.
The chrono dependency was replaced with time.

## Updates

1. Identify and assess vulnerabilities.
2. Create a backup.
3. Update affected dependencies.
4. Run automated tests and security audit.
5. Verify application functionality.
6. Publish a new release.

## Rollback

Restore the previous release and compatible
data backup if an update fails.

## Supported versions

Version 1.x is planned to receive security
updates for 12 months after release.

## End of support

Notify users 30 days before support ends.
Provide data export and migration instructions.
Revoke credentials and retire obsolete keys.
Archive required records and securely remove
unnecessary data.

## Release limitations

Local HTTP without TLS.
Manual cryptographic key management.
Centralized blockchain.
Trialware license.
Not intended for production deployment.