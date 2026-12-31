# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## [Unreleased]

## [0.2.0] - 2026-12-31

### Added

- Argon2id password hashing (RFC 9106) with BLAKE2b (RFC 7693),
  verified against all three RFC 9106 section 5 test vectors.
- PHC-encoded Argon2id hashes at OWASP parameters
  (`m=19456 KiB, t=2, p=1`) as the preferred `hash_password`
  output, with `password_needs_rehash` upgrade detection.

### Changed

- `hash_password` now produces Argon2id; the previous scrypt
  output moved to `hash_password_scrypt`. Stored scrypt and
  PBKDF2 hashes still verify and are flagged for rehash.

## [0.1.0] - 2026-12-31

### Added

- Password hashing with encoded parameters and upgrade detection.
- Hashing, message authentication, and constant-time comparison.
- Signed session tokens with expiry and secret rotation.
- CSRF tokens, token-bucket rate limiting, strict input validation, output encoding, security headers, and audit events.

Tested with Blood toolchain 0.0.28.
