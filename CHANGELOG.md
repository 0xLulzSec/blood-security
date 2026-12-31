# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## [Unreleased]

## [0.3.0] - 2026-12-31

### Added

- `wipe_bytes` and internal zeroization of KDF working memory
  (Argon2 memory/scratch, scrypt ROMix buffers), derived keys,
  and the package's own password copies (best effort; see
  README honest limits).
- Header/log injection flattening for session cookies, CSP
  directives/values, and audit-log fields.

### Changed

- BLAKE2b compression and the Argon2 Blamka round now run on
  unrolled locals instead of indexed vectors: BLAKE2b roughly
  225 -> 500 MB/s on the build machine (within ~5% of OpenSSL),
  Argon2id at default parameters about 0.072 -> 0.062 s CPU
  including the new memory wipe. SHA-256/PBKDF2 measured
  against Python hashlib/OpenSSL in the README (scalar code;
  no SHA-NI intrinsic exists in Blood).
- Verification DoS caps tightened: scrypt requires power-of-two
  `n` and `128 * n * r * p <= 256 MiB` (previously individually
  capped parameters could combine into gigabytes), PBKDF2 is
  capped at 2,000,000 iterations, encoded hashes over 1024
  characters and short salts/tags are rejected.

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
