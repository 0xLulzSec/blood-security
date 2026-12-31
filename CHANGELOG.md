# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## Unreleased

- Unified crypto primitives: SHA-256, HMAC-SHA256, constant-time
  comparison, and operating-system randomness now have the one
  canonical implementation in `primitives.blood` (standard
  library); the hand-rolled SHA-256/HMAC/compare and the
  `std.rand`-based random source are removed, PBKDF2 is built on
  the canonical HMAC. CSP overrides validate directive and value
  (`Csp.try_set`, fail-closed), audit fields are escaped against
  log forging, header values are validated, and negative vectors
  (every flip/truncation of session and CSRF values, CSP/audit
  injection, malformed encodings) are in the test suite.

- PHC password encodings parse strictly: arbitrary prefixes,
  duplicate/unknown/missing/reordered parameters, and
  non-canonical base64 are refused; `verify_password` enforces a
  strength floor (Argon2id OWASP parameters, scrypt n>=32768 r>=8,
  PBKDF2-HMAC-SHA256 >=600000 iterations, >=32-byte tags) and
  `password_needs_rehash` fails loud on any malformed encoding.

- **Breaking: canonical session/CSRF primitives.** The ad-hoc
  `session_issue`/`session_verify`/`session_rotate`, deterministic
  `csrf_token`/`csrf_verify`, and sanitizing `session_cookie` are
  replaced by the canonical v1 format and API documented in the
  README (`create_session`, `verify_session`, `verify_session_keys`,
  `rotate_session`, `csrf_token`, `verify_csrf`,
  `verify_double_submit`, strict cookie helpers): cookie-name-bound
  domain-separated HMAC, 32-byte minimum keys, entropy and TTL
  bounds, strict base64url. Values minted by earlier versions do
  not verify; users sign in again and CSRF tokens are re-issued.
  `b64url_decode` is now strict (padding and non-canonical forms
  refused) and `random_token` clamps to 32-64 bytes. Golden vectors
  in the test suite pin the wire format.

- Library shape for registry listing (bloodbank): removed `entry` from the
  library manifest, declared `caps: []` (smallest true set; see manifest),
  moved the example program to the `examples/` workspace member, and pinned
  the toolchain in `workspace.blood`.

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
