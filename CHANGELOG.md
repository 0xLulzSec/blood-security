# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## Unreleased

- **Breaking.** `str_of` now returns `Result<str, str>`: invalid
  UTF-8 is an `Err`, never `""` (two different invalid inputs no
  longer compare equal). New `html_escape_attr_unquoted` for
  unquoted attribute values (space/`=`/`/`/backtick encoded);
  `html_escape` is documented as text/quoted-attribute only.
  Percent-encoding checks in `valid_url`/`safe_redirect_path`
  are byte-wise (no UTF-8 split after `%`), the dummy-KDF
  password cap truncates on a UTF-8 boundary, and the example
  no longer prints the encoded hash. CI pins `actions/checkout`
  to a 40-char SHA on `ubuntu-24.04`. Heavy Argon2 tests are
  split per case so a no-cache dev-mode run stays inside the
  per-case timeout without dropping any assertion.

- **Audit hardening.** Session data is capped at 1900 bytes so a
  maximum-size signed session value always fits the 4096-byte
  cookie budget verification enforces, and creation refuses any
  value over that budget. Password verification wipes decoded
  salt material on every early-return path. Direct KDF entry
  points (`blake2b`, `argon2`, `scrypt`, `pbkdf2_sha256`)
  validate parameters before any work, and `valid_url` accepts
  `http://localhost:8080` while `url_is_public` still refuses
  it for server-side fetches.

- **Breaking (differential-review security closure).** Passwords
  are capped at 1024 bytes: empty/over-cap passwords hash to `""`
  and never verify (never truncated); `password_needs_rehash`
  mirrors verify's caps so over-cap encodings are not reported
  current. New `verify_login` (dummy Argon2id work for
  unknown/damaged/hostile stored hashes, top-up after failed
  legacy verification), `dummy_encoded_hash`,
  `kdf_reservation_kib`, and `KdfLimiter` concurrency accounting.
  Session rotation preserves issued-at and caps expiry at
  issued-at + 30 days (absolute lifetime); new
  `verify_session_keys_revoked` denylist hook; degenerate
  (all-same/short-period) keys and entropy are refused. CSRF now
  requires a canonical 43-86 char session id and double-submit
  requires canonical base64url 32-64 byte non-degenerate tokens
  on both sides. Cookie parser tolerates tab/non-ASCII sibling
  cookies (target pair stays strict, CR/LF still refused) and
  cookie Path refuses percent-encoded dot/slash/backslash. CSP
  refuses `'none'` combined with other sources and
  `try_set_strict` compares keywords case-insensitively, refuses
  bare schemes/wildcard hosts, and guards worker/frame/child/
  object/base-uri/form-action/connect directives. `url_is_public`
  refuses IPv4-compatible, Teredo, ORCHID, benchmarking,
  discard, SRv6, and site-local IPv6 forms; new
  `safe_redirect_path` and `url_origin_allowed`. Username must
  start/end alphanumeric without consecutive dots;
  `valid_password` counts characters (12-128, all-whitespace
  refused). Audit redaction covers JSON-style quoted keys and
  tab separators, redacts every field, and caps field work
  before redaction. New `KeyedRateLimiter` and
  `RateLimiter.retry_after_ms`. Wipe helpers black-box a content
  checksum. Tests 56/56.

- **Breaking (P2 security): decoder, cookie, CSP, URL/email,
  header, fetch-metadata, and audit hardening.**
  Hex/base64/base64url decoders are input-capped before
  allocation (`*_capped` variants take a tighter bound) and
  empty input is an `Err` in all three. The cookie builder
  validates Domain/Path semantics, enforces `__Host-`/`__Secure-`
  prefix rules case-insensitively, caps the total header at
  4096 bytes, supports Partitioned (CHIPS), refuses a session
  `Max-Age` of 0, and gains symmetric `clear_cookie_header`
  (new `partitioned` field on `CookieOptions`); the parser
  ignores broken sibling cookies but refuses a duplicate or
  non-canonical target pair. CSP refuses an empty value for
  source-list directives, gains elem/attr and reporting
  directives, `try_set_strict`, `build_checked`, and a total
  header budget, and `Csp.set` now returns whether the value
  was accepted. `valid_url` is a structured parse (host labels,
  canonical IPv4/IPv6, port range, percent-encoding) with new
  `url_host`/`url_host_allowed`/`url_is_public`/`valid_origin`;
  `valid_email` requires a dot-atom local part and an
  alphabetic/punycode TLD (ASCII only). New
  `valid_header_name`/`header_line` and `security_headers_for`
  context variants (the `security_headers()` default is
  unchanged byte-for-byte). New `fetch_metadata_decision`
  resource-isolation helper. Audit events carry a monotonic
  sequence number and a SHA-256 hash chain, detail is passed
  through best-effort `redact_secrets`, and `AuditLog.record`
  returns `Result`, refusing a zero/far-future `at_unix`.

- **Breaking (P1 security): raw KDF and rate-limiter validation.**
  `blake2b` (out_len 1..64), `argon2`/`argon2id`/`argon2id_keyed`,
  `scrypt`, and `pbkdf2_sha256` now return `Result` and validate
  every parameter against the verification caps (plus output/input
  length caps and work budgets) before any allocation: no empty-key
  error signal, no clamped Argon2 memory, no non-power-of-two
  scrypt output, no zero-iteration PBKDF2. `RateLimiter.new`
  returns `Result` and refuses NaN/inf/negative/zero/over-ceiling
  capacity or refill. Audit log fields are length-capped with
  truncation markers, retained events are ring-capped at 1024,
  detail is quoted, and `sanitize_log_field` also escapes Unicode
  line separators, C1 controls, bidi controls, zero-width
  characters, the BOM, and double quotes.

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
  duplicate/unknown/absent/reordered parameters, and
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
