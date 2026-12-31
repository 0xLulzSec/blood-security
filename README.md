# blood-security

🩸 The security layer for Blood Lang applications.

Pure Blood. No FFI. SHA-256, HMAC-SHA256, constant-time comparison, and operating-system randomness come from the one canonical implementation in `primitives.blood` (the standard library's); Argon2, BLAKE2b, and scrypt are implemented from their public specifications. Everything is verified against published test vectors and negative vectors.

**Vision:** the most secure application stack we can prove — every claim in this README is backed by a test in this repository. Where a stronger option exists that we have not proven yet, we say so plainly (see [Honest limits](#honest-limits)).

## What's inside

| Area | What you get | Standard |
|---|---|---|
| Password hashing | **Argon2id** `m=19456 KiB, t=2, p=1`, 16-byte OS salt, 32-byte tag, PHC encoded format with parameter upgrade detection | RFC 9106, OWASP parameters |
| Password hashing (alt) | scrypt `n=32768, r=8, p=1`; PBKDF2-HMAC-SHA256, 600,000 iterations — both still verify, flagged for rehash | RFC 7914 / RFC 8018, OWASP parameters |
| Hashing / MAC | SHA-256, HMAC-SHA256, BLAKE2b (variable output) | FIPS 180-4, RFC 2104, RFC 7693 |
| Constant-time compare | All token/signature/password comparisons, via the one implementation in `primitives.blood` | Standard-library comparison |
| Memory wiping | `wipe_bytes` plus internal zeroization of KDF memory, derived keys, and password copies | Best effort; see limits |
| Secure random | OS randomness via the Blood `Random` service, fail-closed | No weak fallback, ever |
| CSRF | Synchronizer token bound to session id via HMAC, own expiry, plus double-submit compare | Constant-time verify, plain-bool result |
| Sessions | Canonical v1 signed values: cookie-name-bound HMAC, expiry, key rotation + re-issue | Golden vectors, tamper + expiry tested |
| Rate limiting | Token bucket with injectable clock | Burst + refill tested |
| Input validation | Strict email / URL / username / password policy | Fail-closed, length caps |
| Output encoding | HTML escape | `& < > " '` |
| Security headers | CSP strict (`default-src 'none'`), HSTS preload, nosniff, frame deny, no-referrer, Permissions-Policy, COOP/COEP/CORP, no-store; CSP overrides are validated (`Csp.try_set` refuses unknown directives and unsafe values, leaving the stricter value in place) | One call, fail-closed overrides |
| Cookies | Strict cookie header builder/parser, `__Host-` rules, duplicate refusal | Fail-closed, injection rejected |
| Audit | Structured audit event log with caller-forwarded sink line; every field is escaped (`sanitize_log_field`) so CR/LF, controls, and terminal escapes cannot forge log lines | Secrets never logged by design |

## Install

```bash
blood pkg add github:0xLulzSec/blood-security@v0.4.0 --name blood_security
```

Grant the `Random` capability on the dependency edge; salts and tokens come from operating-system randomness, fail-closed.

Or vendor the package and add it as a path dependency in `package.blood`.

## Quick start

```blood
namespace my_app

pub fn main() needs { std.sys.Stdio, std.sys.Random } fails { std.sys.IoError, std.os.Errno } {
    // Hash a password (Argon2id, OWASP parameters, PHC format)
    let encoded = blood_security.hash_password("correct horse battery staple")?
    let ok = blood_security.verify_password("correct horse battery staple", encoded)
    // After a successful login, upgrade stored hashes when this is true
    // (older algorithm, older version, or weaker parameters).
    let upgrade = blood_security.password_needs_rehash(encoded)

    // Canonical v1 session value with expiry (key: 32+ bytes)
    let secret = blood_security.bytes_of("load-this-from-your-secret-store-0123456789")
    let session = blood_security.create_session_random(secret, "__Host-session", "user:42", "", 1735689600, 3600)?

    // Strict security headers for every response
    let headers = blood_security.security_headers()

    std.sys.Stdio.write_out("ok=${ok} upgrade=${upgrade}\n")?
}
```

## Canonical session and CSRF format (v1)

Session and CSRF values use one wire format, shared byte for byte
across the stack. Golden vectors in the test suite pin it: a value
minted by any conforming implementation verifies in every other,
and the deterministic minting functions (`create_session`,
`csrf_token`) produce identical strings from identical inputs.

- **Session value:** `v1.<base64url payload>.<base64url MAC>`. The
  payload is six newline-separated fields: `1`, issued-at,
  expires-at, session id, base64url(subject), base64url(data).
  `MAC = HMAC-SHA256(key, "bloodstack/session/v1\n" + cookie-name
  + "\n" + payload-base64url)`, so a value minted for one cookie
  cannot be replayed as another. The payload is readable by the
  client; keep secrets out of `data`.
- **CSRF token:** `v1.<expires-at>.<base64url random>.<base64url
  MAC>`, with `MAC = HMAC-SHA256(key, "bloodstack/csrf/v1\n" +
  session-id + "\n" + expires-at + "\n" + random-base64url)`.
  Rotating the session id on sign-in invalidates earlier tokens.
  Send the token in a form field or a custom header, never a URL.
- **Bounds:** keys 32–512 bytes; entropy 32–64 bytes of operating-
  system randomness; session TTL 60–2,592,000 seconds; CSRF TTL
  60–86,400 seconds; subject 1–255 bytes, data at most 2,048
  bytes, neither containing control characters.
- **Verification:** strict base64url (no padding, canonical
  trailing bits), MAC compared in constant time before any payload
  field is trusted, canonical integer fields, issue-time and
  expiry checks, and plain-`bool` CSRF results so callers cannot
  build an error oracle. Every parse failure fails closed.
- **API:** `create_session` / `create_session_random`,
  `verify_session`, `verify_session_keys` (every key tried, so
  timing does not reveal which matched), `rotate_session`
  (verify, then re-issue under the newest key with a fresh session
  id), `csrf_token` / `csrf_token_random`, `verify_csrf`,
  `verify_double_submit`, and strict cookie helpers
  (`cookie_header`, `session_cookie_header`,
  `clear_session_cookie_header`, `cookie_value`) with `__Host-`
  prefix rules and duplicate-cookie refusal. Session cookies are
  always `Secure; HttpOnly; SameSite=Lax; Path=/` by default.

## Proven by tests

`blood test --release` — **34 passed, 0 failed** (Blood 0.0.28):

- SHA-256 against FIPS 180-4 vectors (empty, `abc`, multi-block)
- HMAC-SHA256 against RFC 4231 test case 1
- PBKDF2-HMAC-SHA256 against published vectors (1 and 4096 iterations)
- scrypt against the RFC 7914 test vector
- BLAKE2b against published vectors (empty, `abc`, 32-byte output)
- Argon2d, Argon2i, and Argon2id against all three RFC 9106 section 5 test vectors (secret key and associated data included)
- A PHC-encoded Argon2id hash produced outside this package verifies here; wrong password rejected
- Password hash → verify → wrong-password rejection for Argon2id (preferred), scrypt, and PBKDF2; parameter-upgrade detection; hostile parameter rejection (DoS guard on encoded hashes, including Argon2 memory/pass/lane caps)
- KDF budget boundaries at every verification cap and deterministic encoded-hash parser fuzz (`fuzz_tests.blood`): mutated encodings verify as false, hostile parameters are rejected before KDF work
- Canonical session/CSRF golden vectors (pinned wire strings), tamper, wrong-key, wrong-cookie, and expiry rejection; key rotation with re-issue under the newest key
- CSRF synchronizer token: forged value, wrong session, wrong key, and expiry all rejected; double-submit compare
- Rate limiter burst, exhaustion, and refill
- Validation: script injection, credential-in-URL, and scheme tricks rejected
- Header set completeness, CSP builder override, cookie attributes, audit hook
- Negative vectors: every single-character flip and every proper truncation of a session value and a CSRF token refused, CSP injection (semicolon breakout, header splitting, unknown directives) refused fail-closed, audit-log forging escaped, malformed encodings and parameter-smuggled stored hashes refused
- Long-input vectors (SHA-256 100,000 bytes, BLAKE2b 1,000 bytes, PBKDF2 two-block output), buffer wiping, hostile legacy-parameter rejection (scrypt parameter product, non-power-of-two `n`, PBKDF2 cap), and header/log injection rejection and escaping (cookie, CSP, audit)

Measured on the build machine (release binary, best-of-9 CPU time; the machine has SHA-NI and AVX2, and Python `hashlib` uses OpenSSL with hardware acceleration). SHA-256/HMAC/PBKDF2 run through the standard library implementation in `primitives.blood`, so they are not in this table:

| Workload | blood-security (pure Blood) | Python hashlib (OpenSSL) |
|---|---|---|
| BLAKE2b-512, 20 MB | 0.040 s (~500 MB/s) | 0.038 s (~526 MB/s) |
| Argon2id, default parameters (one hash) | 0.062 s CPU | — (not in hashlib) |
| scrypt, default parameters (one hash) | 0.129 s CPU | — |

Tune parameters to your hardware; the defaults follow OWASP guidance. Building your application with `BLOOD_CPU=native` gave a further small gain on this machine.

## How it compares

Feature coverage against what general-purpose stacks typically ship in their standard security layer. This is a feature checklist, not a security ranking — no stack can honestly claim that without independent audit.

| Capability | blood-security | Typical framework default |
|---|---|---|
| Memory-hard password hashing by default | ✅ Argon2id OWASP params | ⚠️ often bcrypt/PBKDF2, sometimes fast hash |
| Constant-time token compare everywhere | ✅ | ⚠️ varies by helper |
| CSRF double-submit bound to session | ✅ | ✅ usually |
| Session expiry + secret rotation built in | ✅ | ⚠️ rotation often manual |
| COOP + COEP + CORP headers by default | ✅ | ❌ rarely all three |
| CSP `default-src 'none'` strict default | ✅ | ⚠️ usually permissive starter |
| Rate limiter in the same package | ✅ | ❌ separate package |
| Audit log hook in the same package | ✅ | ❌ separate package |
| Fail-closed OS randomness | ✅ | ✅ usually |
| Independent security audit | ❌ not yet | ✅ major frameworks |

## Honest limits

- **Not audited.** This code has not had an independent security audit. It is not a substitute for one. See [SECURITY.md](SECURITY.md).
- **Argon2id lanes run sequentially.** With `p > 1` the lanes are computed slice by slice on one thread; the result is identical, the wall-clock benefit of parallel lanes is not there. The default `p=1` is unaffected.
- **Memory wiping is best effort.** The package zeroizes the heap buffers it owns — Argon2 memory and scratch, scrypt ROMix buffers, derived keys, and its own password copies — and exposes `wipe_bytes` for yours. It cannot wipe the caller's original password string, copies made elsewhere, registers, stack slots, or swapped-out pages, and no pure-language wipe can promise the compiler kept every store.
- **Verification caps.** Encoded hashes are rejected before any KDF work when parameters exceed: Argon2id `m > 262144 KiB`, `t > 10`, `p > 16`, or `m * t > 1048576`; scrypt non-power-of-two `n` or `128 * n * r * p > 256 MiB`; PBKDF2 more than 2,000,000 iterations; or an encoded string longer than 1024 characters. A tampered stored hash therefore cannot turn login into a denial of service. Hashes produced elsewhere above those caps will not verify here.
- **Argon2d and Argon2i are exposed for completeness** (and so every RFC 9106 vector is checked); Argon2id is the variant to use for passwords.
- **Constant-time is algorithmic.** Comparisons use the standard library constant-time comparison through `primitives.blood`; no implementation can promise cycle-exact timing on every CPU. Treat it as the standard defense, not a physical guarantee.
- **Blood itself is pre-alpha** and its own cryptography/TLS are unaudited upstream. SHA-256, HMAC-SHA256, constant-time comparison, and randomness are the standard library's, reached only through `primitives.blood`; Argon2, BLAKE2b, and scrypt are implemented here from their specs.
- **You still own the deployment:** secret storage, TLS termination, database access control, and dependency hygiene are outside this package.

## Security

Threat model, design decisions, and responsible disclosure: [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
