# blood-security

🩸 The security layer for Blood Lang applications — part of **Bloodstack**, the application layer for Blood Lang.

Pure Blood. No FFI. Every cryptographic primitive is implemented from its public specification and verified against published test vectors.

**Vision:** the most secure application stack we can prove — every claim in this README is backed by a test in this repository. Where a stronger option exists that we have not proven yet, we say so plainly (see [Honest limits](#honest-limits)).

## What's inside

| Area | What you get | Standard |
|---|---|---|
| Password hashing | **Argon2id** `m=19456 KiB, t=2, p=1`, 16-byte OS salt, 32-byte tag, PHC encoded format with parameter upgrade detection | RFC 9106, OWASP parameters |
| Password hashing (alt) | scrypt `n=32768, r=8, p=1`; PBKDF2-HMAC-SHA256, 600,000 iterations — both still verify, flagged for rehash | RFC 7914 / RFC 8018, OWASP parameters |
| Hashing / MAC | SHA-256, HMAC-SHA256, BLAKE2b (variable output) | FIPS 180-4, RFC 2104, RFC 7693 |
| Constant-time compare | All token/signature/password comparisons | No early exit, length folded in |
| Secure random | OS randomness via the Blood `Random` service, fail-closed | No weak fallback, ever |
| CSRF | Double-submit token bound to session id via HMAC | Constant-time verify |
| Sessions | HMAC-signed tokens, expiry, secret rotation with grace window | Tamper + expiry tested |
| Rate limiting | Token bucket with injectable clock | Burst + refill tested |
| Input validation | Strict email / URL / username / password policy | Fail-closed, length caps |
| Output encoding | HTML escape | `& < > " '` |
| Security headers | CSP strict (`default-src 'none'`), HSTS preload, nosniff, frame deny, no-referrer, Permissions-Policy, COOP/COEP/CORP, no-store | One call |
| Cookies | `HttpOnly; Secure; SameSite=Lax` session cookie builder | — |
| Audit | Structured audit event log with caller-forwarded sink line | Secrets never logged by design |

## Install

```bash
blood pkg add github:0xLulzSec/blood-security@v0.2.0 --name blood_security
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

    // Signed session token with expiry
    let secret = blood_security.bytes_of("load-this-from-your-secret-store")
    let token = blood_security.session_issue(secret, "user:42", 1735689600, 3600)

    // Strict security headers for every response
    let headers = blood_security.security_headers()

    std.sys.Stdio.write_out("ok=${ok} upgrade=${upgrade}\n")?
}
```

## Proven by tests

`blood test --release` — **22 passed, 0 failed** (Blood 0.0.28):

- SHA-256 against FIPS 180-4 vectors (empty, `abc`, multi-block)
- HMAC-SHA256 against RFC 4231 test case 1
- PBKDF2-HMAC-SHA256 against published vectors (1 and 4096 iterations)
- scrypt against the RFC 7914 test vector
- BLAKE2b against published vectors (empty, `abc`, 32-byte output)
- Argon2d, Argon2i, and Argon2id against all three RFC 9106 section 5 test vectors (secret key and associated data included)
- A PHC-encoded Argon2id hash produced outside this package verifies here; wrong password rejected
- Password hash → verify → wrong-password rejection for Argon2id (preferred), scrypt, and PBKDF2; parameter-upgrade detection; hostile parameter rejection (DoS guard on encoded hashes, including Argon2 memory/pass/lane caps)
- Session token tamper, wrong-key, and expiry rejection; rotation from a previous secret
- CSRF double-submit: forged value, wrong session, and wrong secret all rejected
- Rate limiter burst, exhaustion, and refill
- Validation: script injection, credential-in-URL, and scheme tricks rejected
- Header set completeness, CSP builder override, cookie attributes, audit hook

Measured on the build machine (release binary): Argon2id hash + verify at the default parameters ≈ 0.5 s total. Tune parameters to your hardware; the defaults follow OWASP guidance.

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
- **No memory wiping guarantee.** Password and key material in memory is not explicitly zeroized after use; the runtime and allocator decide when it is overwritten.
- **Verification caps.** Encoded Argon2id hashes with `m > 262144 KiB`, `t > 10`, `p > 16`, or `m * t > 1048576` are rejected before any KDF work, so a tampered stored hash cannot turn login into a denial of service. Hashes produced elsewhere above those caps will not verify here.
- **Argon2d and Argon2i are exposed for completeness** (and so every RFC 9106 vector is checked); Argon2id is the variant to use for passwords.
- **Pure Blood means no hardware acceleration.** SHA-256 here does not use SHA-NI. That is a performance limit, not a correctness one — parameters are set so the work factor stays meaningful.
- **Constant-time is algorithmic.** The compare loops never exit early, but no pure-language implementation can promise cycle-exact timing on every CPU. Treat it as the standard defense, not a physical guarantee.
- **Blood itself is pre-alpha** and its own cryptography/TLS are unaudited upstream. This package does not depend on upstream crypto; it implements its primitives from spec.
- **You still own the deployment:** secret storage, TLS termination, database access control, and dependency hygiene are outside this package.

## Security

Threat model, design decisions, and responsible disclosure: [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
