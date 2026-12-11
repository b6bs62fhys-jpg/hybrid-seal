# Security Policy

## Development & Audit Status

`hybrid-seal` (`v0.2.0`) is under active development and has **not yet undergone an independent third-party cryptographic audit**. While it relies exclusively on well-vetted Go standard library primitives (`crypto/ecdh`, `crypto/mlkem`, `crypto/aes`, `crypto/cipher`, `crypto/sha256`, `crypto/rand`) and official `golang.org/x/crypto` packages (`hkdf`, `argon2`), evaluate your risk profile before using it as the sole protection layer for life-critical or regulated high-assurance secrets.

## Supported Versions

| Version | Format | Supported |
|---|---|---|
| `0.2.x` | `HSEAL002` (write/read), `HSEAL001` (read) | Yes |
| `0.1.x` | `HSEAL001` | Upgrade to `0.2.x` |

## Reporting a Vulnerability (Responsible Disclosure)

Please **do not** report security vulnerabilities, cryptographic flaws, or key-handling bugs in public GitHub issues.

Instead, report them confidentially via one of the following channels:
1. **GitHub Private Vulnerability Reporting (Preferred):** Use the **Security → Advisories → Report a vulnerability** button on the repository.
2. **Direct Contact:** If private advisories are unavailable, open a minimal issue asking for a private encrypted contact channel (and reference the maintainer's public `hybrid-seal` fingerprint before transmitting exploit details).

### What to Include
- Affected version (`hybrid-seal version`) and Go toolchain version (`go version`)
- Clear description of the vulnerability and security impact
- Minimal proof-of-concept or failing test case (e.g. for `go test -race ./...`)

### Response Expectations
- Acknowledgement within **72 hours**
- Coordinated fix and disclosure timeline agreed with the reporter before public advisory publication

## Cryptographic Scope & Non-Goals
- **Protected:** Hybrid confidentiality (`X25519 + ML-KEM-768`), STREAM chunk integrity/ordering/truncation detection (`HSEAL002`), header AAD binding, and optional private-key encryption at rest (`Argon2id` + `AES-256-GCM`).
- **Not in scope:** Sender authentication (anonymous public-key encryption), file-size padding/metadata hiding, side-channel protection on already compromised hosts, or recovering lost passphrases.
