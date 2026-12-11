# hybrid-seal

A lean, auditable, pure-Go CLI tool for **hybrid Post-Quantum file encryption** combining **X25519** (classical ECDH) and **ML-KEM-768** (NIST FIPS 203) with **HKDF-SHA256**, **AES-256-GCM** (STREAM 64 KiB chunking), and optional **Argon2id** private-key protection.

> **Status (`v0.2.0`):** Active development; no independent third-party cryptographic audit has been completed yet. See [SECURITY.md](SECURITY.md) for disclosure guidelines and scope.

- **Pure Go (`>= 1.24`, `CGO_ENABLED=0`):** Built exclusively on Go's standard library (`crypto/ecdh`, `crypto/mlkem`, `crypto/aes`, `crypto/cipher`, `crypto/sha256`, `crypto/rand`) plus official `golang.org/x/crypto` (`hkdf`, `argon2`) and `golang.org/x/term`.
- **Constant-memory streaming (`HSEAL002`):** Encrypts and decrypts arbitrarily large files in authenticated 64 KiB STREAM chunks with atomic temporary output (no unauthenticated plaintext ever lands in `--out`).
- **Backwards compatible:** `decrypt` and `inspect` transparently support both `HSEAL002` (v2 streaming) and legacy `HSEAL001` (v1 single-shot) files.
- **BSI / NIST hybrid principle:** Confidentiality holds as long as **either** X25519 **or** ML-KEM-768 remains unbroken.

---

## Installation & Build

Requires Go `>= 1.24`.

```bash
# Pure-Go static binary (zero CGO)
CGO_ENABLED=0 go build -trimpath -o hybrid-seal ./cmd/hybrid-seal

# Run full test suite with race detector
go test -race -v ./...
```

---

## Example Workflows

### 1. Generate a Hybrid Identity Key Pair
```bash
# Unencrypted keypair (mode 0600 on identity.key)
./hybrid-seal keygen --out identity

# Passphrase-protected keypair (interactive TTY prompt, Argon2id + AES-256-GCM)
./hybrid-seal keygen --out identity --passphrase
```
Passphrases are **never** accepted as CLI flags (avoiding shell history and process-table leaks); `--passphrase` always prompts interactively with echo disabled via `golang.org/x/term`. Existing key files are never overwritten unless `--force` is passed.

### 2. Verify a Recipient's Public Key Fingerprint
```bash
./hybrid-seal fingerprint --pub identity.pub
# Example: HSEAL-FP:9f4c2a1b:7e8d0123:456789ab:cdef0123
```
Computes the 128-bit truncated `SHA-256(x25519_pub || mlkem768_ek)` fingerprint so recipients can verify keys out-of-band.

### 3. Encrypt a File (`HSEAL002` Streaming)
```bash
./hybrid-seal encrypt \
  --recipient identity.pub \
  --in secret.bin \
  --out secret.bin.hseal
```

### 4. Inspect a Sealed Header (No Private Key Needed)
```bash
./hybrid-seal inspect --in secret.bin.hseal
```
Reads and validates only the header (`Magic`, version, cipher suite, header/file/payload size, chunk count, and nonce status) without loading the payload or requiring `identity.key`.

### 5. Decrypt & Authenticate a Sealed File (`HSEAL002` or `HSEAL001`)
```bash
./hybrid-seal decrypt \
  --identity identity.key \
  --in secret.bin.hseal \
  --out secret.bin
```
If `identity.key` is Argon2id-protected, `decrypt` automatically prompts interactively for the passphrase. Decryption streams into an isolated `0600` temporary file and atomically renames to `--out` **only after every chunk and `FinalFlag == 0x01` authenticate cleanly**.

---

## Cryptographic Design

### Hybrid KEM + STREAM AEAD (`HSEAL002`)
1. Generate a fresh ephemeral X25519 key pair `(eph_priv, eph_pub)` and compute `ss_ecdh = X25519(eph_priv, recipient.x25519_pub)`.
2. Run ML-KEM-768 encapsulation against `recipient.mlkem768_ek`, obtaining `(ss_mlkem, ct_mlkem)`.
3. Derive a 32-byte AES-256 key and an 8-byte STREAM `NoncePrefix` via **HKDF-SHA256**:
   - `IKM  = ss_ecdh || ss_mlkem` (64 bytes)
   - `Salt = ephemeral_x25519_pub || ct_mlkem` (1120 bytes)
   - `Info = "hybrid-seal-v2-x25519-mlkem768-aes256gcm-stream"`
4. Partition plaintext into fixed **64 KiB** (`65536` B) chunks (up to $2^{24}$ chunks / ~1 TiB max) and encrypt each chunk `i` with **AES-256-GCM** using the deterministic 12-byte nonce:
   - `Nonce_i = NoncePrefix (8 B) || ChunkCounter (3 B, Big-Endian) || FinalFlag (1 B: 0x00 intermediate, 0x01 final)`
   - **Chunk 0** binds the entire 1128-byte header (`HSEAL002 || eph_x25519_pub || ct_mlkem`) as `AAD`.
   - The decryptor enforces `FinalFlag == 0x01` strictly at EOF, preventing truncation, chunk reordering, chunk duplication, and trailing-byte injection.
5. Zeroize intermediate secret buffers (`ss_ecdh`, `ss_mlkem`, `IKM`, `aesKey`, `noncePrefix`, key wrap buffers, plaintext buffers) via `clear()`.

### Optional Private Key Encryption (`Argon2id`)
When `keygen --passphrase` is used, `identity.key` (`0600`) stores an authenticated JSON envelope:
- **KDF:** `Argon2id` (`Time = 3`, `Memory = 65536 KiB` [64 MiB], `Threads = 4`, `KeyLen = 32`, random 16-byte salt).
- **Cipher:** `AES-256-GCM` with random 12-byte nonce, binding the KDF metadata, parameters, salt, and nonce as `AAD` (preventing KDF parameter downgrade attacks).
- **Backwards compatibility:** Unencrypted `identity.key` files (without `"encrypted": true`) continue to work seamlessly without prompting.

---

## Binary Wire Formats

### `HSEAL002` (v2 — Default STREAM 64 KiB Format)

| Offset | Length (bytes) | Field | Description |
|---|---:|---|---|
| `0` | `8` | `Magic` | ASCII `"HSEAL002"` |
| `8` | `32` | `EphemeralX25519Pub` | Sender's ephemeral X25519 public key |
| `40` | `1088` | `MLKEM768Ciphertext` | ML-KEM-768 ciphertext (`mlkem.CiphertextSize768`) |
| `1128` | `variable` | `Chunks[0..k]` | Sealed chunks: `65552` B each for intermediate chunks (`FinalFlag=0x00`), `16..65552` B for final chunk (`FinalFlag=0x01`) |

- **Header size (AAD on chunk 0):** `1128` bytes.
- **Minimum valid file size:** `1144` bytes (header + 16-byte tag for empty 0-byte payload).

### `HSEAL001` (v1 — Legacy Single-Shot Format, Read-Compatible)

| Offset | Length (bytes) | Field | Description |
|---|---:|---|---|
| `0` | `8` | `Magic` | ASCII `"HSEAL001"` |
| `8` | `32` | `EphemeralX25519Pub` | Sender's ephemeral X25519 public key |
| `40` | `1088` | `MLKEM768Ciphertext` | ML-KEM-768 ciphertext |
| `1128` | `12` | `Nonce` | Random 96-bit AES-256-GCM nonce |
| `1140` | `N + 16` | `CiphertextAndTag` | Single AES-256-GCM ciphertext + 16-byte tag (full 1140-byte header as AAD) |

---

## Threat Model

### In Scope (Protected)
- **Harvest Now, Decrypt Later (CRQC):** Breaking X25519 via Shor's algorithm does not recover `ss_mlkem` or the derived AES-256 key.
- **Classical hedge:** Breaking ML-KEM-768 alone does not recover `ss_ecdh` or the derived AES-256 key.
- **Active tampering, truncation, reordering & duplication:** Modifying the header, swapping/duplicating chunks, truncating the final chunk, or appending bytes fails authentication before `--out` is created.
- **Private-key theft at rest (with `--passphrase`):** Offline brute-force resistance via memory-hard Argon2id (64 MiB) + authenticated KDF parameters.

### Out of Scope (Assumptions & Limits)
- **Sender authentication:** Encryption is anonymous public-key encryption; sign files separately if sender identity must be verified.
- **Metadata hiding:** Plaintext length (exact to the byte) and file timestamps are not padded or hidden.
- **Compromised endpoint:** No local encryption tool can protect secrets while an attacker controls the host executing `keygen`/`decrypt`.
