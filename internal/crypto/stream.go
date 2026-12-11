package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/hkdf"
)

const (
	// MagicV2 identifies the hybrid-seal v2 STREAM chunked wire format (8 ASCII bytes).
	MagicV2 = "HSEAL002"

	// StreamHeaderSize is MagicV2 (8) || Ephemeral X25519 PubKey (32) || ML-KEM-768 CT (1088) = 1128 bytes.
	StreamHeaderSize = MagicSize + X25519KeySize + MLKEMCiphertextSize

	// StreamChunkSize is the fixed 64 KiB plaintext chunk size for HSEAL002.
	StreamChunkSize = 64 * 1024

	// StreamSealedChunkSize is the maximum sealed size of one 64 KiB chunk (plaintext + 16-byte GCM tag).
	StreamSealedChunkSize = StreamChunkSize + GCMTagSize

	// MinStreamSealedSize is the minimum valid HSEAL002 payload (header + 1 empty final chunk tag).
	MinStreamSealedSize = StreamHeaderSize + GCMTagSize

	// StreamNoncePrefixSize is the 8-byte HKDF-derived per-stream nonce prefix.
	StreamNoncePrefixSize = 8

	// MaxChunkCounter is the maximum 24-bit Big-Endian chunk counter (2^24 - 1, ~1 TiB at 64 KiB/chunk).
	MaxChunkCounter = (1 << 24) - 1

	chunkFlagIntermediate byte = 0x00
	chunkFlagFinal        byte = 0x01

	// HKDFInfoV2 domain-separates v2 STREAM key + nonce prefix derivation from v1.
	HKDFInfoV2 = "hybrid-seal-v2-x25519-mlkem768-aes256gcm-stream"
)

// deriveStreamMaterial derives a 32-byte AES-256 key and an 8-byte nonce prefix
// using HKDF-SHA256 with IKM = ss_ecdh || ss_mlkem and Salt = eph_pub || ct_mlkem.
func deriveStreamMaterial(ssECDH, ssMLKEM, ephPub, ctMLKEM []byte) (aesKey, noncePrefix []byte, err error) {
	if len(ssECDH) != X25519KeySize || len(ssMLKEM) != mlkem.SharedKeySize {
		return nil, nil, errors.New("unexpected shared secret length")
	}
	if len(ephPub) != X25519KeySize || len(ctMLKEM) != MLKEMCiphertextSize {
		return nil, nil, errors.New("unexpected KDF salt component length")
	}

	ikm := make([]byte, 0, len(ssECDH)+len(ssMLKEM))
	ikm = append(ikm, ssECDH...)
	ikm = append(ikm, ssMLKEM...)
	defer clear(ikm)

	salt := make([]byte, 0, len(ephPub)+len(ctMLKEM))
	salt = append(salt, ephPub...)
	salt = append(salt, ctMLKEM...)

	r := hkdf.New(sha256.New, ikm, salt, []byte(HKDFInfoV2))
	raw := make([]byte, AESKeySize+StreamNoncePrefixSize)
	if _, err := io.ReadFull(r, raw); err != nil {
		clear(raw)
		return nil, nil, fmt.Errorf("hkdf stream derivation: %w", err)
	}
	aesKey = make([]byte, AESKeySize)
	noncePrefix = make([]byte, StreamNoncePrefixSize)
	copy(aesKey, raw[:AESKeySize])
	copy(noncePrefix, raw[AESKeySize:])
	clear(raw)
	return aesKey, noncePrefix, nil
}

// buildChunkNonce builds the 12-byte deterministic STREAM nonce:
// NoncePrefix (8 B) || ChunkCounter (3 B, Big-Endian) || FinalFlag (1 B).
func buildChunkNonce(dst *[NonceSize]byte, prefix []byte, counter uint32, final bool) error {
	if counter > MaxChunkCounter {
		return errors.New("stream chunk counter overflow (exceeds 2^24 chunks)")
	}
	copy(dst[0:StreamNoncePrefixSize], prefix)
	dst[8] = byte(counter >> 16)
	dst[9] = byte(counter >> 8)
	dst[10] = byte(counter)
	if final {
		dst[11] = chunkFlagFinal
	} else {
		dst[11] = chunkFlagIntermediate
	}
	return nil
}

// readFill reads from r into buf until buf is completely full or EOF is reached.
func readFill(r io.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, nil
			}
			return total, err
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
	}
	return total, nil
}

// EncryptStream encrypts plaintext from r into w using the HSEAL002 STREAM
// 64 KiB chunk format in constant memory. Chunk 0 binds the full 1128-byte header
// as AAD and the final chunk enforces FinalFlag == 0x01 against truncation.
func EncryptStream(recipient *PublicKey, r io.Reader, w io.Writer) error {
	if recipient == nil || recipient.X25519 == nil || recipient.MLKEM == nil {
		return fmt.Errorf("%w: nil recipient public key", ErrInvalidKey)
	}

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ephemeral X25519 key: %w", err)
	}
	ssECDH, err := ephPriv.ECDH(recipient.X25519)
	if err != nil {
		return fmt.Errorf("X25519 ECDH: %w", err)
	}
	defer clear(ssECDH)

	ssMLKEM, ctMLKEM := recipient.MLKEM.Encapsulate()
	defer clear(ssMLKEM)

	ephPubBytes := ephPriv.PublicKey().Bytes()
	aesKey, noncePrefix, err := deriveStreamMaterial(ssECDH, ssMLKEM, ephPubBytes, ctMLKEM)
	if err != nil {
		return err
	}
	defer clear(aesKey)
	defer clear(noncePrefix)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return fmt.Errorf("init AES-256: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("init AES-GCM: %w", err)
	}

	header := make([]byte, StreamHeaderSize)
	copy(header[0:MagicSize], MagicV2)
	copy(header[MagicSize:MagicSize+X25519KeySize], ephPubBytes)
	copy(header[MagicSize+X25519KeySize:StreamHeaderSize], ctMLKEM)

	if _, err := w.Write(header); err != nil {
		return fmt.Errorf("write stream header: %w", err)
	}

	// Read with a 1-byte lookahead so exact multiples of 64 KiB are tagged final
	// without emitting a spurious trailing empty chunk.
	inBuf := make([]byte, StreamChunkSize+1)
	defer clear(inBuf)
	ctBuf := make([]byte, 0, StreamSealedChunkSize)

	carry := 0
	var counter uint32
	var nonce [NonceSize]byte

	for {
		n, err := readFill(r, inBuf[carry:])
		if err != nil {
			return fmt.Errorf("read plaintext chunk %d: %w", counter, err)
		}
		have := carry + n

		var aad []byte
		if counter == 0 {
			aad = header
		}

		if have <= StreamChunkSize {
			if err := buildChunkNonce(&nonce, noncePrefix, counter, true); err != nil {
				return err
			}
			sealed := gcm.Seal(ctBuf[:0], nonce[:], inBuf[:have], aad)
			if _, err := w.Write(sealed); err != nil {
				return fmt.Errorf("write final chunk %d: %w", counter, err)
			}
			return nil
		}

		if err := buildChunkNonce(&nonce, noncePrefix, counter, false); err != nil {
			return err
		}
		sealed := gcm.Seal(ctBuf[:0], nonce[:], inBuf[:StreamChunkSize], aad)
		if _, err := w.Write(sealed); err != nil {
			return fmt.Errorf("write chunk %d: %w", counter, err)
		}

		inBuf[0] = inBuf[StreamChunkSize]
		carry = 1
		if counter == MaxChunkCounter {
			return errors.New("stream chunk counter overflow (exceeds 2^24 chunks)")
		}
		counter++
	}
}

// DecryptStream decrypts either HSEAL002 (STREAM 64 KiB chunks) or legacy HSEAL001
// payloads from r into w, authenticating every chunk and verifying FinalFlag == 0x01.
func DecryptStream(identity *PrivateKey, r io.Reader, w io.Writer) error {
	if identity == nil || identity.X25519 == nil || identity.MLKEM == nil {
		return fmt.Errorf("%w: nil identity private key", ErrInvalidKey)
	}

	magic := make([]byte, MagicSize)
	if _, err := io.ReadFull(r, magic); err != nil {
		return fmt.Errorf("%w: truncated magic (%v)", ErrInvalidHeader, err)
	}

	switch string(magic) {
	case Magic:
		// Full backwards compatibility with HSEAL001 single-shot format.
		rest, err := io.ReadAll(r)
		if err != nil {
			return fmt.Errorf("read HSEAL001 payload: %w", err)
		}
		full := make([]byte, 0, MagicSize+len(rest))
		full = append(full, magic...)
		full = append(full, rest...)
		pt, err := Decrypt(identity, full)
		if err != nil {
			return err
		}
		if _, err := w.Write(pt); err != nil {
			return fmt.Errorf("write decrypted output: %w", err)
		}
		return nil
	case MagicV2:
		return decryptStreamV2(identity, magic, r, w)
	default:
		return fmt.Errorf("%w: unrecognized magic %q", ErrInvalidHeader, magic)
	}
}

func decryptStreamV2(identity *PrivateKey, magic []byte, r io.Reader, w io.Writer) error {
	header := make([]byte, StreamHeaderSize)
	copy(header[:MagicSize], magic)
	if _, err := io.ReadFull(r, header[MagicSize:]); err != nil {
		return fmt.Errorf("%w: truncated HSEAL002 header (%v)", ErrInvalidHeader, err)
	}

	ephPubBytes := header[MagicSize : MagicSize+X25519KeySize]
	ctMLKEM := header[MagicSize+X25519KeySize : StreamHeaderSize]

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return fmt.Errorf("%w: invalid ephemeral X25519 key: %v", ErrDecryptFailed, err)
	}
	ssECDH, err := identity.X25519.ECDH(ephPub)
	if err != nil {
		return fmt.Errorf("%w: X25519 ECDH failed: %v", ErrDecryptFailed, err)
	}
	defer clear(ssECDH)

	ssMLKEM, err := identity.MLKEM.Decapsulate(ctMLKEM)
	if err != nil {
		return fmt.Errorf("%w: ML-KEM-768 decapsulation failed: %v", ErrDecryptFailed, err)
	}
	defer clear(ssMLKEM)

	aesKey, noncePrefix, err := deriveStreamMaterial(ssECDH, ssMLKEM, ephPubBytes, ctMLKEM)
	if err != nil {
		return err
	}
	defer clear(aesKey)
	defer clear(noncePrefix)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return fmt.Errorf("init AES-256: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("init AES-GCM: %w", err)
	}

	// Read with a 1-byte lookahead to unambiguously detect the final chunk.
	inBuf := make([]byte, StreamSealedChunkSize+1)
	ptBuf := make([]byte, 0, StreamChunkSize)
	defer clear(ptBuf[:cap(ptBuf)])

	carry := 0
	var counter uint32
	var nonce [NonceSize]byte

	for {
		n, err := readFill(r, inBuf[carry:])
		if err != nil {
			return fmt.Errorf("read ciphertext chunk %d: %w", counter, err)
		}
		have := carry + n
		if have < GCMTagSize {
			return fmt.Errorf("%w: truncated ciphertext at chunk %d", ErrDecryptFailed, counter)
		}

		var aad []byte
		if counter == 0 {
			aad = header
		}

		if have <= StreamSealedChunkSize {
			if err := buildChunkNonce(&nonce, noncePrefix, counter, true); err != nil {
				return err
			}
			pt, err := gcm.Open(ptBuf[:0], nonce[:], inBuf[:have], aad)
			if err != nil {
				return fmt.Errorf("%w: final chunk %d authentication failed (wrong key, truncation, or tampering)", ErrDecryptFailed, counter)
			}
			if len(pt) > 0 {
				if _, err := w.Write(pt); err != nil {
					return fmt.Errorf("write final plaintext chunk %d: %w", counter, err)
				}
			}
			return nil
		}

		if err := buildChunkNonce(&nonce, noncePrefix, counter, false); err != nil {
			return err
		}
		pt, err := gcm.Open(ptBuf[:0], nonce[:], inBuf[:StreamSealedChunkSize], aad)
		if err != nil {
			return fmt.Errorf("%w: chunk %d authentication failed (wrong key, reordering, or tampering)", ErrDecryptFailed, counter)
		}
		if _, err := w.Write(pt); err != nil {
			return fmt.Errorf("write plaintext chunk %d: %w", counter, err)
		}

		inBuf[0] = inBuf[StreamSealedChunkSize]
		carry = 1
		if counter == MaxChunkCounter {
			return fmt.Errorf("%w: stream exceeds maximum chunk count", ErrDecryptFailed)
		}
		counter++
	}
}

// writeStreamAtomic streams into a temporary file in the target directory and
// renames it into place only when fn returns nil, preventing partial or unauthenticated output.
func writeStreamAtomic(outPath string, mode os.FileMode, fn func(w io.Writer) error) (retErr error) {
	dir := filepath.Dir(outPath)
	if dir == "" {
		dir = "."
	}
	if dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".hybrid-seal-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		if retErr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := fn(tmp); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, outPath)
}

// EncryptStreamBytes is a convenience helper encrypting plaintext bytes into HSEAL002 format.
func EncryptStreamBytes(recipient *PublicKey, plaintext []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := EncryptStream(recipient, bytes.NewReader(plaintext), &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// DecryptStreamBytes is a convenience helper decrypting HSEAL002 or HSEAL001 bytes.
func DecryptStreamBytes(identity *PrivateKey, sealed []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := DecryptStream(identity, bytes.NewReader(sealed), &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
