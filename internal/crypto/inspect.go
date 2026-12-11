package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

const FingerprintPrefix = "HSEAL-FP:"

// Fingerprint computes a concise, collision-resistant 128-bit SHA-256 fingerprint
// over the combined recipient public key (X25519 || ML-KEM-768).
func Fingerprint(pub *PublicKey) (string, error) {
	if pub == nil || pub.X25519 == nil || pub.MLKEM == nil {
		return "", fmt.Errorf("%w: nil public key", ErrInvalidKey)
	}
	h := sha256.New()
	h.Write(pub.X25519.Bytes())
	h.Write(pub.MLKEM.Bytes())
	sum := h.Sum(nil)
	return fmt.Sprintf("%s%s:%s:%s:%s",
		FingerprintPrefix,
		hex.EncodeToString(sum[0:4]),
		hex.EncodeToString(sum[4:8]),
		hex.EncodeToString(sum[8:12]),
		hex.EncodeToString(sum[12:16]),
	), nil
}

// FingerprintFile loads a public key file and returns its HSEAL-FP fingerprint.
func FingerprintFile(pubPath string) (string, error) {
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		return "", err
	}
	return Fingerprint(pub)
}

// HeaderInfo describes validated metadata extracted from a sealed file header
// without requiring the recipient's private key.
type HeaderInfo struct {
	Magic         string
	Version       int
	Suite         string
	Mode          string
	HeaderSize    int
	FileSize      int64
	PlaintextSize int64
	ChunkSize     int
	ChunkCount    int64
	NonceStatus   string
}

// InspectFile validates the header of a sealed file (.hseal) on disk without
// reading its ciphertext payload into memory or requiring any private key.
func InspectFile(path string) (*HeaderInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open sealed file %s: %w", path, err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat sealed file %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidHeader, path)
	}
	return InspectReader(f, st.Size())
}

// InspectReader reads and validates an HSEAL001 or HSEAL002 header from r.
// If totalSize >= 0, structural size bounds (including minimum tag length and
// STREAM chunk alignment) are validated as well.
func InspectReader(r io.Reader, totalSize int64) (*HeaderInfo, error) {
	magic := make([]byte, MagicSize)
	if _, err := io.ReadFull(r, magic); err != nil {
		return nil, fmt.Errorf("%w: unable to read 8-byte magic (%v)", ErrInvalidHeader, err)
	}

	switch string(magic) {
	case Magic:
		header := make([]byte, HeaderSize)
		copy(header[:MagicSize], magic)
		if _, err := io.ReadFull(r, header[MagicSize:]); err != nil {
			return nil, fmt.Errorf("%w: truncated HSEAL001 header (%v)", ErrInvalidHeader, err)
		}
		if _, err := ecdh.X25519().NewPublicKey(header[MagicSize : MagicSize+X25519KeySize]); err != nil {
			return nil, fmt.Errorf("%w: invalid ephemeral X25519 public key: %v", ErrInvalidHeader, err)
		}
		nonce := header[HeaderSize-NonceSize : HeaderSize]
		nonceStatus := "embedded 96-bit random nonce (present, non-zero, header-bound AAD)"
		if bytes.Equal(nonce, make([]byte, NonceSize)) {
			nonceStatus = "embedded 96-bit nonce (WARNING: all-zero)"
		}
		ptSize := int64(-1)
		if totalSize >= 0 {
			if totalSize < int64(MinSealedSize) {
				return nil, fmt.Errorf("%w: file too short for HSEAL001 (%d < %d bytes)", ErrInvalidHeader, totalSize, MinSealedSize)
			}
			ptSize = totalSize - int64(MinSealedSize)
		}
		return &HeaderInfo{
			Magic:         Magic,
			Version:       1,
			Suite:         KeySuite,
			Mode:          "single-shot AES-256-GCM",
			HeaderSize:    HeaderSize,
			FileSize:      totalSize,
			PlaintextSize: ptSize,
			ChunkSize:     0,
			ChunkCount:    1,
			NonceStatus:   nonceStatus,
		}, nil

	case MagicV2:
		header := make([]byte, StreamHeaderSize)
		copy(header[:MagicSize], magic)
		if _, err := io.ReadFull(r, header[MagicSize:]); err != nil {
			return nil, fmt.Errorf("%w: truncated HSEAL002 header (%v)", ErrInvalidHeader, err)
		}
		if _, err := ecdh.X25519().NewPublicKey(header[MagicSize : MagicSize+X25519KeySize]); err != nil {
			return nil, fmt.Errorf("%w: invalid ephemeral X25519 public key: %v", ErrInvalidHeader, err)
		}
		ptSize := int64(-1)
		chunkCount := int64(-1)
		if totalSize >= 0 {
			if totalSize < int64(MinStreamSealedSize) {
				return nil, fmt.Errorf("%w: file too short for HSEAL002 (%d < %d bytes)", ErrInvalidHeader, totalSize, MinStreamSealedSize)
			}
			body := totalSize - int64(StreamHeaderSize)
			fullChunks := body / int64(StreamSealedChunkSize)
			rem := body % int64(StreamSealedChunkSize)
			if rem == 0 {
				chunkCount = fullChunks
				ptSize = fullChunks * int64(StreamChunkSize)
			} else if rem < int64(GCMTagSize) {
				return nil, fmt.Errorf("%w: truncated final chunk (%d trailing bytes < %d-byte GCM tag)", ErrInvalidHeader, rem, GCMTagSize)
			} else {
				chunkCount = fullChunks + 1
				ptSize = fullChunks*int64(StreamChunkSize) + (rem - int64(GCMTagSize))
			}
			if chunkCount-1 > int64(MaxChunkCounter) {
				return nil, fmt.Errorf("%w: chunk count %d exceeds 24-bit counter limit", ErrInvalidHeader, chunkCount)
			}
		}
		return &HeaderInfo{
			Magic:         MagicV2,
			Version:       2,
			Suite:         KeySuite,
			Mode:          "STREAM 64 KiB AES-256-GCM",
			HeaderSize:    StreamHeaderSize,
			FileSize:      totalSize,
			PlaintextSize: ptSize,
			ChunkSize:     StreamChunkSize,
			ChunkCount:    chunkCount,
			NonceStatus:   "HKDF-derived 64-bit prefix + 24-bit BE chunk counter + 8-bit final flag",
		}, nil

	default:
		return nil, fmt.Errorf("%w: unrecognized magic %q", ErrInvalidHeader, magic)
	}
}
