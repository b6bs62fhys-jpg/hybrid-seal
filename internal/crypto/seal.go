// Package crypto implements hybrid Post-Quantum authenticated encryption
// combining X25519 (classical ECDH) and ML-KEM-768 (NIST FIPS 203) with
// HKDF-SHA256 key derivation and AES-256-GCM over a fixed, AAD-bound header.
package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/hkdf"
)

const (
	// Magic identifies the hybrid-seal v1 wire format (8 ASCII bytes).
	Magic = "HSEAL001"

	MagicSize           = len(Magic)               // 8 bytes
	X25519KeySize       = 32                       // 32 bytes
	MLKEMCiphertextSize = mlkem.CiphertextSize768  // 1088 bytes
	MLKEMEncapKeySize   = mlkem.EncapsulationKeySize768 // 1184 bytes
	MLKEMSeedSize       = mlkem.SeedSize           // 64 bytes
	NonceSize           = 12                       // 96-bit AES-GCM nonce
	GCMTagSize          = 16                       // 128-bit AES-GCM tag
	AESKeySize          = 32                       // AES-256 key length

	// HeaderSize is the exact byte length of the authenticated header:
	// Magic (8) || Ephemeral X25519 PubKey (32) || ML-KEM-768 CT (1088) || Nonce (12) = 1140 bytes.
	HeaderSize = MagicSize + X25519KeySize + MLKEMCiphertextSize + NonceSize

	// MinSealedSize is the minimum valid sealed payload size (empty plaintext + GCM tag).
	MinSealedSize = HeaderSize + GCMTagSize

	// HKDFInfo domain-separates the AES-256-GCM key derivation for v1.
	HKDFInfo = "hybrid-seal-v1-x25519-mlkem768-aes256gcm"

	KeyFormatVersion = 1
	PublicKeyFormat  = "hybrid-seal-public-key"
	PrivateKeyFormat = "hybrid-seal-private-key"
	KeySuite         = "X25519+ML-KEM-768+AES-256-GCM"
)

var (
	ErrInvalidHeader = errors.New("invalid hybrid-seal header")
	ErrDecryptFailed = errors.New("decryption failed")
	ErrInvalidKey    = errors.New("invalid hybrid-seal key")
)

// PublicKey holds a recipient's X25519 public key and ML-KEM-768 encapsulation key.
type PublicKey struct {
	X25519 *ecdh.PublicKey
	MLKEM  *mlkem.EncapsulationKey768
}

// PrivateKey holds a recipient's X25519 private key and ML-KEM-768 decapsulation key.
type PrivateKey struct {
	X25519 *ecdh.PrivateKey
	MLKEM  *mlkem.DecapsulationKey768
}

// PublicKey derives the matching PublicKey from a PrivateKey.
func (sk *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{
		X25519: sk.X25519.PublicKey(),
		MLKEM:  sk.MLKEM.EncapsulationKey(),
	}
}

type publicKeyJSON struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	Suite      string `json:"suite"`
	X25519Pub  string `json:"x25519_pub"`
	MLKEM768EK string `json:"mlkem768_ek"`
}

type privateKeyJSON struct {
	Format       string `json:"format"`
	Version      int    `json:"version"`
	Suite        string `json:"suite"`
	X25519Priv   string `json:"x25519_priv"`
	MLKEM768Seed string `json:"mlkem768_seed"`
}

// GenerateKeyPair generates a fresh hybrid X25519 + ML-KEM-768 key pair.
func GenerateKeyPair() (*PublicKey, *PrivateKey, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate X25519 key: %w", err)
	}
	mlPriv, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, fmt.Errorf("generate ML-KEM-768 key: %w", err)
	}
	sk := &PrivateKey{X25519: xPriv, MLKEM: mlPriv}
	return sk.PublicKey(), sk, nil
}

// MarshalPublicKey serializes a PublicKey into versioned JSON with Base64 fields.
func MarshalPublicKey(pub *PublicKey) ([]byte, error) {
	if pub == nil || pub.X25519 == nil || pub.MLKEM == nil {
		return nil, fmt.Errorf("%w: nil public key", ErrInvalidKey)
	}
	doc := publicKeyJSON{
		Format:     PublicKeyFormat,
		Version:    KeyFormatVersion,
		Suite:      KeySuite,
		X25519Pub:  base64.StdEncoding.EncodeToString(pub.X25519.Bytes()),
		MLKEM768EK: base64.StdEncoding.EncodeToString(pub.MLKEM.Bytes()),
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	return append(out, '\n'), nil
}

// UnmarshalPublicKey parses and validates a versioned JSON PublicKey.
func UnmarshalPublicKey(data []byte) (*PublicKey, error) {
	var doc publicKeyJSON
	if err := decodeStrictJSON(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if doc.Format != PublicKeyFormat || doc.Version != KeyFormatVersion || doc.Suite != KeySuite {
		return nil, fmt.Errorf("%w: unsupported format/version/suite (%q v%d %q)", ErrInvalidKey, doc.Format, doc.Version, doc.Suite)
	}
	xBytes, err := base64.StdEncoding.DecodeString(doc.X25519Pub)
	if err != nil || len(xBytes) != X25519KeySize {
		return nil, fmt.Errorf("%w: invalid x25519_pub encoding or length", ErrInvalidKey)
	}
	ekBytes, err := base64.StdEncoding.DecodeString(doc.MLKEM768EK)
	if err != nil || len(ekBytes) != MLKEMEncapKeySize {
		return nil, fmt.Errorf("%w: invalid mlkem768_ek encoding or length", ErrInvalidKey)
	}
	xPub, err := ecdh.X25519().NewPublicKey(xBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse X25519 public key: %v", ErrInvalidKey, err)
	}
	mlPub, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse ML-KEM-768 encapsulation key: %v", ErrInvalidKey, err)
	}
	return &PublicKey{X25519: xPub, MLKEM: mlPub}, nil
}

// MarshalPrivateKey serializes a PrivateKey into versioned JSON using the
// canonical 32-byte X25519 scalar and 64-byte ML-KEM-768 seed.
func MarshalPrivateKey(priv *PrivateKey) ([]byte, error) {
	if priv == nil || priv.X25519 == nil || priv.MLKEM == nil {
		return nil, fmt.Errorf("%w: nil private key", ErrInvalidKey)
	}
	xBytes := priv.X25519.Bytes()
	defer clear(xBytes)
	mlSeed := priv.MLKEM.Bytes()
	defer clear(mlSeed)

	doc := privateKeyJSON{
		Format:       PrivateKeyFormat,
		Version:      KeyFormatVersion,
		Suite:        KeySuite,
		X25519Priv:   base64.StdEncoding.EncodeToString(xBytes),
		MLKEM768Seed: base64.StdEncoding.EncodeToString(mlSeed),
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	return append(out, '\n'), nil
}

// UnmarshalPrivateKey parses and validates an unencrypted versioned JSON PrivateKey.
func UnmarshalPrivateKey(data []byte) (*PrivateKey, error) {
	if encrypted, err := IsEncryptedPrivateKeyData(data); err == nil && encrypted {
		return nil, ErrPassphraseRequired
	}
	var doc privateKeyJSON
	if err := decodeStrictJSON(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if doc.Format != PrivateKeyFormat || doc.Version != KeyFormatVersion || doc.Suite != KeySuite {
		return nil, fmt.Errorf("%w: unsupported format/version/suite (%q v%d %q)", ErrInvalidKey, doc.Format, doc.Version, doc.Suite)
	}
	xBytes, err := base64.StdEncoding.DecodeString(doc.X25519Priv)
	defer clear(xBytes)
	if err != nil || len(xBytes) != X25519KeySize {
		return nil, fmt.Errorf("%w: invalid x25519_priv encoding or length", ErrInvalidKey)
	}
	mlSeed, err := base64.StdEncoding.DecodeString(doc.MLKEM768Seed)
	defer clear(mlSeed)
	if err != nil || len(mlSeed) != MLKEMSeedSize {
		return nil, fmt.Errorf("%w: invalid mlkem768_seed encoding or length", ErrInvalidKey)
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(xBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse X25519 private key: %v", ErrInvalidKey, err)
	}
	mlPriv, err := mlkem.NewDecapsulationKey768(mlSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: parse ML-KEM-768 decapsulation key: %v", ErrInvalidKey, err)
	}
	return &PrivateKey{X25519: xPriv, MLKEM: mlPriv}, nil
}

// SaveKeyPair generates an unencrypted hybrid key pair and writes <prefix>.pub (0644) and
// <prefix>.key (strictly 0600). Existing files are not overwritten unless force is true.
func SaveKeyPair(prefix string, force bool) (pubPath, privPath string, err error) {
	return SaveKeyPairWithPassphrase(prefix, force, nil)
}

// LoadPublicKey reads and validates a public key file from disk.
func LoadPublicKey(path string) (*PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key %s: %w", path, err)
	}
	return UnmarshalPublicKey(data)
}

// LoadPrivateKey reads and validates a private key file from disk.
func LoadPrivateKey(path string) (*PrivateKey, error) {
	data, err := os.ReadFile(path)
	defer clear(data)
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", path, err)
	}
	return UnmarshalPrivateKey(data)
}

// deriveAESKey combines X25519 and ML-KEM-768 shared secrets via HKDF-SHA256.
//
//	IKM  = ss_ecdh || ss_mlkem
//	Salt = ephemeral_x25519_pub || ct_mlkem
//	Info = "hybrid-seal-v1-x25519-mlkem768-aes256gcm"
func deriveAESKey(ssECDH, ssMLKEM, ephPub, ctMLKEM []byte) ([]byte, error) {
	if len(ssECDH) != X25519KeySize || len(ssMLKEM) != mlkem.SharedKeySize {
		return nil, errors.New("unexpected shared secret length")
	}
	if len(ephPub) != X25519KeySize || len(ctMLKEM) != MLKEMCiphertextSize {
		return nil, errors.New("unexpected KDF salt component length")
	}
	ikm := make([]byte, 0, len(ssECDH)+len(ssMLKEM))
	ikm = append(ikm, ssECDH...)
	ikm = append(ikm, ssMLKEM...)
	defer clear(ikm)

	salt := make([]byte, 0, len(ephPub)+len(ctMLKEM))
	salt = append(salt, ephPub...)
	salt = append(salt, ctMLKEM...)

	r := hkdf.New(sha256.New, ikm, salt, []byte(HKDFInfo))
	key := make([]byte, AESKeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		clear(key)
		return nil, fmt.Errorf("hkdf key derivation: %w", err)
	}
	return key, nil
}

// Encrypt seals plaintext for recipient using X25519 + ML-KEM-768 + AES-256-GCM.
// The full 1140-byte header is bound as AES-GCM Associated Data (AAD).
func Encrypt(recipient *PublicKey, plaintext []byte) ([]byte, error) {
	if recipient == nil || recipient.X25519 == nil || recipient.MLKEM == nil {
		return nil, fmt.Errorf("%w: nil recipient public key", ErrInvalidKey)
	}

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral X25519 key: %w", err)
	}
	ssECDH, err := ephPriv.ECDH(recipient.X25519)
	if err != nil {
		return nil, fmt.Errorf("X25519 ECDH: %w", err)
	}
	defer clear(ssECDH)

	ssMLKEM, ctMLKEM := recipient.MLKEM.Encapsulate()
	defer clear(ssMLKEM)

	ephPubBytes := ephPriv.PublicKey().Bytes()
	aesKey, err := deriveAESKey(ssECDH, ssMLKEM, ephPubBytes, ctMLKEM)
	if err != nil {
		return nil, err
	}
	defer clear(aesKey)

	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate GCM nonce: %w", err)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("init AES-256: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM: %w", err)
	}

	out := make([]byte, HeaderSize, HeaderSize+len(plaintext)+gcm.Overhead())
	copy(out[0:MagicSize], Magic)
	copy(out[MagicSize:MagicSize+X25519KeySize], ephPubBytes)
	copy(out[MagicSize+X25519KeySize:HeaderSize-NonceSize], ctMLKEM)
	copy(out[HeaderSize-NonceSize:HeaderSize], nonce)

	header := out[:HeaderSize]
	out = gcm.Seal(out, nonce, plaintext, header)
	return out, nil
}

// Decrypt validates the header, reconstructs both X25519 and ML-KEM-768 shared
// secrets, derives the AES-256-GCM key, and authenticates Tag + Header AAD.
func Decrypt(identity *PrivateKey, sealed []byte) ([]byte, error) {
	if identity == nil || identity.X25519 == nil || identity.MLKEM == nil {
		return nil, fmt.Errorf("%w: nil identity private key", ErrInvalidKey)
	}
	if len(sealed) < MinSealedSize {
		return nil, fmt.Errorf("%w: input too short (%d < %d bytes)", ErrInvalidHeader, len(sealed), MinSealedSize)
	}

	header := sealed[:HeaderSize]
	if !bytes.Equal(header[:MagicSize], []byte(Magic)) {
		return nil, fmt.Errorf("%w: magic or version mismatch (expected %q)", ErrInvalidHeader, Magic)
	}

	ephPubBytes := header[MagicSize : MagicSize+X25519KeySize]
	ctMLKEM := header[MagicSize+X25519KeySize : HeaderSize-NonceSize]
	nonce := header[HeaderSize-NonceSize : HeaderSize]
	ciphertextAndTag := sealed[HeaderSize:]

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral X25519 key: %v", ErrDecryptFailed, err)
	}
	ssECDH, err := identity.X25519.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("%w: X25519 ECDH failed: %v", ErrDecryptFailed, err)
	}
	defer clear(ssECDH)

	ssMLKEM, err := identity.MLKEM.Decapsulate(ctMLKEM)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM-768 decapsulation failed: %v", ErrDecryptFailed, err)
	}
	defer clear(ssMLKEM)

	aesKey, err := deriveAESKey(ssECDH, ssMLKEM, ephPubBytes, ctMLKEM)
	if err != nil {
		return nil, err
	}
	defer clear(aesKey)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("init AES-256: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertextAndTag, header)
	if err != nil {
		return nil, fmt.Errorf("%w: authentication tag or AAD mismatch", ErrDecryptFailed)
	}
	return plaintext, nil
}

// EncryptFile encrypts inPath for recipientPath using HSEAL002 STREAM chunked
// encryption in constant memory and writes the sealed output atomically to outPath.
func EncryptFile(recipientPath, inPath, outPath string) error {
	recipient, err := LoadPublicKey(recipientPath)
	if err != nil {
		return err
	}
	inFile, err := os.Open(inPath)
	if err != nil {
		return fmt.Errorf("open input %s: %w", inPath, err)
	}
	defer inFile.Close()

	if err := writeStreamAtomic(outPath, 0o644, func(w io.Writer) error {
		return EncryptStream(recipient, inFile, w)
	}); err != nil {
		return fmt.Errorf("encrypt %s -> %s: %w", inPath, outPath, err)
	}
	return nil
}

// DecryptFile verifies and decrypts inPath (supporting both HSEAL002 and legacy HSEAL001)
// using an unencrypted identity file. outPath is only created atomically after full authentication.
func DecryptFile(identityPath, inPath, outPath string) error {
	return DecryptFileWithPassphrase(identityPath, inPath, outPath, nil)
}

// DecryptFileWithPassphrase verifies and decrypts inPath (supporting both HSEAL002 and legacy HSEAL001)
// using an unencrypted or Argon2id-encrypted identity file. outPath is never created if authentication fails.
func DecryptFileWithPassphrase(identityPath, inPath, outPath string, passphrase []byte) error {
	identity, err := LoadPrivateKeyWithPassphrase(identityPath, passphrase)
	if err != nil {
		return err
	}
	inFile, err := os.Open(inPath)
	if err != nil {
		return fmt.Errorf("open input %s: %w", inPath, err)
	}
	defer inFile.Close()

	if err := writeStreamAtomic(outPath, 0o600, func(w io.Writer) error {
		return DecryptStream(identity, inFile, w)
	}); err != nil {
		return err
	}
	return nil
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

func writeFileWithMode(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
