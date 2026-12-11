package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/argon2"
)

const (
	Argon2KDFName          = "argon2id"
	Argon2Time      uint32 = 3
	Argon2MemoryKiB uint32 = 64 * 1024 // 64 MiB
	Argon2Threads   uint8  = 4
	Argon2KeyLen    uint32 = 32
	Argon2SaltSize         = 16
	KeyWrapCipher          = "AES-256-GCM"

	maxArgon2Time      uint32 = 64
	minArgon2MemoryKiB uint32 = 8 * 1024
	maxArgon2MemoryKiB uint32 = 1024 * 1024 // 1 GiB upper safety cap against DoS
	maxArgon2Threads   uint8  = 32
)

var (
	ErrPassphraseRequired = errors.New("passphrase required for encrypted private key")
	ErrWrongPassphrase    = errors.New("incorrect passphrase or corrupted encrypted private key")
)

type argon2ParamsJSON struct {
	Name      string `json:"name"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	KeyLen    uint32 `json:"key_len"`
	Salt      string `json:"salt"`
}

type encryptedPrivateKeyJSON struct {
	Format     string           `json:"format"`
	Version    int              `json:"version"`
	Suite      string           `json:"suite"`
	Encrypted  bool             `json:"encrypted"`
	KDF        argon2ParamsJSON `json:"kdf"`
	Cipher     string           `json:"cipher"`
	Nonce      string           `json:"nonce"`
	Ciphertext string           `json:"ciphertext"`
}

type privateKeyProbeJSON struct {
	Encrypted bool `json:"encrypted"`
}

func keyEnvelopeAAD(kdf argon2ParamsJSON, salt, nonce []byte) []byte {
	prefix := fmt.Sprintf("%s:v%d:%s:%s:t=%d,m=%d,p=%d,l=%d:%s:",
		PrivateKeyFormat, KeyFormatVersion, KeySuite,
		kdf.Name, kdf.Time, kdf.MemoryKiB, kdf.Threads, kdf.KeyLen, KeyWrapCipher,
	)
	aad := make([]byte, 0, len(prefix)+len(salt)+len(nonce))
	aad = append(aad, prefix...)
	aad = append(aad, salt...)
	aad = append(aad, nonce...)
	return aad
}

// MarshalEncryptedPrivateKey encrypts priv into a versioned JSON envelope using
// Argon2id (t=3, m=64 MiB, p=4, keyLen=32) + 16-byte salt + AES-256-GCM.
func MarshalEncryptedPrivateKey(priv *PrivateKey, passphrase []byte) ([]byte, error) {
	if priv == nil || priv.X25519 == nil || priv.MLKEM == nil {
		return nil, fmt.Errorf("%w: nil private key", ErrInvalidKey)
	}
	if len(passphrase) == 0 {
		return nil, errors.New("passphrase must not be empty")
	}

	plainJSON, err := MarshalPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	defer clear(plainJSON)

	salt := make([]byte, Argon2SaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate argon2id salt: %w", err)
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate key-wrap nonce: %w", err)
	}

	kdfParams := argon2ParamsJSON{
		Name:      Argon2KDFName,
		Time:      Argon2Time,
		MemoryKiB: Argon2MemoryKiB,
		Threads:   Argon2Threads,
		KeyLen:    Argon2KeyLen,
		Salt:      base64.StdEncoding.EncodeToString(salt),
	}

	wrapKey := argon2.IDKey(passphrase, salt, kdfParams.Time, kdfParams.MemoryKiB, kdfParams.Threads, kdfParams.KeyLen)
	defer clear(wrapKey)

	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return nil, fmt.Errorf("init AES-256 key wrap: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM key wrap: %w", err)
	}

	aad := keyEnvelopeAAD(kdfParams, salt, nonce)
	ct := gcm.Seal(nil, nonce, plainJSON, aad)

	doc := encryptedPrivateKeyJSON{
		Format:     PrivateKeyFormat,
		Version:    KeyFormatVersion,
		Suite:      KeySuite,
		Encrypted:  true,
		KDF:        kdfParams,
		Cipher:     KeyWrapCipher,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal encrypted private key: %w", err)
	}
	return append(out, '\n'), nil
}

// IsEncryptedPrivateKeyData reports whether serialized private key JSON is passphrase-protected.
func IsEncryptedPrivateKeyData(data []byte) (bool, error) {
	var probe privateKeyProbeJSON
	if err := json.Unmarshal(data, &probe); err != nil {
		return false, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return probe.Encrypted, nil
}

// IsEncryptedPrivateKey reports whether the private key file at path requires a passphrase.
func IsEncryptedPrivateKey(path string) (bool, error) {
	data, err := os.ReadFile(path)
	defer clear(data)
	if err != nil {
		return false, fmt.Errorf("read private key %s: %w", path, err)
	}
	return IsEncryptedPrivateKeyData(data)
}

// UnmarshalPrivateKeyWithPassphrase parses either an unencrypted or Argon2id-encrypted PrivateKey.
func UnmarshalPrivateKeyWithPassphrase(data, passphrase []byte) (*PrivateKey, error) {
	encrypted, err := IsEncryptedPrivateKeyData(data)
	if err != nil {
		return nil, err
	}
	if !encrypted {
		return UnmarshalPrivateKey(data)
	}
	if len(passphrase) == 0 {
		return nil, ErrPassphraseRequired
	}

	var doc encryptedPrivateKeyJSON
	if err := decodeStrictJSON(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if doc.Format != PrivateKeyFormat || doc.Version != KeyFormatVersion || doc.Suite != KeySuite {
		return nil, fmt.Errorf("%w: unsupported encrypted key format/version/suite", ErrInvalidKey)
	}
	if !doc.Encrypted || doc.Cipher != KeyWrapCipher || doc.KDF.Name != Argon2KDFName {
		return nil, fmt.Errorf("%w: unsupported key encryption cipher or KDF", ErrInvalidKey)
	}
	if doc.KDF.Time < 1 || doc.KDF.Time > maxArgon2Time ||
		doc.KDF.MemoryKiB < minArgon2MemoryKiB || doc.KDF.MemoryKiB > maxArgon2MemoryKiB ||
		doc.KDF.Threads < 1 || doc.KDF.Threads > maxArgon2Threads ||
		doc.KDF.KeyLen != Argon2KeyLen {
		return nil, fmt.Errorf("%w: Argon2id parameters out of safe bounds", ErrInvalidKey)
	}

	salt, err := base64.StdEncoding.DecodeString(doc.KDF.Salt)
	if err != nil || len(salt) != Argon2SaltSize {
		return nil, fmt.Errorf("%w: invalid argon2id salt", ErrInvalidKey)
	}
	nonce, err := base64.StdEncoding.DecodeString(doc.Nonce)
	if err != nil || len(nonce) != NonceSize {
		return nil, fmt.Errorf("%w: invalid key-wrap nonce", ErrInvalidKey)
	}
	ct, err := base64.StdEncoding.DecodeString(doc.Ciphertext)
	if err != nil || len(ct) < GCMTagSize {
		return nil, fmt.Errorf("%w: invalid key-wrap ciphertext", ErrInvalidKey)
	}

	wrapKey := argon2.IDKey(passphrase, salt, doc.KDF.Time, doc.KDF.MemoryKiB, doc.KDF.Threads, doc.KDF.KeyLen)
	defer clear(wrapKey)

	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return nil, fmt.Errorf("init AES-256 key unwrap: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM key unwrap: %w", err)
	}

	aad := keyEnvelopeAAD(doc.KDF, salt, nonce)
	plainJSON, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	defer clear(plainJSON)

	return UnmarshalPrivateKey(plainJSON)
}

// SaveKeyPairWithPassphrase generates a hybrid key pair and writes <prefix>.pub (0644)
// and <prefix>.key (strictly 0600). When passphrase is non-empty, <prefix>.key is
// encrypted with Argon2id + AES-256-GCM.
func SaveKeyPairWithPassphrase(prefix string, force bool, passphrase []byte) (pubPath, privPath string, err error) {
	if prefix == "" {
		return "", "", errors.New("output key prefix must not be empty")
	}
	pubPath = prefix + ".pub"
	privPath = prefix + ".key"

	if !force {
		for _, p := range []string{pubPath, privPath} {
			if _, statErr := os.Stat(p); statErr == nil {
				return "", "", fmt.Errorf("refusing to overwrite existing file %s (pass --force to overwrite)", p)
			}
		}
	}

	pub, priv, err := GenerateKeyPair()
	if err != nil {
		return "", "", err
	}
	pubJSON, err := MarshalPublicKey(pub)
	if err != nil {
		return "", "", err
	}

	var privJSON []byte
	if len(passphrase) > 0 {
		privJSON, err = MarshalEncryptedPrivateKey(priv, passphrase)
	} else {
		privJSON, err = MarshalPrivateKey(priv)
	}
	defer clear(privJSON)
	if err != nil {
		return "", "", err
	}

	if err := writeFileWithMode(privPath, privJSON, 0o600); err != nil {
		return "", "", fmt.Errorf("write private key %s: %w", privPath, err)
	}
	if err := writeFileWithMode(pubPath, pubJSON, 0o644); err != nil {
		_ = os.Remove(privPath)
		return "", "", fmt.Errorf("write public key %s: %w", pubPath, err)
	}
	return pubPath, privPath, nil
}

// LoadPrivateKeyWithPassphrase reads and validates an unencrypted or passphrase-protected key file.
func LoadPrivateKeyWithPassphrase(path string, passphrase []byte) (*PrivateKey, error) {
	data, err := os.ReadFile(path)
	defer clear(data)
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", path, err)
	}
	return UnmarshalPrivateKeyWithPassphrase(data, passphrase)
}
