package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestStream20MiBRoundtrip(t *testing.T) {
	dir := t.TempDir()
	pubPath, privPath, err := SaveKeyPair(filepath.Join(dir, "id"), false)
	if err != nil {
		t.Fatalf("SaveKeyPair: %v", err)
	}

	const size20MiB = 20 * 1024 * 1024
	inPath := filepath.Join(dir, "payload20m.bin")
	encPath := filepath.Join(dir, "payload20m.bin.hseal")
	decPath := filepath.Join(dir, "restored20m.bin")

	// Stream 20 MiB of random data directly to disk while hashing.
	srcHash := sha256.New()
	srcFile, err := os.Create(inPath)
	if err != nil {
		t.Fatalf("create input: %v", err)
	}
	if _, err := io.CopyN(io.MultiWriter(srcFile, srcHash), rand.Reader, size20MiB); err != nil {
		_ = srcFile.Close()
		t.Fatalf("generate 20 MiB input: %v", err)
	}
	if err := srcFile.Close(); err != nil {
		t.Fatalf("close input: %v", err)
	}
	wantSum := srcHash.Sum(nil)

	if err := EncryptFile(pubPath, inPath, encPath); err != nil {
		t.Fatalf("EncryptFile 20 MiB: %v", err)
	}

	info, err := InspectFile(encPath)
	if err != nil {
		t.Fatalf("InspectFile 20 MiB: %v", err)
	}
	if info.Magic != MagicV2 || info.Version != 2 {
		t.Fatalf("inspect magic/version = %q v%d, want %q v2", info.Magic, info.Version, MagicV2)
	}
	if info.PlaintextSize != size20MiB || info.ChunkCount != size20MiB/StreamChunkSize {
		t.Fatalf("inspect size/chunks = %d/%d, want %d/%d", info.PlaintextSize, info.ChunkCount, size20MiB, size20MiB/StreamChunkSize)
	}

	if err := DecryptFile(privPath, encPath, decPath); err != nil {
		t.Fatalf("DecryptFile 20 MiB: %v", err)
	}

	dstFile, err := os.Open(decPath)
	if err != nil {
		t.Fatalf("open restored: %v", err)
	}
	defer dstFile.Close()
	dstHash := sha256.New()
	if _, err := io.Copy(dstHash, dstFile); err != nil {
		t.Fatalf("hash restored: %v", err)
	}
	if !bytes.Equal(dstHash.Sum(nil), wantSum) {
		t.Fatal("20 MiB streaming roundtrip SHA-256 mismatch")
	}
}

func TestStreamChunkBoundaries(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	sizes := []int{
		0,
		1,
		StreamChunkSize - 1,
		StreamChunkSize,
		StreamChunkSize + 1,
		2 * StreamChunkSize,
		2*StreamChunkSize + 17,
	}

	for _, sz := range sizes {
		pt := make([]byte, sz)
		if _, err := io.ReadFull(rand.Reader, pt); err != nil {
			t.Fatalf("rand %d: %v", sz, err)
		}
		sealed, err := EncryptStreamBytes(pub, pt)
		if err != nil {
			t.Fatalf("EncryptStreamBytes(%d): %v", sz, err)
		}
		chunks := 1
		if sz > 0 {
			chunks = (sz + StreamChunkSize - 1) / StreamChunkSize
		}
		wantLen := StreamHeaderSize + sz + chunks*GCMTagSize
		if len(sealed) != wantLen {
			t.Fatalf("sz=%d: sealed len=%d, want %d (chunks=%d)", sz, len(sealed), wantLen, chunks)
		}

		info, err := InspectReader(bytes.NewReader(sealed), int64(len(sealed)))
		if err != nil {
			t.Fatalf("InspectReader(%d): %v", sz, err)
		}
		if info.PlaintextSize != int64(sz) || info.ChunkCount != int64(chunks) {
			t.Fatalf("sz=%d: inspect got pt=%d chunks=%d, want %d/%d", sz, info.PlaintextSize, info.ChunkCount, sz, chunks)
		}

		got, err := DecryptStreamBytes(priv, sealed)
		if err != nil {
			t.Fatalf("DecryptStreamBytes(%d): %v", sz, err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("sz=%d: roundtrip mismatch", sz)
		}
	}
}

func TestStreamChunkTruncationAttack(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	// 3 chunks: 64 KiB + 64 KiB + 100 bytes
	pt := make([]byte, 2*StreamChunkSize+100)
	if _, err := io.ReadFull(rand.Reader, pt); err != nil {
		t.Fatalf("rand: %v", err)
	}
	sealed, err := EncryptStreamBytes(pub, pt)
	if err != nil {
		t.Fatalf("EncryptStreamBytes: %v", err)
	}

	// 1. Drop the entire final chunk (leaving exact 2 intermediate chunks with FinalFlag=0x00)
	dropLastChunk := sealed[:StreamHeaderSize+2*StreamSealedChunkSize]
	if _, err := DecryptStreamBytes(priv, dropLastChunk); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("drop final chunk: got err=%v, want ErrDecryptFailed", err)
	}

	// 2. Drop chunk 1 and chunk 2 (leaving only chunk 0 with FinalFlag=0x00)
	dropTwoChunks := sealed[:StreamHeaderSize+StreamSealedChunkSize]
	if _, err := DecryptStreamBytes(priv, dropTwoChunks); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("drop two chunks: got err=%v, want ErrDecryptFailed", err)
	}

	// 3. Truncate right after header (0 ciphertext bytes)
	headerOnly := sealed[:StreamHeaderSize]
	if _, err := DecryptStreamBytes(priv, headerOnly); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("header only: got err=%v, want ErrDecryptFailed", err)
	}

	// 4. Append trailing byte after valid final chunk
	appended := append(bytes.Clone(sealed), 0x00)
	if _, err := DecryptStreamBytes(priv, appended); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("trailing byte attack: got err=%v, want ErrDecryptFailed", err)
	}

	// 5. File-level truncation must fail and NEVER create output file
	dir := t.TempDir()
	privPath := filepath.Join(dir, "id.key")
	privJSON, _ := MarshalPrivateKey(priv)
	_ = os.WriteFile(privPath, privJSON, 0o600)
	truncPath := filepath.Join(dir, "truncated.hseal")
	outPath := filepath.Join(dir, "must_not_exist.bin")
	_ = os.WriteFile(truncPath, dropLastChunk, 0o644)

	if err := DecryptFile(privPath, truncPath, outPath); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("DecryptFile truncated: got err=%v, want ErrDecryptFailed", err)
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatalf("truncated stream must not leave output file %s on disk", outPath)
	}
}

func TestStreamChunkReorderingAndHeaderTamper(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	// Exactly 3 full 64 KiB chunks so every sealed chunk has identical length (StreamSealedChunkSize)
	pt := make([]byte, 3*StreamChunkSize)
	if _, err := io.ReadFull(rand.Reader, pt); err != nil {
		t.Fatalf("rand: %v", err)
	}
	sealed, err := EncryptStreamBytes(pub, pt)
	if err != nil {
		t.Fatalf("EncryptStreamBytes: %v", err)
	}

	hdr := sealed[:StreamHeaderSize]
	c0 := sealed[StreamHeaderSize : StreamHeaderSize+StreamSealedChunkSize]
	c1 := sealed[StreamHeaderSize+StreamSealedChunkSize : StreamHeaderSize+2*StreamSealedChunkSize]
	c2 := sealed[StreamHeaderSize+2*StreamSealedChunkSize : StreamHeaderSize+3*StreamSealedChunkSize]

	// 1. Swap chunk 0 and chunk 1
	swap01 := bytes.Join([][]byte{hdr, c1, c0, c2}, nil)
	if _, err := DecryptStreamBytes(priv, swap01); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("swap chunk 0/1: got err=%v, want ErrDecryptFailed", err)
	}

	// 2. Swap chunk 1 and chunk 2 (final)
	swap12 := bytes.Join([][]byte{hdr, c0, c2, c1}, nil)
	if _, err := DecryptStreamBytes(priv, swap12); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("swap chunk 1/2: got err=%v, want ErrDecryptFailed", err)
	}

	// 3. Duplicate chunk 1
	dup1 := bytes.Join([][]byte{hdr, c0, c1, c1, c2}, nil)
	if _, err := DecryptStreamBytes(priv, dup1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("duplicate chunk 1: got err=%v, want ErrDecryptFailed", err)
	}

	// 4. Tamper ML-KEM ciphertext in HSEAL002 header
	badHdr := bytes.Clone(sealed)
	badHdr[MagicSize+X25519KeySize+42] ^= 0x08
	if _, err := DecryptStreamBytes(priv, badHdr); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered HSEAL002 header: got err=%v, want ErrDecryptFailed", err)
	}
}

func TestArgon2idPrivateKeyWrapAndWrongPassphrase(t *testing.T) {
	dir := t.TempDir()
	prefix := filepath.Join(dir, "protected")
	passphrase := []byte("correct-horse-quantum-staple!")

	pubPath, privPath, err := SaveKeyPairWithPassphrase(prefix, false, passphrase)
	if err != nil {
		t.Fatalf("SaveKeyPairWithPassphrase: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(privPath)
		if err != nil {
			t.Fatalf("stat encrypted key: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("encrypted private key mode = %04o, want 0600", got)
		}
	}

	enc, err := IsEncryptedPrivateKey(privPath)
	if err != nil || !enc {
		t.Fatalf("IsEncryptedPrivateKey = (%v, %v), want (true, nil)", enc, err)
	}

	// Loading without passphrase must return ErrPassphraseRequired
	if _, err := LoadPrivateKey(privPath); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("LoadPrivateKey without passphrase: got err=%v, want ErrPassphraseRequired", err)
	}

	// Loading with wrong passphrase must return ErrWrongPassphrase
	if _, err := LoadPrivateKeyWithPassphrase(privPath, []byte("wrong-passphrase")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: got err=%v, want ErrWrongPassphrase", err)
	}

	// Tampering Argon2id parameter in JSON must fail AAD check (ErrWrongPassphrase)
	rawKey, _ := os.ReadFile(privPath)
	var doc map[string]any
	if err := json.Unmarshal(rawKey, &doc); err != nil {
		t.Fatalf("unmarshal key JSON: %v", err)
	}
	doc["kdf"].(map[string]any)["time"] = float64(1)
	tamperedKey, _ := json.Marshal(doc)
	if _, err := UnmarshalPrivateKeyWithPassphrase(tamperedKey, passphrase); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("tampered Argon2id time param: got err=%v, want ErrWrongPassphrase", err)
	}

	// Full encrypt + decrypt roundtrip with Argon2id-protected private key
	inPath := filepath.Join(dir, "secret.bin")
	encPath := filepath.Join(dir, "secret.bin.hseal")
	outPath := filepath.Join(dir, "secret.out")
	want := []byte("protected by argon2id + x25519 + ml-kem-768")
	_ = os.WriteFile(inPath, want, 0o600)

	if err := EncryptFile(pubPath, inPath, encPath); err != nil {
		t.Fatalf("EncryptFile: %v", err)
	}
	if err := DecryptFileWithPassphrase(privPath, encPath, outPath, passphrase); err != nil {
		t.Fatalf("DecryptFileWithPassphrase: %v", err)
	}
	got, _ := os.ReadFile(outPath)
	if !bytes.Equal(got, want) {
		t.Fatal("roundtrip mismatch with Argon2id-protected key")
	}
}

func TestBackwardsCompatHSEAL001(t *testing.T) {
	dir := t.TempDir()
	passphrase := []byte("v1-compat-passphrase")
	pubPath, privPath, err := SaveKeyPairWithPassphrase(filepath.Join(dir, "id"), false, passphrase)
	if err != nil {
		t.Fatalf("SaveKeyPairWithPassphrase: %v", err)
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}

	// Encrypt using legacy v0.1.0 single-shot Encrypt (HSEAL001)
	want := []byte("legacy HSEAL001 archive payload")
	v1Sealed, err := Encrypt(pub, want)
	if err != nil {
		t.Fatalf("legacy Encrypt: %v", err)
	}
	v1Path := filepath.Join(dir, "legacy.hseal")
	outPath := filepath.Join(dir, "legacy.out")
	_ = os.WriteFile(v1Path, v1Sealed, 0o644)

	// InspectFile must recognize HSEAL001 cleanly
	info, err := InspectFile(v1Path)
	if err != nil {
		t.Fatalf("InspectFile HSEAL001: %v", err)
	}
	if info.Magic != Magic || info.Version != 1 || info.PlaintextSize != int64(len(want)) {
		t.Fatalf("unexpected HSEAL001 HeaderInfo: %+v", info)
	}

	// DecryptFileWithPassphrase (streaming path) must transparently decrypt HSEAL001
	if err := DecryptFileWithPassphrase(privPath, v1Path, outPath, passphrase); err != nil {
		t.Fatalf("DecryptFileWithPassphrase HSEAL001: %v", err)
	}
	got, _ := os.ReadFile(outPath)
	if !bytes.Equal(got, want) {
		t.Fatal("HSEAL001 backwards-compatibility payload mismatch")
	}
}

func TestFingerprintAndInspectValidation(t *testing.T) {
	pubA, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair A: %v", err)
	}
	pubB, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair B: %v", err)
	}

	fpA1, err := Fingerprint(pubA)
	if err != nil {
		t.Fatalf("Fingerprint A: %v", err)
	}
	fpA2, _ := Fingerprint(pubA)
	fpB, _ := Fingerprint(pubB)

	if !strings.HasPrefix(fpA1, FingerprintPrefix) || fpA1 != fpA2 {
		t.Fatalf("invalid or non-deterministic fingerprint: %q vs %q", fpA1, fpA2)
	}
	if fpA1 == fpB {
		t.Fatal("distinct public keys unexpectedly produced identical fingerprints")
	}
	// Changing only ML-KEM key must change fingerprint
	mixed := &PublicKey{X25519: pubA.X25519, MLKEM: pubB.MLKEM}
	fpMixed, _ := Fingerprint(mixed)
	if fpMixed == fpA1 || fpMixed == fpB {
		t.Fatal("fingerprint must bind both X25519 and ML-KEM-768 keys")
	}

	// InspectReader must reject invalid magic and truncated final chunk (< 16 bytes)
	if _, err := InspectReader(bytes.NewReader([]byte("BADMAGIC"+strings.Repeat("A", 1200))), 1208); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("bad magic inspect: got err=%v, want ErrInvalidHeader", err)
	}
	sealed, _ := EncryptStreamBytes(pubA, []byte("hello"))
	badTrailing := sealed[:StreamHeaderSize+10] // < 16-byte GCM tag
	if _, err := InspectReader(bytes.NewReader(badTrailing), int64(len(badTrailing))); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("truncated trailing chunk inspect: got err=%v, want ErrInvalidHeader", err)
	}
}
