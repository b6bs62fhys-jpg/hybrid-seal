package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestKeygenSaveLoadAndPermissions(t *testing.T) {
	dir := t.TempDir()
	prefix := filepath.Join(dir, "identity")

	pubPath, privPath, err := SaveKeyPair(prefix, false)
	if err != nil {
		t.Fatalf("SaveKeyPair failed: %v", err)
	}
	if pubPath != prefix+".pub" || privPath != prefix+".key" {
		t.Fatalf("unexpected paths: %s, %s", pubPath, privPath)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(privPath)
		if err != nil {
			t.Fatalf("stat private key: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("private key mode = %04o, want 0600", got)
		}
	}

	// Refusing overwrite without force
	if _, _, err := SaveKeyPair(prefix, false); err == nil {
		t.Fatal("expected SaveKeyPair without force to fail on existing files")
	}

	// Reload keys and verify roundtrip
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey failed: %v", err)
	}
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey failed: %v", err)
	}
	if !bytes.Equal(pub.X25519.Bytes(), priv.PublicKey().X25519.Bytes()) {
		t.Fatal("reloaded X25519 public key does not match private key")
	}
	if !bytes.Equal(pub.MLKEM.Bytes(), priv.PublicKey().MLKEM.Bytes()) {
		t.Fatal("reloaded ML-KEM-768 encapsulation key does not match decapsulation key")
	}

	// Overwrite with force must succeed and preserve 0600
	if _, _, err := SaveKeyPair(prefix, true); err != nil {
		t.Fatalf("SaveKeyPair(force=true) failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(privPath)
		if err != nil {
			t.Fatalf("stat private key after force: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("private key mode after force = %04o, want 0600", got)
		}
	}
}

func TestEncryptDecryptRoundtrip(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	large := make([]byte, 1<<20) // 1 MiB
	if _, err := io.ReadFull(rand.Reader, large); err != nil {
		t.Fatalf("rand fill: %v", err)
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"short_text", []byte("hybrid-seal post-quantum confidential payload")},
		{"large_1mib", large},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := Encrypt(pub, tc.data)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			wantLen := HeaderSize + len(tc.data) + GCMTagSize
			if len(sealed) != wantLen {
				t.Fatalf("sealed length = %d, want %d", len(sealed), wantLen)
			}
			if string(sealed[:MagicSize]) != Magic {
				t.Fatalf("magic = %q, want %q", sealed[:MagicSize], Magic)
			}

			got, err := Decrypt(priv, sealed)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("roundtrip mismatch (got %d bytes, want %d bytes)", len(got), len(tc.data))
			}
		})
	}

	// Two encryptions of identical plaintext must use fresh randomness
	s1, err := Encrypt(pub, []byte("same"))
	if err != nil {
		t.Fatalf("Encrypt #1: %v", err)
	}
	s2, err := Encrypt(pub, []byte("same"))
	if err != nil {
		t.Fatalf("Encrypt #2: %v", err)
	}
	if bytes.Equal(s1, s2) {
		t.Fatal("two encryptions of the same plaintext must not produce identical ciphertexts")
	}
}

func TestTamperCiphertextAndTag(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sealed, err := Encrypt(pub, []byte("top secret firmware signing seed"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Flip 1 bit in ciphertext body
	ctTampered := bytes.Clone(sealed)
	ctTampered[HeaderSize] ^= 0x01
	if _, err := Decrypt(priv, ctTampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("ciphertext tamper: got err=%v, want ErrDecryptFailed", err)
	}

	// Flip 1 bit in trailing 16-byte GCM tag
	tagTampered := bytes.Clone(sealed)
	tagTampered[len(tagTampered)-1] ^= 0x80
	if _, err := Decrypt(priv, tagTampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tag tamper: got err=%v, want ErrDecryptFailed", err)
	}
}

func TestTamperHeaderAAD(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sealed, err := Encrypt(pub, []byte("header integrity test"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// 1. Magic / version tampered -> ErrInvalidHeader
	badMagic := bytes.Clone(sealed)
	badMagic[MagicSize-1] = '2'
	if _, err := Decrypt(priv, badMagic); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("magic tamper: got err=%v, want ErrInvalidHeader", err)
	}

	// 2. Ephemeral X25519 public key tampered -> ErrDecryptFailed
	badX25519 := bytes.Clone(sealed)
	badX25519[MagicSize+3] ^= 0x40
	if _, err := Decrypt(priv, badX25519); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("ephemeral X25519 tamper: got err=%v, want ErrDecryptFailed", err)
	}

	// 3. ML-KEM-768 ciphertext header tampered -> ErrDecryptFailed
	badMLKEM := bytes.Clone(sealed)
	badMLKEM[MagicSize+X25519KeySize+17] ^= 0x04
	if _, err := Decrypt(priv, badMLKEM); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("ML-KEM header tamper: got err=%v, want ErrDecryptFailed", err)
	}

	// 4. Nonce tampered -> ErrDecryptFailed
	badNonce := bytes.Clone(sealed)
	badNonce[HeaderSize-1] ^= 0x01
	if _, err := Decrypt(priv, badNonce); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("nonce tamper: got err=%v, want ErrDecryptFailed", err)
	}

	// 5. Direct AAD proof: even with the exact derived AES key and nonce,
	// passing a modified header as AAD must fail GCM tag verification.
	header := sealed[:HeaderSize]
	ephPubBytes := header[MagicSize : MagicSize+X25519KeySize]
	ctMLKEM := header[MagicSize+X25519KeySize : HeaderSize-NonceSize]
	nonce := header[HeaderSize-NonceSize : HeaderSize]
	ephPub, err := priv.X25519.Curve().NewPublicKey(ephPubBytes)
	if err != nil {
		t.Fatalf("parse ephPub: %v", err)
	}
	ssECDH, err := priv.X25519.ECDH(ephPub)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	ssMLKEM, err := priv.MLKEM.Decapsulate(ctMLKEM)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	aesKey, err := deriveAESKey(ssECDH, ssMLKEM, ephPubBytes, ctMLKEM)
	if err != nil {
		t.Fatalf("deriveAESKey: %v", err)
	}
	block, _ := aes.NewCipher(aesKey)
	gcm, _ := cipher.NewGCM(block)

	alteredAAD := bytes.Clone(header)
	alteredAAD[MagicSize+X25519KeySize] ^= 0x01
	if _, err := gcm.Open(nil, nonce, sealed[HeaderSize:], alteredAAD); err == nil {
		t.Fatal("GCM unexpectedly accepted modified header AAD with valid key/nonce")
	}
}

func TestWrongPrivateKeyAndHybridIndependence(t *testing.T) {
	pubA, privA, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair A: %v", err)
	}
	_, privB, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair B: %v", err)
	}

	sealed, err := Encrypt(pubA, []byte("hybrid security boundary"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Completely wrong identity
	if _, err := Decrypt(privB, sealed); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("wrong identity: got err=%v, want ErrDecryptFailed", err)
	}

	// Hybrid check 1: right X25519 + wrong ML-KEM-768 MUST fail
	wrongMLKEM := &PrivateKey{X25519: privA.X25519, MLKEM: privB.MLKEM}
	if _, err := Decrypt(wrongMLKEM, sealed); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("wrong ML-KEM key: got err=%v, want ErrDecryptFailed", err)
	}

	// Hybrid check 2: wrong X25519 + right ML-KEM-768 MUST fail
	wrongX25519 := &PrivateKey{X25519: privB.X25519, MLKEM: privA.MLKEM}
	if _, err := Decrypt(wrongX25519, sealed); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("wrong X25519 key: got err=%v, want ErrDecryptFailed", err)
	}
}

func TestFileRoundtripAndNoOutputOnTamper(t *testing.T) {
	dir := t.TempDir()
	pubPath, privPath, err := SaveKeyPair(filepath.Join(dir, "id"), false)
	if err != nil {
		t.Fatalf("SaveKeyPair: %v", err)
	}

	inPath := filepath.Join(dir, "secret.bin")
	sealedPath := filepath.Join(dir, "secret.bin.hseal")
	outPath := filepath.Join(dir, "restored.bin")
	want := []byte("confidential binary \x00\x01\x02\xff data")
	if err := os.WriteFile(inPath, want, 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}

	if err := EncryptFile(pubPath, inPath, sealedPath); err != nil {
		t.Fatalf("EncryptFile: %v", err)
	}
	if err := DecryptFile(privPath, sealedPath, outPath); err != nil {
		t.Fatalf("DecryptFile: %v", err)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read restored: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("restored file contents differ from original")
	}

	// Tampered file must fail and MUST NOT create output file
	tamperedPath := filepath.Join(dir, "tampered.hseal")
	badOutPath := filepath.Join(dir, "should_not_exist.bin")
	raw, _ := os.ReadFile(sealedPath)
	raw[len(raw)-5] ^= 0xff
	_ = os.WriteFile(tamperedPath, raw, 0o644)

	if err := DecryptFile(privPath, tamperedPath, badOutPath); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("DecryptFile tampered: got err=%v, want ErrDecryptFailed", err)
	}
	if _, err := os.Stat(badOutPath); !os.IsNotExist(err) {
		t.Fatalf("output file %s must not be created when authentication fails", badOutPath)
	}
}

func TestMalformedInputsAndKeys(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	for _, n := range []int{0, 7, HeaderSize - 1, MinSealedSize - 1} {
		if _, err := Decrypt(priv, make([]byte, n)); !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("truncated len=%d: got err=%v, want ErrInvalidHeader", n, err)
		}
	}

	badKeys := [][]byte{
		[]byte(`not json`),
		[]byte(`{"format":"hybrid-seal-public-key","version":2,"suite":"X25519+ML-KEM-768+AES-256-GCM","x25519_pub":"AAAA","mlkem768_ek":"AAAA"}`),
		[]byte(`{"format":"hybrid-seal-public-key","version":1,"suite":"X25519+ML-KEM-768+AES-256-GCM","x25519_pub":"AAAA","mlkem768_ek":"AAAA","extra":1}`),
	}
	for i, raw := range badKeys {
		if _, err := UnmarshalPublicKey(raw); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("bad public key #%d: got err=%v, want ErrInvalidKey", i, err)
		}
		if _, err := UnmarshalPrivateKey(raw); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("bad private key #%d: got err=%v, want ErrInvalidKey", i, err)
		}
	}
}

func TestConcurrentEncryptDecrypt(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			msg := []byte{byte(id), 'h', 'y', 'b', 'r', 'i', 'd'}
			sealed, err := Encrypt(pub, msg)
			if err != nil {
				errs <- err
				return
			}
			got, err := Decrypt(priv, sealed)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, msg) {
				errs <- errors.New("concurrent payload mismatch")
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent test failed: %v", err)
	}
}
