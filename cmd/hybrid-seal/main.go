package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	seal "github.com/b6bs62fhys-jpg/hybrid-seal/internal/crypto"
	"golang.org/x/term"
)

const version = "0.2.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "encrypt":
		return runEncrypt(args[1:], stdout, stderr)
	case "decrypt":
		return runDecrypt(args[1:], stdout, stderr)
	case "fingerprint":
		return runFingerprint(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "hybrid-seal %s (%s, formats: %s/%s)\n", version, seal.KeySuite, seal.MagicV2, seal.Magic)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "ERROR: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `hybrid-seal %s — Hybrid Post-Quantum File Encryption (%s)

Usage:
  hybrid-seal keygen      --out <prefix> [--passphrase] [--force]
  hybrid-seal encrypt     --recipient <pub> --in <file> --out <file.hseal>
  hybrid-seal decrypt     --identity <key> --in <file.hseal> --out <file>
  hybrid-seal fingerprint --pub <pub>
  hybrid-seal inspect     --in <file.hseal>
  hybrid-seal version
`, version, seal.KeySuite)
}

func promptPassphrase(prompt string, stderr io.Writer) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("interactive terminal required for passphrase entry (never pass passphrases on the command line)")
	}
	fmt.Fprint(stderr, prompt)
	pw, err := term.ReadPassword(fd)
	fmt.Fprintln(stderr)
	if err != nil {
		clear(pw)
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	if len(pw) == 0 {
		clear(pw)
		return nil, errors.New("passphrase must not be empty")
	}
	return pw, nil
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPrefix := fs.String("out", "", "output key prefix (writes <prefix>.pub and <prefix>.key)")
	usePassphrase := fs.Bool("passphrase", false, "protect private key interactively with Argon2id + AES-256-GCM")
	force := fs.Bool("force", false, "overwrite existing key files if present")
	if err := parseStrict(fs, args); err != nil {
		return 2
	}
	if *outPrefix == "" {
		fmt.Fprintln(stderr, "ERROR: --out is required")
		return 2
	}

	var passphrase []byte
	if *usePassphrase {
		pw1, err := promptPassphrase("Enter passphrase for private key: ", stderr)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		defer clear(pw1)
		pw2, err := promptPassphrase("Confirm passphrase: ", stderr)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		defer clear(pw2)
		if !bytes.Equal(pw1, pw2) {
			fmt.Fprintln(stderr, "ERROR: passphrases do not match")
			return 1
		}
		passphrase = pw1
	}

	pubPath, privPath, err := seal.SaveKeyPairWithPassphrase(*outPrefix, *force, passphrase)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	fp, _ := seal.FingerprintFile(pubPath)
	prot := "unencrypted"
	if *usePassphrase {
		prot = "Argon2id + AES-256-GCM encrypted"
	}
	fmt.Fprintf(stdout, "generated keypair:\n  public:      %s\n  private:     %s (mode 0600, %s)\n  fingerprint: %s\n", pubPath, privPath, prot, fp)
	return 0
}

func runEncrypt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	recipient := fs.String("recipient", "", "path to recipient public key (.pub)")
	inPath := fs.String("in", "", "path to input plaintext file")
	outPath := fs.String("out", "", "path to output sealed file (.hseal)")
	if err := parseStrict(fs, args); err != nil {
		return 2
	}
	if *recipient == "" || *inPath == "" || *outPath == "" {
		fmt.Fprintln(stderr, "ERROR: --recipient, --in, and --out are required")
		return 2
	}
	if err := seal.EncryptFile(*recipient, *inPath, *outPath); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "encrypted %s -> %s (%s)\n", *inPath, *outPath, seal.MagicV2)
	return 0
}

func runDecrypt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	identity := fs.String("identity", "", "path to private identity key (.key)")
	inPath := fs.String("in", "", "path to sealed input file (.hseal)")
	outPath := fs.String("out", "", "path to decrypted output file")
	if err := parseStrict(fs, args); err != nil {
		return 2
	}
	if *identity == "" || *inPath == "" || *outPath == "" {
		fmt.Fprintln(stderr, "ERROR: --identity, --in, and --out are required")
		return 2
	}

	var passphrase []byte
	encrypted, err := seal.IsEncryptedPrivateKey(*identity)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	if encrypted {
		pw, err := promptPassphrase(fmt.Sprintf("Enter passphrase for %s: ", *identity), stderr)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		defer clear(pw)
		passphrase = pw
	}

	if err := seal.DecryptFileWithPassphrase(*identity, *inPath, *outPath, passphrase); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "decrypted %s -> %s\n", *inPath, *outPath)
	return 0
}

func runFingerprint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pubPath := fs.String("pub", "", "path to public key (.pub)")
	if err := parseStrict(fs, args); err != nil {
		return 2
	}
	if *pubPath == "" {
		fmt.Fprintln(stderr, "ERROR: --pub is required")
		return 2
	}
	fp, err := seal.FingerprintFile(*pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, fp)
	return 0
}

func runInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "", "path to sealed file (.hseal)")
	if err := parseStrict(fs, args); err != nil {
		return 2
	}
	if *inPath == "" {
		fmt.Fprintln(stderr, "ERROR: --in is required")
		return 2
	}
	info, err := seal.InspectFile(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "file:         %s\n", *inPath)
	fmt.Fprintf(stdout, "magic:        %s (version %d)\n", info.Magic, info.Version)
	fmt.Fprintf(stdout, "suite:        %s\n", info.Suite)
	fmt.Fprintf(stdout, "mode:         %s\n", info.Mode)
	fmt.Fprintf(stdout, "header size:  %d bytes\n", info.HeaderSize)
	fmt.Fprintf(stdout, "file size:    %d bytes\n", info.FileSize)
	if info.PlaintextSize >= 0 {
		fmt.Fprintf(stdout, "payload size: %d bytes\n", info.PlaintextSize)
	}
	if info.ChunkSize > 0 {
		fmt.Fprintf(stdout, "chunks:       %d (%d KiB max plaintext/chunk)\n", info.ChunkCount, info.ChunkSize/1024)
	}
	fmt.Fprintf(stdout, "nonce status: %s\n", info.NonceStatus)
	return 0
}

func parseStrict(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		err := errors.New("unexpected positional arguments")
		fmt.Fprintf(fs.Output(), "ERROR: %v: %v\n", err, fs.Args())
		return err
	}
	return nil
}
