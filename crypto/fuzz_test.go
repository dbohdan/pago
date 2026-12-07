package crypto

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"dbohdan.com/pago"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// FuzzParseRecipients ensures ParseRecipients never panics on arbitrary input
// and returns sensible results for valid formats.
func FuzzParseRecipients(f *testing.F) {
	// Seed with valid X25519 recipient.
	x25519ID, err := age.GenerateX25519Identity()
	if err != nil {
		f.Fatalf("failed to generate X25519 identity: %v", err)
	}
	f.Add(x25519ID.Recipient().String())

	// Seed with valid hybrid recipient.
	hybridID, err := age.GenerateHybridIdentity()
	if err != nil {
		f.Fatalf("failed to generate hybrid identity: %v", err)
	}
	f.Add(hybridID.Recipient().String())

	// Seed with empty input.
	f.Add("")

	// Seed with comments and whitespace.
	f.Add("# comment\n\n   \n")

	// Seed with multiple valid recipients.
	f.Add(x25519ID.Recipient().String() + "\n" + hybridID.Recipient().String())

	// Seed with malformed input.
	f.Add("not-a-recipient")
	f.Add("age1")
	f.Add("age1pq1")

	f.Fuzz(func(t *testing.T, input string) {
		recips, err := ParseRecipients(input)
		if err != nil {
			return
		}

		for i, recipient := range recips {
			if recipient == nil {
				t.Fatalf("recip[%d] is nil", i)
			}
		}
	})
}

// FuzzParseIdentities ensures ParseIdentities never panics on arbitrary input.
func FuzzParseIdentities(f *testing.F) {
	// Seed with valid X25519 identity.
	x25519ID, err := age.GenerateX25519Identity()
	if err != nil {
		f.Fatalf("failed to generate X25519 identity: %v", err)
	}
	f.Add(x25519ID.String())

	// Seed with valid hybrid identity.
	hybridID, err := age.GenerateHybridIdentity()
	if err != nil {
		f.Fatalf("failed to generate hybrid identity: %v", err)
	}
	f.Add(hybridID.String())

	// Seed with empty input.
	f.Add("")

	// Seed with comments and whitespace.
	f.Add("# comment\n\n   \n")

	// Seed with multiple valid identities.
	f.Add(x25519ID.String() + "\n" + hybridID.String())

	// Seed with PEM SSH key (partial).
	f.Add("-----BEGIN OPENSSH PRIVATE KEY-----\n")

	// Seed with malformed input.
	f.Add("not-an-identity")
	f.Add("AGE-SECRET-KEY-1")

	f.Fuzz(func(t *testing.T, input string) {
		ids, err := ParseIdentities(input)
		if err != nil {
			return
		}

		for i, identity := range ids {
			if identity == nil {
				t.Fatalf("id[%d] is nil", i)
			}
		}
	})
}

// TestEncryptDecryptRoundTrip is a property-style test that verifies pago's
// crypto wrappers round-trip correctly for both X25519 and hybrid identities,
// in both binary and armored age formats. SaveEntry writes armored files, so
// the armored path exercises WrapDecrypt's header detection and replay.
func TestEncryptDecryptRoundTrip(t *testing.T) {
	// Generate one identity of each type. Identities are reused across
	// plaintexts because key generation is not under test.
	x25519ID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("failed to generate X25519 identity: %v", err)
	}

	hybridID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("failed to generate hybrid identity: %v", err)
	}

	identities := []struct {
		name      string
		identity  age.Identity
		recipient age.Recipient
	}{
		{"X25519", x25519ID, x25519ID.Recipient()},
		{"Hybrid", hybridID, hybridID.Recipient()},
	}

	formats := []struct {
		name    string
		armored bool
	}{
		{"binary", false},
		{"armored", true},
	}

	plaintexts := []string{
		"",
		"a",
		"hello world",
		"p@$$w0rd!#$%",
		"日本語パスワード",
		"line1\nline2\nline3",
		"\x00\x01\x02\xff",         // binary bytes
		string(make([]byte, 1024)), // 1 KB of zeros
	}

	for _, id := range identities {
		for _, format := range formats {
			t.Run(id.name+"/"+format.name, func(t *testing.T) {
				for i, plaintext := range plaintexts {
					var buf bytes.Buffer
					var dst io.Writer = &buf
					var armorWriter io.WriteCloser

					if format.armored {
						armorWriter = armor.NewWriter(&buf)
						dst = armorWriter
					}

					w, err := age.Encrypt(dst, id.recipient)
					if err != nil {
						t.Fatalf("plaintext[%d]: failed to create encryptor: %v", i, err)
					}
					if _, err := w.Write([]byte(plaintext)); err != nil {
						t.Fatalf("plaintext[%d]: failed to write: %v", i, err)
					}
					if err := w.Close(); err != nil {
						t.Fatalf("plaintext[%d]: failed to close: %v", i, err)
					}
					if armorWriter != nil {
						if err := armorWriter.Close(); err != nil {
							t.Fatalf("plaintext[%d]: failed to close armor writer: %v", i, err)
						}
					}

					// Decrypt via pago's WrapDecrypt.
					r, err := WrapDecrypt(&buf, id.identity)
					if err != nil {
						t.Fatalf("plaintext[%d]: WrapDecrypt failed: %v", i, err)
					}

					decrypted, err := io.ReadAll(r)
					if err != nil {
						t.Fatalf("plaintext[%d]: failed to read decrypted: %v", i, err)
					}

					if string(decrypted) != plaintext {
						t.Errorf("plaintext[%d]: round-trip mismatch: got %q, want %q", i, string(decrypted), plaintext)
					}
				}
			})
		}
	}
}

// TestDecryptWrongIdentity verifies that decryption with a non-matching
// identity of the same scheme fails cleanly with pago.ErrDecryption.
func TestDecryptWrongIdentity(t *testing.T) {
	recipientID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("failed to generate recipient identity: %v", err)
	}
	wrongID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("failed to generate wrong identity: %v", err)
	}

	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recipientID.Recipient())
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}
	if _, err := w.Write([]byte("secret")); err != nil {
		t.Fatalf("failed to write plaintext: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("failed to close encryptor: %v", err)
	}

	_, err = WrapDecrypt(&buf, wrongID)
	if !errors.Is(err, pago.ErrDecryption) {
		t.Errorf("expected ErrDecryption for a non-matching identity, got %v", err)
	}
}

// FuzzWrapDecrypt exercises pago's armor detection and header replay with
// arbitrary bytes. We test for robustness: no panic, and if a reader is
// returned it must be safe to consume with a bound. Payload errors can
// surface on Read rather than at construction, so the reader is drained.
func FuzzWrapDecrypt(f *testing.F) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		f.Fatalf("failed to generate identity: %v", err)
	}

	// Valid binary ciphertext.
	var binary bytes.Buffer
	w, err := age.Encrypt(&binary, id.Recipient())
	if err != nil {
		f.Fatalf("failed to create encryptor: %v", err)
	}
	if _, err := w.Write([]byte("secret")); err != nil {
		f.Fatalf("failed to write plaintext: %v", err)
	}
	if err := w.Close(); err != nil {
		f.Fatalf("failed to close encryptor: %v", err)
	}

	// Valid armored ciphertext.
	var armored bytes.Buffer
	armorWriter := armor.NewWriter(&armored)
	w, err = age.Encrypt(armorWriter, id.Recipient())
	if err != nil {
		f.Fatalf("failed to create armored encryptor: %v", err)
	}
	if _, err := w.Write([]byte("secret")); err != nil {
		f.Fatalf("failed to write plaintext: %v", err)
	}
	if err := w.Close(); err != nil {
		f.Fatalf("failed to close armored encryptor: %v", err)
	}
	if err := armorWriter.Close(); err != nil {
		f.Fatalf("failed to close armor writer: %v", err)
	}

	f.Add([]byte{})
	f.Add([]byte(armor.Header))
	f.Add([]byte(armor.Header)[:len(armor.Header)/2])
	f.Add(binary.Bytes())
	f.Add(armored.Bytes())
	f.Add(binary.Bytes()[:len(binary.Bytes())/2])
	f.Add(armored.Bytes()[:len(armored.Bytes())/2])
	f.Add([]byte("not age data at all"))

	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := WrapDecrypt(bytes.NewReader(data), id)
		if err != nil {
			return
		}

		// Bound the read so a malicious "successful" header cannot make the
		// fuzz target stream unbounded data.
		_, _ = io.Copy(io.Discard, io.LimitReader(r, 1<<20))
	})
}
