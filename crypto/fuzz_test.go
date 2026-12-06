package crypto

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	"filippo.io/age"
)

// FuzzParseRecipients ensures ParseRecipients never panics on arbitrary input
// and returns sensible results for valid formats.
func FuzzParseRecipients(f *testing.F) {
	// Seed with valid X25519 recipient.
	x25519ID, _ := age.GenerateX25519Identity()
	f.Add(x25519ID.Recipient().String())

	// Seed with valid hybrid recipient.
	hybridID, _ := age.GenerateHybridIdentity()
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

		// ParseRecipients should never panic. If it returns an error, that's
		// fine — the important thing is no panic.
		if err != nil {
			return
		}

		// If parsing succeeded, verify basic invariants.
		for i, r := range recips {
			if r == nil {
				t.Fatalf("recip[%d] is nil", i)
			}

			// fmt.Sprintf("%v", ...) should not panic.
			_ = fmt.Sprintf("%v", r)
		}
	})
}

// FuzzParseIdentities ensures ParseIdentities never panics on arbitrary input.
func FuzzParseIdentities(f *testing.F) {
	// Seed with valid X25519 identity.
	x25519ID, _ := age.GenerateX25519Identity()
	f.Add(x25519ID.String())

	// Seed with valid hybrid identity.
	hybridID, _ := age.GenerateHybridIdentity()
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

		// ParseIdentities should never panic.
		if err != nil {
			return
		}

		// If parsing succeeded, verify basic invariants.
		for i, id := range ids {
			if id == nil {
				t.Fatalf("id[%d] is nil", i)
			}

			// fmt.Sprintf("%v", ...) should not panic.
			_ = fmt.Sprintf("%v", id)
		}
	})
}

// TestEncryptDecryptRoundTrip is a property-style test that verifies pago's
// crypto wrappers round-trip correctly for both X25519 and hybrid identities.
// This tests pago's integration with age, not age itself.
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

	testCases := []struct {
		name      string
		identity  age.Identity
		recipient age.Recipient
	}{
		{"X25519", x25519ID, x25519ID.Recipient()},
		{"Hybrid", hybridID, hybridID.Recipient()},
	}

	plaintexts := []string{
		"",
		"a",
		"hello world",
		"p@$$w0rd!#$%",
		"日本語パスワード",
		"line1\nline2\nline3",
		"\x00\x01\x02\xff",       // binary bytes
		string(make([]byte, 1024)), // 1 KB of zeros
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for i, plaintext := range plaintexts {
				// Encrypt.
				var buf bytes.Buffer
				w, err := age.Encrypt(&buf, tc.recipient)
				if err != nil {
					t.Fatalf("plaintext[%d]: failed to create encryptor: %v", i, err)
				}

				if _, err := w.Write([]byte(plaintext)); err != nil {
					t.Fatalf("plaintext[%d]: failed to write: %v", i, err)
				}

				if err := w.Close(); err != nil {
					t.Fatalf("plaintext[%d]: failed to close: %v", i, err)
				}

				// Decrypt via pago's WrapDecrypt.
				r, err := WrapDecrypt(&buf, tc.identity)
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

// TestDecryptWrongIdentity verifies that decryption with the wrong identity
// fails cleanly rather than panicking or returning garbage.
func TestDecryptWrongIdentity(t *testing.T) {
	x25519ID, _ := age.GenerateX25519Identity()
	hybridID, _ := age.GenerateHybridIdentity()

	// Encrypt with X25519, try to decrypt with hybrid.
	var buf bytes.Buffer
	w, _ := age.Encrypt(&buf, x25519ID.Recipient())
	w.Write([]byte("secret"))
	w.Close()

	_, err := WrapDecrypt(&buf, hybridID)
	if err == nil {
		t.Error("expected error when decrypting X25519 ciphertext with hybrid identity")
	}
}