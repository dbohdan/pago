package crypto

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestParseHybridIdentity(t *testing.T) {
	// Generate a hybrid PQ identity
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("failed to generate hybrid identity: %v", err)
	}

	// Parse it using our ParseIdentities function
	ids, err := ParseIdentities(id.String())
	if err != nil {
		t.Fatalf("failed to parse hybrid identity: %v", err)
	}

	if len(ids) != 1 {
		t.Fatalf("expected 1 identity, got %d", len(ids))
	}

	// Verify it's the right type
	_, ok := ids[0].(*age.HybridIdentity)
	if !ok {
		t.Fatalf("expected *age.HybridIdentity, got %T", ids[0])
	}
}

func TestParseHybridRecipient(t *testing.T) {
	// Generate a hybrid PQ identity
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("failed to generate hybrid identity: %v", err)
	}

	// Parse the recipient using our ParseRecipients function
	recips, err := ParseRecipients(id.Recipient().String())
	if err != nil {
		t.Fatalf("failed to parse hybrid recipient: %v", err)
	}

	if len(recips) != 1 {
		t.Fatalf("expected 1 recipient, got %d", len(recips))
	}

	// Verify it's the right type
	_, ok := recips[0].(*age.HybridRecipient)
	if !ok {
		t.Fatalf("expected *age.HybridRecipient, got %T", recips[0])
	}
}

func TestHybridEncryptDecrypt(t *testing.T) {
	// Generate a hybrid PQ identity
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("failed to generate hybrid identity: %v", err)
	}

	// Parse identity and recipient
	ids, err := ParseIdentities(id.String())
	if err != nil {
		t.Fatalf("failed to parse identity: %v", err)
	}

	recips, err := ParseRecipients(id.Recipient().String())
	if err != nil {
		t.Fatalf("failed to parse recipient: %v", err)
	}

	// Encrypt a message
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recips...)
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}

	plaintext := "test secret password"
	if _, err := w.Write([]byte(plaintext)); err != nil {
		t.Fatalf("failed to write: %v", err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("failed to close writer: %v", err)
	}

	// Decrypt the message
	r, err := age.Decrypt(&buf, ids...)
	if err != nil {
		t.Fatalf("failed to create decryptor: %v", err)
	}

	decrypted, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("failed to read decrypted: %v", err)
	}

	if string(decrypted) != plaintext {
		t.Fatalf("decrypted message mismatch: got %q, want %q", string(decrypted), plaintext)
	}
}

func TestMixedIdentitiesAndRecipients(t *testing.T) {
	// Generate both X25519 and hybrid PQ identities
	x25519ID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("failed to generate X25519 identity: %v", err)
	}

	hybridID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("failed to generate hybrid identity: %v", err)
	}

	// Test parsing mixed identities
	identityText := x25519ID.String() + "\n" + hybridID.String()
	ids, err := ParseIdentities(identityText)
	if err != nil {
		t.Fatalf("failed to parse mixed identities: %v", err)
	}

	if len(ids) != 2 {
		t.Fatalf("expected 2 identities, got %d", len(ids))
	}

	// Verify types
	if _, ok := ids[0].(*age.X25519Identity); !ok {
		t.Fatalf("expected first identity to be *age.X25519Identity, got %T", ids[0])
	}
	if _, ok := ids[1].(*age.HybridIdentity); !ok {
		t.Fatalf("expected second identity to be *age.HybridIdentity, got %T", ids[1])
	}

	// Test parsing mixed recipients
	recipientText := x25519ID.Recipient().String() + "\n" + hybridID.Recipient().String()
	recips, err := ParseRecipients(recipientText)
	if err != nil {
		t.Fatalf("failed to parse mixed recipients: %v", err)
	}

	if len(recips) != 2 {
		t.Fatalf("expected 2 recipients, got %d", len(recips))
	}

	// Verify types
	if _, ok := recips[0].(*age.X25519Recipient); !ok {
		t.Fatalf("expected first recipient to be *age.X25519Recipient, got %T", recips[0])
	}
	if _, ok := recips[1].(*age.HybridRecipient); !ok {
		t.Fatalf("expected second recipient to be *age.HybridRecipient, got %T", recips[1])
	}
}

func TestParseRecipientsInvalidLabels(t *testing.T) {
	_, err := ParseRecipients("not-a-recipient")
	if err == nil {
		t.Fatal("expected an error for an invalid recipient")
	}

	// The joined error is labeled with each parser that was tried, so the
	// diagnostics say which formats failed instead of repeating the same line.
	for _, label := range []string{"X25519:", "hybrid:", "SSH:"} {
		if !strings.Contains(err.Error(), label) {
			t.Errorf("expected error to mention %q, got %q", label, err.Error())
		}
	}
}
