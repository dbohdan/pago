// pago - a command-line password manager.
//
// License: MIT.
// See the file LICENSE.

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

var errClipboardTest = errors.New("test clipboard error")

func TestAbbreviateKey(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		key  string
		want string
	}{
		{"empty", "", ""},
		{"short key unchanged", "age1" + strings.Repeat("a", 58), "age1" + strings.Repeat("a", 58)},
		{"exactly at threshold unchanged", strings.Repeat("a", abbreviateKeyThreshold), strings.Repeat("a", abbreviateKeyThreshold)},
		{"long key abbreviated",
			strings.Repeat("a", abbreviateKeyPrefix) + strings.Repeat("b", 100) + strings.Repeat("c", abbreviateKeySuffix),
			strings.Repeat("a", abbreviateKeyPrefix) + "…" + strings.Repeat("c", abbreviateKeySuffix)},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			if got := abbreviateKey(c.key); got != c.want {
				t.Errorf("abbreviateKey() = %q, want %q", got, c.want)
			}
		})
	}
}

func TestAbbreviateKeyRealRecipient(t *testing.T) {
	t.Parallel()

	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("failed to generate hybrid identity: %v", err)
	}
	full := hybrid.Recipient().String()
	short := abbreviateKey(full)

	if !strings.HasPrefix(short, "age1pq1") {
		t.Errorf("abbreviated hybrid key lost its prefix: %q", short)
	}
	if !strings.Contains(short, "…") {
		t.Errorf("abbreviated hybrid key has no ellipsis: %q", short)
	}
	if len([]rune(short)) != abbreviateKeyPrefix+1+abbreviateKeySuffix {
		t.Errorf("abbreviated hybrid key has unexpected length %d: %q", len([]rune(short)), short)
	}

	classic, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("failed to generate X25519 identity: %v", err)
	}
	if got := abbreviateKey(classic.Recipient().String()); got != classic.Recipient().String() {
		t.Errorf("short X25519 key should be unchanged, got %q", got)
	}
}

// encryptForTest armors and encrypts plaintext to a single recipient.
func encryptForTest(t *testing.T, recipient age.Recipient, plaintext string) []byte {
	t.Helper()

	return encryptForTestRecipients(t, plaintext, recipient)
}

// encryptForTestRecipients armors and encrypts plaintext to multiple recipients.
func encryptForTestRecipients(t *testing.T, plaintext string, recipients ...age.Recipient) []byte {
	t.Helper()

	var buf bytes.Buffer
	armorWriter := armor.NewWriter(&buf)
	w, err := age.Encrypt(armorWriter, recipients...)
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}
	if _, err := w.Write([]byte(plaintext)); err != nil {
		t.Fatalf("failed to write plaintext: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("failed to close encryptor: %v", err)
	}
	if err := armorWriter.Close(); err != nil {
		t.Fatalf("failed to close armor writer: %v", err)
	}

	return buf.Bytes()
}

func TestEntryIsHybridOnly(t *testing.T) {
	t.Parallel()

	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("failed to generate hybrid identity: %v", err)
	}
	classic, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("failed to generate X25519 identity: %v", err)
	}

	cases := []struct {
		name string
		data []byte
		want bool
	}{
		{"hybrid only", encryptForTest(t, hybrid.Recipient(), "secret"), true},
		{"classic only", encryptForTest(t, classic.Recipient(), "secret"), false},
		{"two classic", encryptForTestRecipients(t, "secret", classic.Recipient(), classic.Recipient()), false},
		{"not an age file", []byte("garbage"), false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			got := entryIsHybridOnly(c.data)
			if got != c.want {
				t.Errorf("entryIsHybridOnly() = %v, want %v", got, c.want)
			}
		})
	}
}

func TestVerifyStagedEntries(t *testing.T) {
	t.Parallel()

	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("failed to generate hybrid identity: %v", err)
	}
	other, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("failed to generate second hybrid identity: %v", err)
	}

	const plaintext = "hunter2"
	ciphertext := encryptForTest(t, hybrid.Recipient(), plaintext)

	t.Run("matching entries pass", func(t *testing.T) {
		t.Parallel()

		staged := []stagedEntry{{name: "foo", plaintext: []byte(plaintext), ciphertext: ciphertext}}
		if err := verifyStagedEntries(staged, hybrid); err != nil {
			t.Errorf("verifyStagedEntries() rejected a valid entry: %v", err)
		}
	})

	t.Run("plaintext mismatch is detected", func(t *testing.T) {
		t.Parallel()

		// The ciphertext decrypts correctly, but the staged plaintext does not
		// match it. The old verification re-read the on-disk file and discarded
		// every error, so it could never catch this.
		staged := []stagedEntry{{name: "foo", plaintext: []byte("tampered"), ciphertext: ciphertext}}
		if err := verifyStagedEntries(staged, hybrid); err == nil {
			t.Error("verifyStagedEntries() accepted a plaintext mismatch")
		}
	})

	t.Run("undecryptable entry is detected", func(t *testing.T) {
		t.Parallel()

		// Valid ciphertext, but the verifying identity cannot decrypt it.
		staged := []stagedEntry{{name: "foo", plaintext: []byte(plaintext), ciphertext: ciphertext}}
		if err := verifyStagedEntries(staged, other); err == nil {
			t.Error("verifyStagedEntries() accepted an entry it cannot decrypt")
		}
	})

	t.Run("empty plaintext is compared", func(t *testing.T) {
		t.Parallel()

		emptyCiphertext := encryptForTest(t, hybrid.Recipient(), "")
		staged := []stagedEntry{{name: "empty", plaintext: []byte(plaintext), ciphertext: emptyCiphertext}}
		if err := verifyStagedEntries(staged, hybrid); err == nil {
			t.Error("verifyStagedEntries() accepted a non-empty plaintext for an empty entry")
		}
	})
}

func TestValidateEntryContent(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		content string
		wantErr bool
	}{
		{"non-TOML is accepted", "hunter2", false},
		{"non-TOML with TOML-looking body is accepted", "key = ?\n", false},
		{"empty TOML is accepted", "# TOML\n", false},
		{"valid TOML is accepted", "# TOML\nkey = \"value\"\n", false},
		{"invalid TOML is rejected", "# TOML\nkey = \n", true},
		{"trailing-equals on TOML is rejected", "# TOML\nkey =", true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			err := validateEntryContent(c.content)
			if (err != nil) != c.wantErr {
				t.Errorf("validateEntryContent(%q): err = %v, wantErr = %v", c.content, err, c.wantErr)
			}

			if c.wantErr && err != nil && !strings.Contains(err.Error(), "invalid TOML") {
				t.Errorf("expected error mentioning %q, got %q", "invalid TOML", err.Error())
			}
		})
	}
}

func TestPickToShow(t *testing.T) {
	t.Parallel()

	pick := &PickCmd{Name: "foo", JSON: true, Key: []string{"a"}, Raw: true}
	show := pick.toShow()

	if show.Name != pick.Name || !show.JSON || !show.Pick || show.Keys {
		t.Errorf("toShow() did not forward fields: %+v", show)
	}

	if len(show.Key) != 1 || show.Key[0] != "a" {
		t.Errorf("toShow() did not forward Key: %+v", show.Key)
	}

	if !show.Raw {
		t.Errorf("toShow() did not forward Raw: %+v", show)
	}
}

func TestCheckRawConflicts(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		raw     bool
		json    bool
		keys    bool
		key     []string
		wantErr bool
	}{
		{"no flags", false, false, false, nil, false},
		{"raw alone", true, false, false, nil, false},
		{"non-raw with other flags", false, true, true, []string{"a"}, false},
		{"raw with json", true, true, false, nil, true},
		{"raw with keys", true, false, true, nil, true},
		{"raw with key", true, false, false, []string{"a"}, true},
		{"raw with all", true, true, true, []string{"a"}, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			err := checkRawConflicts(c.raw, c.json, c.keys, c.key)
			if (err != nil) != c.wantErr {
				t.Errorf("checkRawConflicts(): err = %v, wantErr = %v", err, c.wantErr)
			}

			if c.wantErr && err != nil && !strings.Contains(err.Error(), "--raw cannot be combined with") {
				t.Errorf("expected conflict error, got %q", err.Error())
			}
		})
	}
}

// FuzzAbbreviateKey ensures abbreviateKey never panics and respects its
// documented contract: keys at or below the threshold are returned unchanged.
func FuzzAbbreviateKey(f *testing.F) {
	// Seed with short keys (below threshold).
	f.Add("short")
	f.Add("")

	// Seed with keys near the threshold.
	f.Add(strings.Repeat("a", abbreviateKeyThreshold))
	f.Add(strings.Repeat("a", abbreviateKeyThreshold-1))

	// Seed with long keys (above threshold).
	longKey := strings.Repeat("x", 200)
	f.Add(longKey)

	// Seed with multi-byte UTF-8.
	f.Add("日本語のキー、かなり長い可能性がある但是まだ閾値未満")

	// Seed with a real recipient.
	hybrid, _ := age.GenerateHybridIdentity()
	if hybrid != nil {
		f.Add(hybrid.Recipient().String())
	}

	f.Fuzz(func(t *testing.T, input string) {
		result := abbreviateKey(input)

		// Should never panic.

		// Keys at or below the threshold must be returned unchanged.
		runes := []rune(input)
		if len(runes) <= abbreviateKeyThreshold {
			if result != input {
				t.Errorf("abbreviateKey modified a short key: input=%d runes, output=%d runes", len(runes), len([]rune(result)))
			}

			return
		}

		// Long keys must contain the ellipsis character.
		if !strings.Contains(result, "…") {
			t.Errorf("abbreviateKey output for long key lacks ellipsis: %q", result)
		}
	})
}

func TestCopyToClipboard(t *testing.T) {
	t.Parallel()

	clipboardWriteAll = func(string) error { return nil }
	if err := copyToClipboard("", "hunter2"); err != nil {
		t.Errorf("successful WriteAll returned error: %v", err)
	}

	clipboardWriteAll = func(string) error { return errClipboardTest }
	if err := copyToClipboard("", "hunter2"); !errors.Is(err, errClipboardTest) {
		t.Errorf("failed WriteAll: err = %v, want wrapped errClipboardTest", err)
	}

	if err := copyToClipboard("cat", "hunter2"); err != nil {
		t.Errorf("clipboard command path returned error: %v", err)
	}
}
