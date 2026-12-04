// pago - a command-line password manager.
//
// License: MIT.
// See the file LICENSE.

package main

import (
	"errors"
	"strings"
	"testing"
)

var errClipboardTest = errors.New("test clipboard error")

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
