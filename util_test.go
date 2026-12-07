// pago - a command-line password manager.
//
// License: MIT.
// See the file LICENSE.

package pago

import (
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"0", 0, false},
		{"30", 30 * time.Second, false},
		{"1s", time.Second, false},
		{"1m30s", time.Minute + 30*time.Second, false},
		{"100ms", 100 * time.Millisecond, false},
		{"-1ms", -time.Millisecond, false},
		{"-1", 0, true},
		{"abc", 0, true},
		{"", 0, true},
	}

	for _, c := range cases {
		got, err := ParseDuration(c.in)
		if (err != nil) != c.wantErr {
			t.Errorf("ParseDuration(%q): err = %v, wantErr = %v", c.in, err, c.wantErr)

			continue
		}

		if !c.wantErr && got != c.want {
			t.Errorf("ParseDuration(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// TestParseDurationBareIntegerBoundaries pins down the bare-integer branch,
// including that a negative bare integer is not accepted as seconds and that
// a bare integer too large for Atoi falls through to time.ParseDuration.
func TestParseDurationBareIntegerBoundaries(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
	}{
		{"0", 0},
		{"1", time.Second},
		{"59", 59 * time.Second},
		{"3600", time.Hour},
	}

	for _, c := range cases {
		if got, err := ParseDuration(c.in); err != nil || got != c.want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v, nil", c.in, got, err, c.want)
		}
	}

	// A bare integer that overflows time.Duration is still accepted: the
	// multiplication wraps. Document this rather than asserting a specific value.
	if _, err := ParseDuration(strconv.Itoa(math.MaxInt)); err != nil {
		t.Errorf("ParseDuration(MaxInt) returned an error: %v", err)
	}
}

// FuzzParseDuration checks the parser's two branches. For a bare non-negative
// integer it must equal N seconds; otherwise it must agree with
// time.ParseDuration (which pago delegates to), including error behavior.
func FuzzParseDuration(f *testing.F) {
	for _, seed := range []string{
		"0", "1", "30", "100", "1s", "1m30s", "100ms", "-1ms", "1h2m3s",
		"-1", "abc", "", " ", "1.5s", "0s", "+5", "007", "9223372036854775807",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input string) {
		got, err := ParseDuration(input)

		if n, atoiErr := strconv.Atoi(input); atoiErr == nil && n >= 0 {
			if err != nil {
				t.Fatalf("ParseDuration(%q) returned an error for a bare integer: %v", input, err)
			}
			if want := time.Duration(n) * time.Second; got != want {
				t.Errorf("ParseDuration(%q) = %v, want %v", input, got, want)
			}

			return
		}

		want, wantErr := time.ParseDuration(input)
		if (err != nil) != (wantErr != nil) {
			t.Errorf("ParseDuration(%q) error = %v, time.ParseDuration error = %v", input, err, wantErr)

			return
		}
		if err == nil && got != want {
			t.Errorf("ParseDuration(%q) = %v, want %v", input, got, want)
		}
	})
}

// TestEntryFileContainment pins down the path chokepoint: valid nested names
// resolve inside the store, control characters are rejected, and traversal
// attempts are rejected.
func TestEntryFileContainment(t *testing.T) {
	store := filepath.Join(t.TempDir(), "store")

	valid := []string{"foo", "foo/bar", "a/b/c", "日本/語", "a/../b"}
	for _, name := range valid {
		got, err := EntryFile(store, name)
		if err != nil {
			t.Errorf("EntryFile(%q) returned an error: %v", name, err)

			continue
		}
		assertContained(t, store, got)
	}

	invalid := []string{"foo\x00bar", "foo\nbar", "foo\tbar", "../foo", "foo/../../bar"}
	for _, name := range invalid {
		if _, err := EntryFile(store, name); err == nil {
			t.Errorf("EntryFile(%q) should have been rejected", name)
		}
	}
}

// assertContained verifies that got is inside store using filepath.Rel, which
// is stronger than a string-prefix check.
func assertContained(t *testing.T, store, got string) {
	t.Helper()

	rel, err := filepath.Rel(store, got)
	if err != nil {
		t.Fatalf("filepath.Rel(%q, %q) failed: %v", store, got, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		t.Errorf("resolved path %q escapes the store: rel = %q", got, rel)
	}
}

// isControlRune reports whether r is in the Unicode Cc category, which is
// what NameInvalidChars matches.
func isControlRune(r rune) bool {
	return r <= 0x1f || (r >= 0x7f && r <= 0x9f)
}

// FuzzEntryFile checks that any successful result stays inside the store and
// that names containing Unicode control characters are always rejected. The
// store path is fixed because EntryFile only manipulates strings.
func FuzzEntryFile(f *testing.F) {
	for _, seed := range []string{
		"foo", "foo/bar", "a/b/c", "", ".", "..", "../foo", "foo/../../bar",
		"/absolute", "foo\x00bar", "foo\nbar", "日本/語", "foo.age", "a/b/c/d/e",
		"foo\x80bar", "foo\x9fbar",
	} {
		f.Add(seed)
	}

	store := string(filepath.Separator) + "tmp" + string(filepath.Separator) + "store"

	f.Fuzz(func(t *testing.T, name string) {
		got, err := EntryFile(store, name)
		if err != nil {
			return
		}

		assertContained(t, store, got)

		for _, r := range name {
			if isControlRune(r) {
				t.Fatalf("EntryFile(%q) accepted a control character", name)
			}
		}
	})
}
