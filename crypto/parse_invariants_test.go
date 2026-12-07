// pago - a command-line password manager.
//
// License: MIT.
// See the file LICENSE.

package crypto

import (
	"fmt"
	"strings"
	"testing"

	"filippo.io/age"
)

// These are fixed, disposable test fixtures, not real credentials. The SSH
// private key exercises ParseIdentities' pago-owned PEM state machine.
const (
	sshPrivateKey = `-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBhHkkIBCd9h1kr/T2Mp9mKyHCwUIF65owOYs2PtuOeNwAAAJhKwahRSsGo
UQAAAAtzc2gtZWQyNTUxOQAAACBhHkkIBCd9h1kr/T2Mp9mKyHCwUIF65owOYs2PtuOeNw
AAAED+uxPS3oSzjdeiXiwuJvg6XcSwW9p0qILdiIcBcmAUS2EeSQgEJ32HWSv9PYyn2YrI
cLBQgXrmjA5izY+24543AAAAD2Rib2hkYW5AaG91ZGluaQECAwQFBg==
-----END OPENSSH PRIVATE KEY-----`
	sshPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGEeSQgEJ32HWSv9PYyn2YrIcLBQgXrmjA5izY+24543 user@localhost"
)

func parseFixtures(t *testing.T) (x25519, hybrid string) {
	t.Helper()

	xID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("failed to generate X25519 identity: %v", err)
	}
	hID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("failed to generate hybrid identity: %v", err)
	}

	return xID.String(), hID.String()
}

// assertIdentityTypes checks that ParseIdentities returns exactly the expected
// concrete identity types, in order, with no error.
func assertIdentityTypes(t *testing.T, input string, want []string) {
	t.Helper()

	ids, err := ParseIdentities(input)
	if err != nil {
		t.Fatalf("ParseIdentities(%q) returned an error: %v", input, err)
	}

	if len(ids) != len(want) {
		t.Fatalf("ParseIdentities(%q) returned %d identities, want %d", input, len(ids), len(want))
	}

	for i, id := range ids {
		if got := fmt.Sprintf("%T", id); got != want[i] {
			t.Errorf("identity[%d] = %s, want %s", i, got, want[i])
		}
	}
}

const (
	typeX25519 = "*age.X25519Identity"
	typeHybrid = "*age.HybridIdentity"
	typeSSH    = "*agessh.Ed25519Identity"
)

// TestParseIdentitiesValidInputs asserts that valid inputs actually parse with
// the exact count, order, and concrete types. The arbitrary-string fuzz target
// only checks for panics, so a parser that rejected or dropped every key would
// pass it. These cases make such a regression fail.
func TestParseIdentitiesValidInputs(t *testing.T) {
	x25519, hybrid := parseFixtures(t)

	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{"single x25519", x25519, []string{typeX25519}},
		{"single hybrid", hybrid, []string{typeHybrid}},
		{"single SSH key", sshPrivateKey, []string{typeSSH}},
		{"x25519 then hybrid", x25519 + "\n" + hybrid, []string{typeX25519, typeHybrid}},
		{"hybrid then x25519", hybrid + "\n" + x25519, []string{typeHybrid, typeX25519}},
		{"repeated x25519", x25519 + "\n" + x25519, []string{typeX25519, typeX25519}},
		{"blank and comment lines", "# comment\n\n" + x25519 + "\n\n" + hybrid + "\n", []string{typeX25519, typeHybrid}},
		{"CRLF separators", x25519 + "\r\n" + hybrid + "\r\n", []string{typeX25519, typeHybrid}},
		{"surrounding whitespace", "  " + x25519 + "  \n\t" + hybrid + "\t\n", []string{typeX25519, typeHybrid}},
		{"PEM then native", sshPrivateKey + "\n" + x25519, []string{typeSSH, typeX25519}},
		{"native then PEM", x25519 + "\n" + sshPrivateKey, []string{typeX25519, typeSSH}},
		{"PEM between natives", x25519 + "\n" + sshPrivateKey + "\n" + hybrid, []string{typeX25519, typeSSH, typeHybrid}},
		{"two consecutive PEM blocks", sshPrivateKey + "\n" + sshPrivateKey, []string{typeSSH, typeSSH}},
		{"NUL in comment", "# comment\x00here\n" + x25519, []string{typeX25519}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assertIdentityTypes(t, c.input, c.want)
		})
	}
}

// TestParseIdentitiesPEMErrors pins down the pago-owned PEM state machine:
// nested BEGIN, missing END, and a closed-but-invalid block must all fail.
func TestParseIdentitiesPEMErrors(t *testing.T) {
	cases := []string{
		"-----BEGIN X-----\n-----BEGIN Y-----\n-----END X-----\n",
		"-----BEGIN X-----\nbody\n",
		"-----BEGIN X-----\nnot a key\n-----END X-----\n",
	}

	for i, input := range cases {
		if _, err := ParseIdentities(input); err == nil {
			t.Errorf("case %d: expected an error, got none", i)
		}
	}
}

// TestParseIdentitiesCRLFPEM pins down a real wrapper behavior: a CRLF line
// ending after a PEM block leaves a "\r" on the END line, which ssh parsing
// rejects. Native keys tolerate CRLF (see TestParseIdentitiesValidInputs), so
// the distinction is worth documenting rather than silently changing.
func TestParseIdentitiesCRLFPEM(t *testing.T) {
	if _, err := ParseIdentities(sshPrivateKey + "\r\n"); err == nil {
		t.Error("expected a CRLF-terminated PEM block to be rejected")
	}
	if _, err := ParseIdentities(sshPrivateKey + "\n"); err != nil {
		t.Errorf("LF-terminated PEM block should parse: %v", err)
	}
}

// TestParseRecipientsValidInputs asserts the same count/order/type invariants
// for ParseRecipients across native, hybrid, and SSH recipient fixtures.
func TestParseRecipientsValidInputs(t *testing.T) {
	xID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("failed to generate X25519 identity: %v", err)
	}
	hID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("failed to generate hybrid identity: %v", err)
	}
	x25519 := xID.Recipient().String()
	hybrid := hID.Recipient().String()

	const (
		recX25519 = "*age.X25519Recipient"
		recHybrid = "*age.HybridRecipient"
		recSSH    = "*agessh.Ed25519Recipient"
	)

	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{"single x25519", x25519, []string{recX25519}},
		{"single hybrid", hybrid, []string{recHybrid}},
		{"single SSH", sshPublicKey, []string{recSSH}},
		{"x25519 then hybrid", x25519 + "\n" + hybrid, []string{recX25519, recHybrid}},
		{"hybrid then x25519", hybrid + "\n" + x25519, []string{recHybrid, recX25519}},
		{"SSH then x25519", sshPublicKey + "\n" + x25519, []string{recSSH, recX25519}},
		{"blank and comment lines", "# comment\n\n" + x25519 + "\n", []string{recX25519}},
		{"CRLF separators", x25519 + "\r\n" + hybrid + "\r\n", []string{recX25519, recHybrid}},
		{"surrounding whitespace", "  " + x25519 + "  \n", []string{recX25519}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			recips, err := ParseRecipients(c.input)
			if err != nil {
				t.Fatalf("ParseRecipients(%q) returned an error: %v", c.input, err)
			}
			if len(recips) != len(c.want) {
				t.Fatalf("ParseRecipients(%q) returned %d recipients, want %d", c.input, len(recips), len(c.want))
			}
			for i, recipient := range recips {
				if got := fmt.Sprintf("%T", recipient); got != c.want[i] {
					t.Errorf("recipient[%d] = %s, want %s", i, got, c.want[i])
				}
			}
		})
	}
}

// TestParseRecipientsRejectsMalformed ensures a malformed non-comment line
// fails the whole parse rather than being silently skipped.
func TestParseRecipientsRejectsMalformed(t *testing.T) {
	xID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("failed to generate X25519 identity: %v", err)
	}

	for _, suffix := range []string{"", "\n", "\r\n"} {
		input := xID.Recipient().String() + "\nnot-a-recipient" + suffix
		if _, err := ParseRecipients(input); err == nil {
			t.Errorf("expected an error for a malformed line after a valid key (suffix %q)", suffix)
		}
	}
}

// FuzzParseIdentitiesArrangement varies the arrangement of valid fixtures
// (order, repetition, separators, blank/comment lines) rather than mutating
// key bytes. The oracle asserts the exact resulting count and type sequence,
// so dropping, reordering, or rejecting a key fails the fuzz target.
func FuzzParseIdentitiesArrangement(f *testing.F) {
	f.Add([]byte{0, 1, 0, 2})
	f.Add([]byte{1, 1, 2, 2})
	f.Add([]byte{0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		data = data[:min(len(data), 32)]

		x25519, hybrid := parseFixtures(t)

		fixtures := []struct {
			line string
			typ  string
		}{
			{x25519, typeX25519},
			{hybrid, typeHybrid},
			{sshPrivateKey, typeSSH},
		}

		var input strings.Builder
		var want []string
		for _, b := range data {
			idx := int(b) % len(fixtures)
			fixture := fixtures[idx]

			// A PEM block whose END line is followed by "\r" is rejected by
			// ParseIdentities (see TestParseIdentitiesCRLFPEM), so vary the
			// line endings only for native keys and keep PEM blocks on "\n".
			if idx == 2 {
				input.WriteString(fixture.line)
				input.WriteString("\n")
			} else {
				switch (b / 3) % 3 {
				case 0:
					input.WriteString(fixture.line)
					input.WriteString("\n")
				case 1:
					input.WriteString("\n")
					input.WriteString(fixture.line)
					input.WriteString("\r\n")
				case 2:
					input.WriteString("# comment\n")
					input.WriteString(fixture.line)
					input.WriteString("\n\n")
				}
			}

			want = append(want, fixture.typ)
		}

		assertIdentityTypes(t, input.String(), want)
	})
}
