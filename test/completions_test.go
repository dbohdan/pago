// pago - a command-line password manager.
//
// License: MIT.
// See the file LICENSE.

package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompletionDoesNotSpawnPago(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{
			name: "bash",
			args: []string{
				"--noprofile",
				"--norc",
				"-c",
				`source ../completions/pago.bash
_init_completion() { return 0; }
COMP_WORDS=(pago show "")
COMP_CWORD=2
_pago_complete
printf '%s\n' "${COMPREPLY[@]}"`,
			},
		},
		{
			name: "fish",
			args: []string{
				"--no-config",
				"-c",
				`source ../completions/pago.fish; complete -C"pago show "`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := exec.LookPath(tt.name); err != nil {
				t.Skipf("%s not installed", tt.name)
			}

			tempDir := t.TempDir()
			store := filepath.Join(tempDir, "store")
			for _, name := range []string{"alpha", "nested/beta", "nested/deep/gamma"} {
				path := filepath.Join(store, name+".age")
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			for _, name := range []string{"pago", "sh", "sleep", "timeout"} {
				script := "#!/bin/sh\nprintf 'unexpected external command: " + name + "\\n' >&2\nexit 1\n"
				if err := os.WriteFile(filepath.Join(tempDir, name), []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}
			}

			cmd := exec.Command(tt.name, tt.args...)
			cmd.Env = append(
				os.Environ(),
				"PATH="+tempDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"PAGO_DIR="+tempDir,
			)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("completion failed: %v; output: %s", err, output)
			}

			for _, entry := range []string{"alpha", "nested/beta", "nested/deep/gamma"} {
				if !strings.Contains(string(output), entry+"\n") {
					t.Errorf("missing completion %q; output: %s", entry, output)
				}
			}
		})
	}
}
