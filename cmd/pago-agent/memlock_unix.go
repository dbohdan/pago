//go:build !linux && !windows

// pago - a command-line password manager.
//
// License: MIT.
// See the file LICENSE.

package main

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// LockMemory locks the process's entire virtual address space into RAM so
// that sensitive data is not written to swap. Secrets could otherwise be
// recovered from unencrypted swap that was not erased at system shutdown.
//
// These platforms have no MCL_ONFAULT, so mlockall(2) populates every
// reserved page up front and the agent becomes resident at tens of MiB even
// when its live heap is only a few MiB.
func LockMemory() error {
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE); err != nil {
		return fmt.Errorf("failed to lock memory: %w", err)
	}

	return nil
}
