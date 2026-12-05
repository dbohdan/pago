//go:build linux

// pago - a command-line password manager.
//
// License: MIT.
// See the file LICENSE.

package main

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// LockMemory locks the process's virtual address space into RAM so that
// sensitive data is not written to swap. Secrets could otherwise be recovered
// from unencrypted swap that was not erased at system shutdown.
//
// MCL_ONFAULT locks the pages that are already resident and marks the rest to
// be locked when they are faulted in, rather than populating every reserved
// page up front. Without it, mlockall(2) faults in the Go runtime's entire
// reserved address space (tens of MiB) even when the live heap is only a few
// MiB, which matters on small and shared machines.
func LockMemory() error {
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE | unix.MCL_ONFAULT); err != nil {
		return fmt.Errorf("failed to lock memory: %w", err)
	}

	return nil
}
