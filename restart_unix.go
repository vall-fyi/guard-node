//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

// restart replaces this process with the (updated) executable: same PID, so systemd, launchd and Docker keep supervising it.
func restart() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	return syscall.Exec(exe, os.Args, os.Environ())
}
