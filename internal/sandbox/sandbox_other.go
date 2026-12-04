//go:build !linux

package sandbox

import "errors"

// Install is only supported on Linux; the scanner ships as a Linux image.
func Install() error { return errors.New("the seccomp sandbox requires Linux") }

// Active is always false outside Linux.
func Active() bool { return false }
