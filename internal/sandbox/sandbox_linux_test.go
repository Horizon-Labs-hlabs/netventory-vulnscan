//go:build linux

package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

// The filter cannot be removed, so it is tested in a child process.
func TestSandbox(t *testing.T) {
	if os.Getenv("SANDBOX_CHILD") == "1" {
		child(t)
		return
	}
	if Active() {
		t.Fatal("exec is blocked before the sandbox is installed")
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSandbox$", "-test.v")
	cmd.Env = append(os.Environ(), "SANDBOX_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child failed: %v\n%s", err, out)
	}
}

func child(t *testing.T) {
	if err := Install(); err != nil {
		t.Fatal(err)
	}
	if !Active() {
		t.Fatal("exec is not blocked")
	}
	if err := unix.Unshare(unix.CLONE_NEWUSER); !errors.Is(err, unix.EPERM) {
		t.Fatalf("unshare: %v", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_BPF, 0, 0, 0); errno != unix.EPERM {
		t.Fatalf("bpf: %v", errno)
	}
	if _, _, errno := unix.Syscall(unix.SYS_CLONE3, 0, 0, 0); errno != unix.ENOSYS {
		t.Fatalf("clone3: %v", errno)
	}
	// Ordinary work still functions: files, threads, sockets.
	f, err := os.CreateTemp(t.TempDir(), "x")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	done := make(chan struct{})
	go func() { close(done) }()
	<-done
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
}
