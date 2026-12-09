//go:build linux

// Package sandbox installs a seccomp filter on the whole process. It forbids
// starting programs (execve), debugging other processes, namespaces, mounts,
// kernel keyrings, BPF, io_uring and module loading. Even a successful
// exploit of the scan engine cannot spawn a shell or escalate through these
// interfaces. The filter cannot be removed once installed.
package sandbox

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// namespaceFlags are refused in clone(2): no new user, mount, network, …
// namespaces (the classic first step of container escapes).
const namespaceFlags = unix.CLONE_NEWNS | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWUSER |
	unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWCGROUP

// x32SyscallBit marks the x32 ABI on amd64; it is refused entirely.
const x32SyscallBit = 0x40000000

// Offsets in struct seccomp_data.
const (
	offNr   = 0
	offArch = 4
	offArg0 = 16 // args[0], low 32 bits on little-endian
)

func stmt(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
func jump(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

func filter() ([]unix.SockFilter, error) {
	var arch uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = unix.AUDIT_ARCH_X86_64
	case "arm64":
		arch = unix.AUDIT_ARCH_AARCH64
	default:
		return nil, fmt.Errorf("unsupported architecture %s", runtime.GOARCH)
	}
	const (
		ld   = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jge  = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		jset = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret  = unix.BPF_RET | unix.BPF_K
	)
	eperm := uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
	p := []unix.SockFilter{
		stmt(ld, offArch),
		jump(jeq, arch, 1, 0),
		stmt(ret, unix.SECCOMP_RET_KILL_PROCESS),
		stmt(ld, offNr),
	}
	if runtime.GOARCH == "amd64" {
		p = append(p, jump(jge, x32SyscallBit, 0, 1), stmt(ret, eperm))
	}
	// clone3 passes its flags in memory, which seccomp cannot inspect:
	// report it as missing so callers fall back to clone (checked below).
	p = append(p, jump(jeq, uint32(unix.SYS_CLONE3), 0, 1), stmt(ret, uint32(unix.SECCOMP_RET_ERRNO)|uint32(unix.ENOSYS)))
	// clone: refuse namespace flags.
	p = append(p,
		jump(jeq, uint32(unix.SYS_CLONE), 0, 4),
		stmt(ld, offArg0),
		jump(jset, namespaceFlags, 0, 1),
		stmt(ret, eperm),
		stmt(ret, unix.SECCOMP_RET_ALLOW),
	)
	for _, nr := range denied {
		p = append(p, jump(jeq, uint32(nr), 0, 1), stmt(ret, eperm)) //nolint:gosec // syscall numbers are small
	}
	p = append(p, stmt(ret, unix.SECCOMP_RET_ALLOW))
	if len(p) > 4096 {
		return nil, errors.New("filter too long")
	}
	return p, nil
}

// Install applies the filter to every thread of the process.
func Install() error {
	prog, err := filter()
	if err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]} //nolint:gosec // length checked above

	r1, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog))) //nolint:gosec // seccomp(2) takes a pointer to the filter program
	runtime.KeepAlive(prog)
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	// With TSYNC, a thread that cannot be synchronised makes the call return
	// that thread's ID instead of 0, without setting errno: the filter is
	// then NOT active on every thread.
	if r1 != 0 {
		return fmt.Errorf("seccomp: thread %d could not be synchronised", r1)
	}
	return nil
}

// Active reports whether starting programs is blocked: starting a program
// that does not exist fails with EPERM under the filter and ENOENT without.
func Active() bool {
	_, err := syscall.ForkExec("/nonexistent/netventory-vulnscan-probe", nil, &syscall.ProcAttr{}) //nolint:gosec // constant, non-existent path: probes the filter
	return errors.Is(err, syscall.EPERM)
}
