// Package openpgp replaces the deprecated, unmaintained
// golang.org/x/crypto/openpgp (GO-2026-5932, no fix available) in the
// scanner build. It is only reachable through go-github's commit signing,
// pulled in by the Nuclei SDK's self-update code, which the scanner never
// calls. Every function fails, so no OpenPGP code is ever executed.
package openpgp

import (
	"errors"
	"io"
)

// ErrDisabled is returned by every operation.
var ErrDisabled = errors.New("openpgp is disabled in netventory-vulnscan")

// Entity is an opaque placeholder.
type Entity struct{}

// ArmoredDetachSign always fails.
func ArmoredDetachSign(io.Writer, *Entity, io.Reader, any) error { return ErrDisabled }
