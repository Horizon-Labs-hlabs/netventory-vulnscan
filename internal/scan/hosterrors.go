package scan

import (
	"strings"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
)

// boundaryErrors keeps the engine from giving up on a host because of the scan
// boundary. The engine skips a host for good after one permanent error, and a
// refused address counts as one. But it is usually the target of a redirect
// that was refused, not the host itself: a site that redirects to an address
// outside NV_SCAN_ALLOW would be skipped after the first request and still be
// reported as checked. The refusal itself is untouched.
type boundaryErrors struct{ hosterrorscache.CacheInterface }

func refusedByBoundary(err error) bool {
	return err != nil && strings.Contains(err.Error(), fastdialer.NoAddressAllowedError.Error())
}

func (c boundaryErrors) MarkFailed(proto string, ctx *contextargs.Context, err error) {
	if !refusedByBoundary(err) {
		c.CacheInterface.MarkFailed(proto, ctx, err)
	}
}

func (c boundaryErrors) MarkFailedOrRemove(proto string, ctx *contextargs.Context, err error) {
	if !refusedByBoundary(err) {
		c.CacheInterface.MarkFailedOrRemove(proto, ctx, err)
	}
}

// ignoreBoundaryErrors must run before the templates are loaded: they copy the
// options.
func ignoreBoundaryErrors(e *nuclei.NucleiEngine) {
	if o := e.GetExecuterOptions(); o != nil && o.HostErrorsCache != nil {
		o.HostErrorsCache = boundaryErrors{o.HostErrorsCache}
	}
}
