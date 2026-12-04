package scan

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	nucleiconfig "github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
)

// errNoEgress is returned for every request that goes through Go's default
// HTTP client or transport.
var errNoEgress = errors.New("netventory-vulnscan: outbound request through the default HTTP client blocked")

type blockedTransport struct{}

func (blockedTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, errNoEgress }

var lockdownOnce sync.Once

// Lockdown must run before the scan engine is created. It
//   - disables the process-wide default DNS resolver. The Nuclei SDK calls
//     api.pdtm.sh on every engine start (version check with a machine id),
//     through its own HTTP client, regardless of DisableUpdateCheck; that and
//     any other library-internal request by host name now fails before a
//     connection is made. Scan traffic resolves through Nuclei's own dialer,
//     which enforces the scan boundary on the resolved address, and the
//     netventory API client brings its own resolver;
//   - blocks http.DefaultClient and http.DefaultTransport;
//   - disables Nuclei's update check and template auto-update.
func Lockdown() {
	lockdownOnce.Do(func() {
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(context.Context, string, string) (net.Conn, error) {
				return nil, errNoEgress
			},
		}
		http.DefaultTransport = blockedTransport{}
		http.DefaultClient.Transport = blockedTransport{}
		nucleiconfig.DefaultConfig.DisableUpdateCheck()
	})
}

// LockedDown reports whether Lockdown is in effect (used by the self-test):
// the default resolver must not resolve a public name.
func LockedDown() bool {
	_, a := http.DefaultTransport.(blockedTransport)
	_, b := http.DefaultClient.Transport.(blockedTransport)
	if !a || !b || nucleiconfig.DefaultConfig.CanCheckForUpdates() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(ctx, "api.pdtm.sh")
	return err != nil
}
