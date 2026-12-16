package scan

import (
	"errors"
	"fmt"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
)

func TestRefusedRedirectDoesNotCondemnTheHost(t *testing.T) {
	refused := fmt.Errorf("Get %q: %w", "https://outside.example.com/login", fastdialer.NoAddressAllowedError)
	host := contextargs.NewWithInput(t.Context(), "https://shop.example.com:443")
	plain := hosterrorscache.New(30, hosterrorscache.DefaultMaxHostsCount, nil)
	plain.MarkFailedOrRemove("http", host, refused)
	if !plain.Check("http", host) {
		t.Fatal("the engine no longer gives up after a refused address; boundaryErrors can go")
	}
	c := boundaryErrors{hosterrorscache.New(2, hosterrorscache.DefaultMaxHostsCount, nil)}
	for range 5 {
		c.MarkFailed("http", host, refused)
		c.MarkFailedOrRemove("http", host, refused)
	}
	if c.Check("http", host) {
		t.Fatal("host skipped because of a refused redirect")
	}
	for range 5 {
		c.MarkFailed("http", host, errors.New("i/o timeout"))
	}
	if !c.Check("http", host) {
		t.Fatal("a host that does not answer must still be skipped")
	}
}
