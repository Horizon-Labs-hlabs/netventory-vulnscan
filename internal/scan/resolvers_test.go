package scan

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestLocalResolvers(t *testing.T) {
	dir := t.TempDir()
	old := resolvConf
	t.Cleanup(func() { resolvConf = old })

	resolvConf = filepath.Join(dir, "resolv.conf")
	_ = os.WriteFile(resolvConf, []byte("# docker\nsearch lab\nnameserver 127.0.0.11\nnameserver fd00::53\nnameserver 127.0.0.11\nnameserver junk\noptions ndots:0\n"), 0o600)
	if got := localResolvers(); !slices.Equal(got, []string{"127.0.0.11:53", "[fd00::53]:53"}) {
		t.Fatalf("got %v", got)
	}
	resolvConf = filepath.Join(dir, "missing")
	if got := localResolvers(); !slices.Equal(got, []string{noResolver}) {
		t.Fatalf("missing file: got %v", got)
	}
}

func TestResolversSafe(t *testing.T) {
	for _, c := range []struct {
		list []string
		want bool
	}{
		{nil, false}, {[]string{"127.0.0.11:53"}, true}, {[]string{"10.0.0.53:53", "8.8.8.8:53"}, false}, {[]string{"1.1.1.1:53"}, false},
	} {
		if got := resolversSafe(c.list); got != c.want {
			t.Errorf("%v: got %v", c.list, got)
		}
	}
}
