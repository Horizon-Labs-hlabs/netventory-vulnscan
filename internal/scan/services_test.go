package scan

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

func TestServiceIndex(t *testing.T) {
	idx := newServiceIndex([]Service{
		{Key: "dns:a", Host: "a.example.com", Port: 443, Scheme: "https"}, {Key: "dns:b", Host: "b.example.com", Port: 443, Scheme: "https"},
		{Key: "ip:1", Host: "10.0.0.1", Port: 443, Scheme: "https"}, {Key: "ip:1", Host: "10.0.0.1", Port: 22}, {Key: "ip:6", Host: "2001:db8::1", Port: 8443, Scheme: "https"},
	})
	for _, c := range []struct {
		ev   output.ResultEvent
		want string
	}{
		{output.ResultEvent{Host: "a.example.com", Port: "443", IP: "10.0.0.1"}, "dns:a"}, // same address: the name decides
		{output.ResultEvent{Host: "https://B.example.com/x", IP: "10.0.0.1"}, "dns:b"},
		{output.ResultEvent{Host: "10.0.0.1:22", IP: "10.0.0.1"}, "ip:1"},
		{output.ResultEvent{Matched: "https://[2001:db8::1]:8443/admin"}, "ip:6"},
		{output.ResultEvent{IP: "10.0.0.1", Port: "443"}, "ip:1"},
		{output.ResultEvent{Host: "c.example.com", Port: "443", IP: "10.0.0.2"}, ""},
		{output.ResultEvent{Host: "a.example.com", Port: "8443", IP: "10.0.0.9"}, ""},
	} {
		if v, ok := idx.find(&c.ev); v.Key != c.want || ok != (c.want != "") {
			t.Errorf("%+v: got %q", c.ev, v.Key)
		}
	}
}
