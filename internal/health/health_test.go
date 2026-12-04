package health

import (
	"path/filepath"
	"testing"
	"time"
)

func TestHealth(t *testing.T) {
	p := filepath.Join(t.TempDir(), "h")
	now := time.Now()
	if err := Check(p, now); err == nil {
		t.Fatal("missing file must be unhealthy")
	}
	if err := Write(p, now, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := Check(p, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := Check(p, now.Add(3*time.Minute)); err == nil {
		t.Fatal("stale file must be unhealthy")
	}
}
