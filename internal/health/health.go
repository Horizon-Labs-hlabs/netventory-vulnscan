// Package health records the time of the last successful poll in a small file
// and checks it from the `healthcheck` subcommand (distroless has no shell, so
// Docker's HEALTHCHECK runs the agent binary itself).
package health

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Write stores the last successful poll time and the poll interval atomically.
func Write(path string, lastOK time.Time, interval time.Duration) error {
	data := fmt.Sprintf("%d %d\n", lastOK.Unix(), int64(interval/time.Second))
	tmp, err := os.CreateTemp(filepath.Dir(path), ".health-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.WriteString(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

// Check returns nil when the last successful poll is recent enough: within
// three poll intervals plus a minute of grace.
func Check(path string, now time.Time) error {
	b, err := os.ReadFile(path) //nolint:gosec // path comes from the agent's own configuration
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("agent has not completed a poll yet")
		}
		return err
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return errors.New("health file is malformed")
	}
	ts, err1 := strconv.ParseInt(f[0], 10, 64)
	iv, err2 := strconv.ParseInt(f[1], 10, 64)
	if err1 != nil || err2 != nil || iv <= 0 {
		return errors.New("health file is malformed")
	}
	maxAge := 3*time.Duration(iv)*time.Second + time.Minute
	age := now.Sub(time.Unix(ts, 0))
	if age > maxAge {
		return fmt.Errorf("last successful poll %s ago (limit %s)", age.Round(time.Second), maxAge)
	}
	return nil
}
