package scan

import (
	"context"
	"log/slog"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
)

// logBridge sends messages that Nuclei writes to its global logger (for
// example "Skipped … unresponsive permanently") to the scanner's structured
// log instead of raw, coloured lines on stderr.
type logBridge struct{ log *slog.Logger }

func (b logBridge) Write(data []byte, level levels.Level) {
	msg := strings.TrimSpace(string(data))
	if i := strings.Index(msg, "] "); strings.HasPrefix(msg, "[") && i > 0 && i < 8 {
		msg = msg[i+2:]
	}
	lvl := slog.LevelInfo
	switch level {
	case levels.LevelFatal, levels.LevelError:
		lvl = slog.LevelError
	case levels.LevelWarning:
		lvl = slog.LevelWarn
	case levels.LevelDebug, levels.LevelVerbose:
		lvl = slog.LevelDebug
	}
	b.log.Log(context.Background(), lvl, msg, "component", "nuclei")
}

func bridgeLogs(log *slog.Logger) {
	if log == nil {
		return
	}
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	gologger.DefaultLogger.SetWriter(logBridge{log: log})
}
