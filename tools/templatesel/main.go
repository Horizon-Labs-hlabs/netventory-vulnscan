// templatesel selects the Nuclei templates baked into the scanner image.
// It runs at image build time on a pinned, checksum-verified nuclei-templates
// release and copies only templates that
//   - lie in http/cves or network/cves,
//   - carry a CVE id,
//   - are signed (# digest: line),
//   - use only http, tcp/network or ssl requests (no code, javascript,
//     headless, file, dns, websocket, whois, workflows, flow scripts,
//     self-contained or multi-protocol templates),
//   - carry none of the excluded tags (intrusive, dos, fuzz, bruteforce, oast …).
//
// It fails when the result is implausibly small, so a broken upstream layout
// cannot silently ship an empty scanner.
//
// usage: templatesel <release-dir> <out-dir>
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var roots = []string{"http/cves", "network/cves"}

var allowedKeys = map[string]bool{
	"id": true, "info": true, "http": true, "requests": true, "tcp": true, "network": true, "ssl": true,
	"variables": true, "constants": true, "stop-at-first-match": true, "signature": true,
}

var excludedTags = []string{"intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force", "oast", "headless"}

const minTemplates = 1000

type tmpl struct {
	Info struct {
		Tags           any `yaml:"tags"`
		Classification struct {
			CVEID any `yaml:"cve-id"`
		} `yaml:"classification"`
	} `yaml:"info"`
}

func list(v any) []string {
	switch t := v.(type) {
	case string:
		var out []string
		for _, s := range strings.Split(t, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, strings.ToLower(s))
			}
		}
		return out
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, strings.ToLower(strings.TrimSpace(s)))
			}
		}
		return out
	}
	return nil
}

func signed(b []byte) bool {
	lines := bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n"))
	return len(lines) > 0 && bytes.HasPrefix(lines[len(lines)-1], []byte("# digest: "))
}

// reason returns why a template is rejected, or "" to keep it.
func reason(b []byte) string {
	if !signed(b) {
		return "unsigned"
	}
	var top map[string]any
	if err := yaml.Unmarshal(b, &top); err != nil {
		return "invalid yaml"
	}
	for k := range top {
		if !allowedKeys[k] {
			return "key " + k
		}
	}
	var t tmpl
	if err := yaml.Unmarshal(b, &t); err != nil {
		return "invalid yaml"
	}
	if len(list(t.Info.Classification.CVEID)) == 0 {
		return "no cve id"
	}
	for _, tag := range list(t.Info.Tags) {
		if slices.Contains(excludedTags, tag) {
			return "tag " + tag
		}
	}
	return ""
}

func run(src, dst string) error {
	stats := map[string]int{}
	kept := 0
	for _, root := range roots {
		dir := filepath.Join(src, root)
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return fmt.Errorf("%s: symlinks are not allowed", path)
			}
			if d.IsDir() || !strings.HasSuffix(path, ".yaml") {
				return nil
			}
			b, err := os.ReadFile(path) //nolint:gosec // build-time tool on a checksum-verified release
			if err != nil {
				return err
			}
			if r := reason(b); r != "" {
				stats[r]++
				return nil
			}
			rel, _ := filepath.Rel(src, path)
			out := filepath.Join(dst, rel)
			if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil { //nolint:gosec // read-only in the image
				return err
			}
			kept++
			return os.WriteFile(out, b, 0o444) //nolint:gosec // world-readable templates, read-only
		})
		if err != nil {
			return err
		}
	}
	keys := make([]string, 0, len(stats))
	for k := range stats {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return stats[keys[i]] > stats[keys[j]] })
	w := bufio.NewWriter(os.Stdout)
	_, _ = fmt.Fprintf(w, "kept %d templates\n", kept)
	for _, k := range keys {
		_, _ = fmt.Fprintf(w, "  skipped %5d  %s\n", stats[k], k)
	}
	_ = w.Flush()
	if kept < minTemplates {
		return fmt.Errorf("only %d templates selected (expected at least %d); upstream layout changed?", kept, minTemplates)
	}
	return nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: templatesel <release-dir> <out-dir>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "templatesel:", err)
		os.Exit(1)
	}
}
