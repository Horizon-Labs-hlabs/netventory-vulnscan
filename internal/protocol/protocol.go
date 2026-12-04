// Package protocol defines the wire format between the scanner and netventory
// (/api/agent/v1). It is the same agent protocol as netventory-agent's,
// extended by capabilities, scan targets, job parameters and vuln results.
package protocol

import (
	"encoding/json"
	"strings"
	"time"
	"unicode"
)

// Version is the agent protocol version sent on register.
const Version = 1

// BasePath is appended to NV_URL.
const BasePath = "/api/agent/v1"

// KindVulnscan is the only source kind this agent executes.
const KindVulnscan = "agent_vulnscan"

// CapabilityVulnscan is announced on register; netventory only sends
// agent_vulnscan sources to agents with this capability.
const CapabilityVulnscan = "vulnscan"

// TestResult is the outcome of a test job.
type TestResult struct {
	Version  string   `json:"version"`
	Message  string   `json:"message"`
	Warnings []string `json:"warnings"`
}

// RegisterRequest is POST /register.
type RegisterRequest struct {
	Name         string   `json:"name"`
	Hostname     string   `json:"hostname"`
	Version      string   `json:"version"`
	Arch         string   `json:"arch"`
	OS           string   `json:"os"`
	IPs          []string `json:"ips"`
	Protocol     int      `json:"protocol"`
	Capabilities []string `json:"capabilities"`
}

// RegisterResponse is the answer to /register.
type RegisterResponse struct {
	AgentID       string `json:"agent_id"`
	PollInterval  int    `json:"poll_interval"`
	ConfigVersion string `json:"config_version"`
}

// Job types.
const (
	JobRun  = "run"
	JobTest = "test"
)

// JobParams narrows a run job, e.g. to assets that were just discovered.
type JobParams struct {
	AssetIDs []string `json:"asset_ids,omitempty"`
}

type Job struct {
	ID          string     `json:"id"`
	ConnectorID string     `json:"connector_id"`
	Type        string     `json:"type"`
	Params      *JobParams `json:"params,omitempty"`
}

// PollResponse is GET /poll.
type PollResponse struct {
	ConfigVersion string `json:"config_version"`
	Jobs          []Job  `json:"jobs"`
	PollInterval  int    `json:"poll_interval,omitempty"`
}

// ScanTarget is one asset netventory resolved from the source's scope.
type ScanTarget struct {
	AssetID  string   `json:"asset_id"`
	Name     string   `json:"name"`
	IPs      []string `json:"ips"`
	Hostname string   `json:"hostname,omitempty"`
	Ports    []int    `json:"ports,omitempty"`
}

// Source is one scan source the agent executes.
type Source struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Kind              string            `json:"kind"`
	Enabled           bool              `json:"enabled"`
	InventoryInterval int               `json:"inventory_interval"`
	Options           map[string]string `json:"options"`
	ScanTargets       []ScanTarget      `json:"scan_targets"`
}

// ConfigResponse is GET /config.
type ConfigResponse struct {
	ConfigVersion string   `json:"config_version"`
	Sources       []Source `json:"sources"`
}

// ResultVulns is the result type of a scan upload.
const ResultVulns = "vulns"

// Vuln is one finding on one asset.
type Vuln struct {
	ExternalID string  `json:"external_id"` // asset id
	CVE        string  `json:"cve"`         // CVE-… or NUCLEI-<template-id>
	Severity   string  `json:"severity"`
	CVSS       float32 `json:"cvss,omitempty"`
	Title      string  `json:"title,omitempty"`
	Target     string  `json:"target,omitempty"` // host:port
	TemplateID string  `json:"template_id,omitempty"`
}

// ResultUpload is POST /results/{connector_id}. Scanned lists every asset
// that was fully scanned, including those without findings: netventory
// replaces the findings of exactly these assets.
type ResultUpload struct {
	Type       string    `json:"type"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Scanned    []string  `json:"scanned"`
	Vulns      []Vuln    `json:"vulns"`
	Error      string    `json:"error"`
}

// MarshalJSON always sends both lists, even when empty: an empty list means
// "nothing found", not "no data".
func (r ResultUpload) MarshalJSON() ([]byte, error) {
	type alias ResultUpload
	a := alias(r)
	if a.Scanned == nil {
		a.Scanned = []string{}
	}
	if a.Vulns == nil {
		a.Vulns = []Vuln{}
	}
	return json.Marshal(a)
}

// JobResult is POST /jobs/{id}/result.
type JobResult struct {
	OK    bool        `json:"ok"`
	Error string      `json:"error"`
	Test  *TestResult `json:"test"`
}

// SplitList splits list options that may be separated by commas, semicolons,
// spaces or newlines.
func SplitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
}
