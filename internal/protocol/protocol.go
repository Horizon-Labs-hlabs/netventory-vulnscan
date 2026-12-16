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

// Source kinds this agent executes: CVE checks of inventory assets and scans
// of the attack surface an administrator marked.
const (
	KindVulnscan = "agent_vulnscan"
	KindASM      = "agent_asm"
)

// CapabilityVulnscan is announced on register; netventory only sends
// agent_vulnscan sources to agents with this capability.
const CapabilityVulnscan = "vulnscan"

// FeatureASM announces support for agent_asm sources. It is a feature and not
// a capability because older netventory versions refuse capabilities they do
// not know, but ignore unknown fields.
const FeatureASM = "asm"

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
	Features     []string `json:"features,omitempty"`
	// ScanAllow is NV_SCAN_ALLOW, so netventory can show which targets lie
	// outside. It is information only: the boundary is enforced here.
	ScanAllow []string `json:"scan_allow,omitempty"`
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
	ASMKeys  []string `json:"asm_keys,omitempty"` // agent_asm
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

	// agent_asm: what to scan, addresses never to touch, and what netventory
	// already knows about the hosts.
	ASMTargets []ASMTarget         `json:"asm_targets,omitempty"`
	ASMExclude []string            `json:"asm_exclude,omitempty"`
	ASMKnown   map[string]ASMKnown `json:"asm_known,omitempty"`
}

// ASMTarget is an address, a name or a subnet to scan address by address.
type ASMTarget struct {
	Key     string `json:"key"`  // ip:<address>, dns:<name>, net:<cidr>
	Kind    string `json:"kind"` // ip, dns, net
	Address string `json:"address,omitempty"`
	Name    string `json:"name,omitempty"`
	CIDR    string `json:"cidr,omitempty"`
}

// ASMKnown is the state of a host after its last scan, kept by netventory.
type ASMKnown struct {
	Ports   []int      `json:"ports,omitempty"`    // open at the last scan
	Extra   []int      `json:"extra,omitempty"`    // reported open by a network scan
	VulnsAt *time.Time `json:"vulns_at,omitempty"` // last complete vulnerability scan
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

// ResultASM is the result type of an attack surface scan.
const ResultASM = "asm"

// ASMFact is one observation about a service.
type ASMFact struct {
	Kind  string `json:"kind"` // software, header, cookie, banner, tls, cert
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// ASMService is one open port.
type ASMService struct {
	Port       int       `json:"port"`
	Name       string    `json:"name,omitempty"`
	TLS        bool      `json:"tls,omitempty"`
	Title      string    `json:"title,omitempty"`
	HTTPStatus int       `json:"http_status,omitempty"`
	Redirect   string    `json:"redirect,omitempty"`
	Facts      []ASMFact `json:"facts,omitempty"`
}

// States of a scanned host.
const (
	StateOK          = "ok"          // at least one open port
	StateUnreachable = "unreachable" // no open port
	StateOutside     = "outside"     // outside NV_SCAN_ALLOW, not contacted
	StateExcluded    = "excluded"    // on the exclusion list, not contacted
	StateUnresolved  = "unresolved"  // the name does not resolve here
	StatePartial     = "partial"     // subnets: only partly inside NV_SCAN_ALLOW
)

// ASMHost is the result for one address or name.
type ASMHost struct {
	Key      string       `json:"key"`
	State    string       `json:"state"`
	Detail   string       `json:"detail,omitempty"`
	Resolved []string     `json:"resolved,omitempty"`
	Services []ASMService `json:"services,omitempty"`
	// VulnPorts were checked for vulnerabilities; VulnComplete: all open ones.
	VulnPorts    []int `json:"vuln_ports,omitempty"`
	VulnComplete bool  `json:"vuln_complete,omitempty"`
}

// ASMNet reports how far a subnet lies inside the boundary. Complete is set
// once all its addresses were scanned in this run.
type ASMNet struct {
	CIDR     string `json:"cidr"`
	State    string `json:"state"` // ok, partial, outside
	Complete bool   `json:"complete"`
}

// ASMUpload is one block of an attack surface scan (POST
// /results/{connector_id}); the last one of a run has Final set.
type ASMUpload struct {
	Type       string    `json:"type"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Final      bool      `json:"final"`
	Hosts      []ASMHost `json:"hosts"`
	Nets       []ASMNet  `json:"nets,omitempty"`
	Vulns      []Vuln    `json:"vulns"`
	Error      string    `json:"error"`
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
