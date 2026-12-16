// Package asm scans the attack surface an administrator marked in netventory:
// open TCP ports, the services behind them with everything they reveal about
// themselves (versions, headers, certificates), and known vulnerabilities.
//
// The server decides what to scan, never how far: every connection goes
// through one dialer that only accepts addresses inside NV_SCAN_ALLOW, also
// after name resolution, and that counts against NV_SCAN_MAX_RATE.
package asm

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/scan"
)

// Options of an agent_asm source.
type Options struct {
	Scan      scan.SourceOptions // severity, templates and rate, shared with CVE scans
	Ports     []int
	VulnEvery time.Duration // full vulnerability scan of a host
}

const (
	maxPorts        = 1024
	defaultVulnDays = 7
)

// commonPorts covers what is usually exposed: web, mail, remote access, file
// sharing, databases, monitoring, containers and management interfaces.
var commonPorts = []int{
	21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 119, 135, 139, 143, 161, 179, 389, 427, 443, 444, 445, 465, 500, 502, 512, 513, 514, 515, 548, 554,
	587, 593, 623, 631, 636, 853, 873, 902, 989, 990, 993, 995, 1080, 1194, 1433, 1521, 1723, 1883, 2000, 2049, 2082, 2083, 2181, 2222, 2375, 2376,
	2379, 2380, 3000, 3128, 3268, 3269, 3306, 3389, 4000, 4443, 4444, 4786, 4848, 5000, 5001, 5060, 5061, 5432, 5443, 5601, 5666, 5671, 5672, 5800,
	5900, 5901, 5984, 5985, 5986, 6000, 6379, 6443, 6556, 7000, 7001, 7443, 7474, 7547, 8000, 8001, 8006, 8008, 8009, 8010, 8022, 8080, 8081, 8082,
	8083, 8086, 8088, 8089, 8090, 8123, 8161, 8291, 8333, 8443, 8444, 8500, 8529, 8834, 8843, 8880, 8883, 8888, 9000, 9001, 9042, 9080, 9090, 9091,
	9092, 9093, 9100, 9200, 9300, 9392, 9418, 9443, 9999, 10000, 10050, 10051, 10250, 10443, 11211, 15672, 16443, 18080, 20000, 27017, 32400, 49152, 50000,
}

// ParseOptions validates the options of an agent_asm source.
func ParseOptions(opts map[string]string, maxRate int) (Options, error) {
	so, err := scan.ParseSourceOptions(opts, maxRate)
	o := Options{Scan: so, Ports: commonPorts, VulnEvery: defaultVulnDays * 24 * time.Hour}
	if err != nil {
		return o, err
	}
	if v := strings.TrimSpace(opts["ports"]); v != "" && v != "common" {
		if o.Ports, err = parsePorts(v); err != nil {
			return o, err
		}
	}
	if v := strings.TrimSpace(opts["vuln_days"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 90 {
			return o, errors.New("vuln_days must be 1 to 90")
		}
		o.VulnEvery = time.Duration(n) * 24 * time.Hour
	}
	return o, nil
}

func parsePorts(s string) ([]int, error) {
	seen := map[int]bool{}
	var out []int
	for _, part := range protocol.SplitList(s) {
		from, to, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(from)
		b := a
		if err == nil && isRange {
			b, err = strconv.Atoi(to)
		}
		if err != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("ports: %q is not a port or range", part)
		}
		for p := a; p <= b; p++ {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
			if len(out) > maxPorts {
				return nil, fmt.Errorf("ports: at most %d ports", maxPorts)
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

// wellKnown names services that do not identify themselves.
var wellKnown = map[int]string{
	53: "dns", 88: "kerberos", 111: "rpcbind", 135: "msrpc", 139: "netbios", 161: "snmp", 179: "bgp", 389: "ldap", 445: "smb", 465: "smtps",
	502: "modbus", 515: "printer", 548: "afp", 554: "rtsp", 623: "ipmi", 636: "ldaps", 853: "dns-tls", 873: "rsync", 993: "imaps", 995: "pop3s",
	1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 2181: "zookeeper", 2379: "etcd", 2380: "etcd", 3268: "ldap", 3269: "ldaps",
	3389: "rdp", 5060: "sip", 5061: "sips", 5432: "postgresql", 5671: "amqps", 5672: "amqp", 6000: "x11", 6379: "redis", 6556: "checkmk-agent", 8009: "ajp",
	8883: "mqtts", 9042: "cassandra", 9092: "kafka", 9100: "jetdirect", 9300: "elasticsearch", 10050: "zabbix-agent", 10051: "zabbix", 11211: "memcached",
	27017: "mongodb",
}
