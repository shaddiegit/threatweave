package collector

import (
	"fmt"
	"strings"
	"time"
)

// IOCType represents the type of an indicator of compromise
type IOCType string

const (
	TypeIPv4   IOCType = "ipv4"
	TypeDomain IOCType = "domain"
	TypeURL    IOCType = "url"
	TypeMD5    IOCType = "md5"
	TypeSHA256 IOCType = "sha256"
)

// ThreatCategory maps to MITRE ATT&CK categories
type ThreatCategory string

const (
	CategoryC2          ThreatCategory = "Command & Control"
	CategoryPhishing    ThreatCategory = "Phishing"
	CategoryMalware     ThreatCategory = "Malware Distribution"
	CategoryExfiltration ThreatCategory = "Exfiltration"
	CategoryRecon       ThreatCategory = "Reconnaissance"
)

// IOC represents a single indicator of compromise with enrichment metadata
type IOC struct {
	Value       string         // Raw indicator value
	Type        IOCType        // Detected type
	Source      string         // Which feed provided this
	Confidence  int            // 0–100
	Severity    string         // low / medium / high / critical
	Category    ThreatCategory // MITRE ATT&CK category
	Tags        []string       // Free-form tags from source
	FirstSeen   time.Time
	LastSeen    time.Time
	MITRETactics []string      // MITRE ATT&CK tactic IDs
	Country     string         // Geo attribution if known
	ASN         string         // Network attribution
}

// String returns a concise human-readable summary
func (i *IOC) String() string {
	return fmt.Sprintf("[%s] %s (conf:%d%% sev:%s src:%s)",
		strings.ToUpper(string(i.Type)),
		i.Value,
		i.Confidence,
		i.Severity,
		i.Source,
	)
}

// LoadSampleIOCs returns a realistic bundled sample set for demo/testing
// In production this would call real threat intel APIs concurrently via goroutines
func LoadSampleIOCs() []IOC {
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	return []IOC{
		// Cluster A — Cobalt Strike C2 infrastructure (RU-origin ASN)
		{
			Value: "185.220.101.45", Type: TypeIPv4, Source: "ThreatFox",
			Confidence: 95, Severity: "critical", Category: CategoryC2,
			Tags: []string{"cobalt-strike", "beacon", "c2"},
			MITRETactics: []string{"TA0011"}, // Command and Control
			Country: "RU", ASN: "AS201814",
			FirstSeen: base.Add(-72 * time.Hour), LastSeen: base,
		},
		{
			Value: "evil-update-cdn.com", Type: TypeDomain, Source: "URLhaus",
			Confidence: 88, Severity: "critical", Category: CategoryC2,
			Tags: []string{"cobalt-strike", "c2", "domain-generation"},
			MITRETactics: []string{"TA0011", "TA0010"},
			Country: "RU", ASN: "AS201814",
			FirstSeen: base.Add(-70 * time.Hour), LastSeen: base,
		},
		{
			Value: "http://185.220.101.45:4444/beacon", Type: TypeURL, Source: "ThreatFox",
			Confidence: 92, Severity: "critical", Category: CategoryC2,
			Tags: []string{"cobalt-strike", "beacon-url"},
			MITRETactics: []string{"TA0011"},
			Country: "RU", ASN: "AS201814",
			FirstSeen: base.Add(-68 * time.Hour), LastSeen: base,
		},
		{
			Value: "44d88612fea8a8f36de82e1278abb02f", Type: TypeMD5, Source: "VirusTotal",
			Confidence: 99, Severity: "critical", Category: CategoryMalware,
			Tags: []string{"cobalt-strike", "loader", "packed"},
			MITRETactics: []string{"TA0002", "TA0005"}, // Execution, Defence Evasion
			FirstSeen: base.Add(-80 * time.Hour), LastSeen: base,
		},

		// Cluster B — Phishing campaign targeting financial sector (CN-origin)
		{
			Value: "secure-banking-login.net", Type: TypeDomain, Source: "PhishTank",
			Confidence: 91, Severity: "high", Category: CategoryPhishing,
			Tags: []string{"phishing", "financial", "spoofed-brand"},
			MITRETactics: []string{"TA0001"}, // Initial Access
			Country: "CN", ASN: "AS4134",
			FirstSeen: base.Add(-24 * time.Hour), LastSeen: base,
		},
		{
			Value: "103.21.244.0", Type: TypeIPv4, Source: "AbuseIPDB",
			Confidence: 78, Severity: "high", Category: CategoryPhishing,
			Tags: []string{"phishing-host", "financial"},
			MITRETactics: []string{"TA0001"},
			Country: "CN", ASN: "AS4134",
			FirstSeen: base.Add(-20 * time.Hour), LastSeen: base,
		},

		// Standalone — Exfiltration endpoint
		{
			Value: "data-sync-api.io", Type: TypeDomain, Source: "OSINT",
			Confidence: 72, Severity: "high", Category: CategoryExfiltration,
			Tags: []string{"exfil", "data-exfiltration", "c2"},
			MITRETactics: []string{"TA0010"}, // Exfiltration
			Country: "NL", ASN: "AS20940",
			FirstSeen: base.Add(-12 * time.Hour), LastSeen: base,
		},
	}
}
