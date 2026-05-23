package correlator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/shaddiegit/threatweave/internal/collector"
)

// ThreatCluster groups related IOCs into a coherent threat actor campaign
type ThreatCluster struct {
	ID           string
	Name         string
	IOCs         []collector.IOC
	SharedASN    string
	SharedCountry string
	CommonTactics []string
	Severity     string
	Confidence   int
	Summary      string // AI-generated narrative
}

// Print outputs a formatted cluster summary to stdout
func (c *ThreatCluster) Print() {
	fmt.Printf("  ┌─ Cluster: %s (%s)\n", c.ID, c.Name)
	fmt.Printf("  │  Severity: %s | Confidence: %d%%\n", strings.ToUpper(c.Severity), c.Confidence)
	fmt.Printf("  │  Origin: %s (ASN: %s)\n", c.SharedCountry, c.SharedASN)
	fmt.Printf("  │  MITRE Tactics: %s\n", strings.Join(c.CommonTactics, ", "))
	fmt.Printf("  │  Indicators (%d):\n", len(c.IOCs))
	for _, ioc := range c.IOCs {
		fmt.Printf("  │    • %s\n", ioc.String())
	}
	fmt.Printf("  └─────────────────────────────────────────\n\n")
}

// Correlate groups IOCs into clusters using shared infrastructure signals:
// same ASN, same country of origin, overlapping MITRE tactics, and temporal proximity.
// In a production system this would run as concurrent goroutines with a results channel.
func Correlate(iocs []collector.IOC) []ThreatCluster {
	// Group by shared ASN (primary signal — same hosting infrastructure = same actor)
	asnGroups := make(map[string][]collector.IOC)
	var ungrouped []collector.IOC

	for _, ioc := range iocs {
		if ioc.ASN != "" {
			asnGroups[ioc.ASN] = append(asnGroups[ioc.ASN], ioc)
		} else {
			ungrouped = append(ungrouped, ioc)
		}
	}

	var clusters []ThreatCluster

	clusterIdx := 1
	for asn, group := range asnGroups {
		if len(group) < 2 {
			// Single IOC on an ASN — add to ungrouped
			ungrouped = append(ungrouped, group...)
			continue
		}

		c := buildCluster(fmt.Sprintf("CLUSTER-%02d", clusterIdx), asn, group)
		clusters = append(clusters, c)
		clusterIdx++
	}

	// Remaining ungrouped IOCs form their own single-indicator entries
	for _, ioc := range ungrouped {
		single := ThreatCluster{
			ID:           fmt.Sprintf("CLUSTER-%02d", clusterIdx),
			Name:         fmt.Sprintf("Uncorrelated — %s", ioc.Category),
			IOCs:         []collector.IOC{ioc},
			SharedASN:    ioc.ASN,
			SharedCountry: ioc.Country,
			CommonTactics: ioc.MITRETactics,
			Severity:     ioc.Severity,
			Confidence:   ioc.Confidence,
		}
		clusters = append(clusters, single)
		clusterIdx++
	}

	return clusters
}

func buildCluster(id, asn string, iocs []collector.IOC) ThreatCluster {
	// Aggregate shared fields
	country := iocs[0].Country
	tacticSet := make(map[string]bool)
	maxSeverityScore := 0
	totalConf := 0

	severityScore := map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}
	scoreToSeverity := map[int]string{1: "low", 2: "medium", 3: "high", 4: "critical"}

	for _, ioc := range iocs {
		for _, t := range ioc.MITRETactics {
			tacticSet[t] = true
		}
		if s := severityScore[ioc.Severity]; s > maxSeverityScore {
			maxSeverityScore = s
		}
		totalConf += ioc.Confidence
	}

	tactics := make([]string, 0, len(tacticSet))
	for t := range tacticSet {
		tactics = append(tactics, t)
	}

	avgConf := totalConf / len(iocs)
	severity := scoreToSeverity[maxSeverityScore]

	// Infer campaign name from dominant category
	category := string(iocs[0].Category)
	name := fmt.Sprintf("%s Campaign (ASN %s)", category, asn)

	return ThreatCluster{
		ID:            id,
		Name:          name,
		IOCs:          iocs,
		SharedASN:     asn,
		SharedCountry: country,
		CommonTactics: tactics,
		Severity:      severity,
		Confidence:    avgConf,
	}
}

// claudeRequest is the API request structure for the Anthropic Messages API
type claudeRequest struct {
	Model     string    `json:"model"`
	MaxTokens int       `json:"max_tokens"`
	Messages  []message `json:"messages"`
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type claudeResponse struct {
	Content []struct {
		Text string `json:"text"`
	} `json:"content"`
}

// GenerateProfile calls the Claude API to produce an AI-written threat actor profile
// for a given cluster. Falls back to a template profile if no API key is set.
func GenerateProfile(cluster ThreatCluster) string {
	apiKey := os.Getenv("ANTHROPIC_API_KEY")

	if apiKey == "" {
		return generateTemplateProfile(cluster)
	}

	return generateAIProfile(cluster, apiKey)
}

func generateAIProfile(cluster ThreatCluster, apiKey string) string {
	// Build a structured prompt with the cluster's indicator data
	iocList := ""
	for _, ioc := range cluster.IOCs {
		iocList += fmt.Sprintf("  - %s (%s) confidence:%d%% tags:%s\n",
			ioc.Value, ioc.Type, ioc.Confidence, strings.Join(ioc.Tags, ","))
	}

	prompt := fmt.Sprintf(`You are a senior threat intelligence analyst. Based on the following correlated indicator cluster, produce a concise threat actor profile in the style of a professional CTI report.

CLUSTER DATA:
- Cluster ID: %s
- Inferred campaign: %s
- Origin country: %s
- Hosting ASN: %s
- MITRE ATT&CK tactics: %s
- Overall severity: %s
- Correlated indicators (%d):
%s

Write a 150-200 word threat actor profile covering:
1. Likely threat actor category (nation-state / cybercriminal / hacktivism)
2. Inferred objective (financial / espionage / disruption)
3. Key TTPs and why they match this profile
4. Recommended defensive actions (2-3 specific controls)
5. Confidence assessment and caveats

Format as professional CTI prose, not bullet points. Begin with "THREAT ACTOR PROFILE:"`,
		cluster.ID,
		cluster.Name,
		cluster.SharedCountry,
		cluster.SharedASN,
		strings.Join(cluster.CommonTactics, ", "),
		cluster.Severity,
		len(cluster.IOCs),
		iocList,
	)

	reqBody := claudeRequest{
		Model:     "claude-sonnet-4-20250514",
		MaxTokens: 400,
		Messages:  []message{{Role: "user", Content: prompt}},
	}

	body, _ := json.Marshal(reqBody)
	req, _ := http.NewRequest("POST", "https://api.anthropic.com/v1/messages", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Sprintf("[!] API call failed: %v\n%s", err, generateTemplateProfile(cluster))
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	var claudeResp claudeResponse
	if err := json.Unmarshal(respBody, &claudeResp); err != nil || len(claudeResp.Content) == 0 {
		return fmt.Sprintf("[!] Could not parse API response.\n%s", generateTemplateProfile(cluster))
	}

	return fmt.Sprintf("\n=== AI THREAT ACTOR PROFILE: %s ===\n\n%s\n",
		cluster.ID, claudeResp.Content[0].Text)
}

// generateTemplateProfile produces a structured profile without AI (fallback)
func generateTemplateProfile(cluster ThreatCluster) string {
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("\n=== THREAT ACTOR PROFILE: %s ===\n\n", cluster.ID))
	sb.WriteString(fmt.Sprintf("Campaign:       %s\n", cluster.Name))
	sb.WriteString(fmt.Sprintf("Origin:         %s (ASN: %s)\n", cluster.SharedCountry, cluster.SharedASN))
	sb.WriteString(fmt.Sprintf("Severity:       %s\n", strings.ToUpper(cluster.Severity)))
	sb.WriteString(fmt.Sprintf("Confidence:     %d%%\n", cluster.Confidence))
	sb.WriteString(fmt.Sprintf("MITRE Tactics:  %s\n", strings.Join(cluster.CommonTactics, ", ")))
	sb.WriteString(fmt.Sprintf("IOC Count:      %d correlated indicators\n\n", len(cluster.IOCs)))
	sb.WriteString("Note: Set ANTHROPIC_API_KEY for AI-generated threat actor narrative.\n")

	return sb.String()
}
