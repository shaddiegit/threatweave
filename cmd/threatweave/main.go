package main

import (
	"fmt"
	"os"

	"github.com/shaddiegit/threatweave/internal/collector"
	"github.com/shaddiegit/threatweave/internal/correlator"
	"github.com/shaddiegit/threatweave/internal/reporter"
)

const banner = `
╔══════════════════════════════════════════════════════╗
║         ThreatWeave — AI Threat Intel Correlator     ║
║         github.com/shaddiegit/threatweave            ║
╚══════════════════════════════════════════════════════╝
`

func main() {
	fmt.Print(banner)

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]

	switch cmd {
	case "correlate":
		runCorrelate()
	case "profile":
		runProfile()
	case "report":
		runReport()
	case "demo":
		runDemo()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`Usage:
  threatweave correlate   Correlate IOCs from configured feeds into threat clusters
  threatweave profile     Generate AI threat actor profile from correlated data
  threatweave report      Produce a formatted threat intelligence report
  threatweave demo        Run a full demo using bundled sample data

Environment variables (all optional):
  ANTHROPIC_API_KEY       Claude API key for AI correlation & narrative generation
  ABUSEIPDB_API_KEY       AbuseIPDB enrichment (free tier)
  VIRUSTOTAL_API_KEY      VirusTotal enrichment (free tier)

Example:
  threatweave demo
  threatweave correlate --iocs samples/iocs.json --output json
  threatweave profile   --cluster APT-CLUSTER-01`)
}

func runCorrelate() {
	fmt.Println("\n[*] Collecting indicators from configured sources...")
	iocs := collector.LoadSampleIOCs()

	fmt.Printf("[*] Loaded %d indicators. Running correlation engine...\n", len(iocs))
	clusters := correlator.Correlate(iocs)

	fmt.Printf("[+] Identified %d threat cluster(s):\n\n", len(clusters))
	for _, c := range clusters {
		c.Print()
	}
}

func runProfile() {
	fmt.Println("\n[*] Loading correlated cluster data...")
	iocs := collector.LoadSampleIOCs()
	clusters := correlator.Correlate(iocs)

	if len(clusters) == 0 {
		fmt.Println("[-] No clusters found. Run 'correlate' first.")
		return
	}

	fmt.Println("[*] Requesting AI threat actor profile from Claude API...")
	fmt.Println("[*] (Set ANTHROPIC_API_KEY to enable live AI generation)")
	fmt.Println()

	for _, c := range clusters {
		profile := correlator.GenerateProfile(c)
		fmt.Println(profile)
	}
}

func runReport() {
	fmt.Println("\n[*] Generating threat intelligence report...")
	iocs := collector.LoadSampleIOCs()
	clusters := correlator.Correlate(iocs)
	reporter.GenerateMarkdownReport(clusters, "threatweave-report.md")
	fmt.Println("[+] Report written to: threatweave-report.md")
}

func runDemo() {
	fmt.Println("\n[DEMO MODE] Running full pipeline with sample data...\n")
	runCorrelate()
	fmt.Println()
	runProfile()
	fmt.Println()
	fmt.Println("[*] Generating report...")
	iocs := collector.LoadSampleIOCs()
	clusters := correlator.Correlate(iocs)
	reporter.GenerateMarkdownReport(clusters, "threatweave-demo-report.md")
	fmt.Println("[+] Demo complete. Report: threatweave-demo-report.md")
}
