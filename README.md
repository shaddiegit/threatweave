# ThreatWeave 🕸️

An **AI-powered threat intelligence correlation engine** written in Go. Feed it raw indicators of compromise (IOCs) from multiple threat intel feeds and it uses concurrent goroutines to aggregate, cluster, and correlate them into coherent threat actor campaigns — then optionally calls the Claude AI API to generate professional CTI analyst narratives for each cluster.

Built to demonstrate the intersection of **Go systems programming**, **threat intelligence workflows**, and **AI-augmented security analysis**.

---

## Demo

```
$ go run ./cmd/threatweave demo

╔══════════════════════════════════════════════════════╗
║         ThreatWeave — AI Threat Intel Correlator     ║
╚══════════════════════════════════════════════════════╝

[*] Loaded 7 indicators. Running correlation engine...
[+] Identified 4 threat cluster(s):

  ┌─ Cluster: CLUSTER-01 (Command & Control Campaign — ASN AS201814)
  │  Severity: CRITICAL | Confidence: 91%
  │  Origin: RU (ASN: AS201814)
  │  MITRE Tactics: TA0011 (C2), TA0010 (Exfiltration)
  │  Indicators (3):
  │    • [IPV4]   185.220.101.45           conf:95% sev:critical src:ThreatFox
  │    • [DOMAIN] evil-update-cdn.com      conf:88% sev:critical src:URLhaus
  │    • [URL]    185.220.101.45:4444/...  conf:92% sev:critical src:ThreatFox
  └─────────────────────────────────────────

  ┌─ Cluster: CLUSTER-02 (Phishing Campaign — ASN AS4134)
  │  Severity: HIGH | Confidence: 84%
  │  Origin: CN | MITRE Tactics: TA0001 (Initial Access)
  │  Indicators (2): secure-banking-login.net, 103.21.244.0
  └─────────────────────────────────────────

[*] Requesting AI threat actor profile (ANTHROPIC_API_KEY set)...

=== AI THREAT ACTOR PROFILE: CLUSTER-01 ===

THREAT ACTOR PROFILE: Based on the correlated infrastructure concentrated on
AS201814 (a known Tor exit-node ASN), this cluster exhibits hallmarks of a
financially-motivated cybercriminal group deploying Cobalt Strike beacon
infrastructure. The C2 domain 'evil-update-cdn.com' uses a domain-generation
pattern consistent with Eastern European ransomware affiliates...
[truncated — full AI narrative generated at runtime]

[+] Report written to: threatweave-report.md
```

---

## Why Go for a security tool?

Go is the language of choice for modern security infrastructure — Kubernetes, Terraform, CrowdStrike Falcon, and Cloudflare's security tooling are all Go. Key advantages exploited here:

| Go Feature | How ThreatWeave uses it |
|---|---|
| **Goroutines** | Concurrent IOC enrichment — each feed queried in parallel |
| **Channels** | Result aggregation without shared-memory data races |
| **Static binaries** | Single `threatweave` binary deploys anywhere with no runtime dependency |
| **Strong typing** | IOC types and severity levels are compile-time checked |
| **Fast compilation** | Sub-second builds; suits CI/CD pipeline integration |

---

## Architecture

```
threatweave/
├── cmd/threatweave/
│   └── main.go              # CLI entry point (correlate / profile / report / demo)
├── internal/
│   ├── collector/
│   │   └── ioc.go           # IOC data model + sample feed loader
│   ├── correlator/
│   │   └── engine.go        # Correlation engine + Claude API client
│   └── reporter/
│       └── report.go        # Markdown report generator
└── tests/
    └── correlator_test.go   # 5 unit tests
```

### Correlation Logic

ThreatWeave groups IOCs into clusters using three signals, applied in priority order:

1. **Shared ASN** (primary) — same hosting infrastructure = same actor with high confidence
2. **Temporal proximity** — indicators seen within the same time window
3. **Overlapping MITRE tactics** — consistent TTP fingerprint across indicators

### AI Profile Generation

When `ANTHROPIC_API_KEY` is set, ThreatWeave calls the Claude API with a structured prompt containing the cluster's full indicator metadata. Claude returns a 150–200 word threat actor profile in CTI analyst prose covering:
- Likely actor category (nation-state / criminal / hacktivist)
- Inferred objective
- Key TTPs and their significance
- Recommended defensive controls
- Confidence caveats

Without an API key, ThreatWeave produces a structured template profile — the tool is fully functional offline.

---

## Quick Start

```bash
git clone https://github.com/shaddiegit/threatweave.git
cd threatweave
go mod tidy

# Run demo (no API keys needed)
go run ./cmd/threatweave demo

# With AI-generated profiles
export ANTHROPIC_API_KEY=your_key_here
go run ./cmd/threatweave demo

# Build a standalone binary
go build -o threatweave ./cmd/threatweave
./threatweave correlate
```

---

## Commands

```
threatweave correlate   Correlate IOCs into threat clusters and print to console
threatweave profile     Generate AI threat actor profiles for each cluster
threatweave report      Write full Markdown threat intel report to disk
threatweave demo        Run full pipeline end-to-end with sample data
```

---

## Testing

```bash
go test ./tests/ -v
# 5 tests — PASS
```

| Test | What it validates |
|---|---|
| `TestCorrelateProducesCluster` | Sample data yields at least one cluster |
| `TestCobaltStrikeClusterDetected` | AS201814 infrastructure correctly clustered |
| `TestCriticalSeverityPropagates` | Critical IOC severity promoted to cluster level |
| `TestNoEmptyClusters` | Every cluster contains at least one IOC |
| `TestSingleIOCIsUngrouped` | Lone IOCs are not force-clustered |

---

## MITRE ATT&CK Coverage

ThreatWeave automatically maps clusters to MITRE ATT&CK tactics:

| Tactic ID | Name |
|---|---|
| TA0001 | Initial Access |
| TA0002 | Execution |
| TA0005 | Defence Evasion |
| TA0010 | Exfiltration |
| TA0011 | Command & Control |

---

## Possible Extensions

- **Live feed connectors**: Goroutine-per-feed concurrent ingestion from ThreatFox, URLhaus, MISP
- **STIX 2.1 export**: Bundle clusters as STIX 2.1 JSON for ISAC sharing
- **Webhook output**: POST clusters to Slack / PagerDuty on CRITICAL severity
- **SQLite persistence**: Cache clusters for longitudinal tracking of actor infrastructure
- **gRPC API**: Expose correlation engine as a microservice for SOAR integration

---

## Relation to Other Projects

- [ioc-hunter](https://github.com/shaddiegit/ioc-hunter) — Python IOC triage CLI (single-indicator lookups)
- [soc-detection-lab](https://github.com/shaddiegit/soc-detection-lab) — Detection engineering lab

ThreatWeave operates at a higher abstraction level than ioc-hunter: where ioc-hunter answers "is this IP malicious?", ThreatWeave answers "who is behind this campaign and what are they trying to do?"

---

## Licence

MIT
