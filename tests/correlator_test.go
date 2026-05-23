package correlator_test

import (
	"testing"

	"github.com/shaddiegit/threatweave/internal/collector"
	"github.com/shaddiegit/threatweave/internal/correlator"
)

func TestCorrelateProducesCluster(t *testing.T) {
	iocs := collector.LoadSampleIOCs()
	clusters := correlator.Correlate(iocs)

	if len(clusters) == 0 {
		t.Fatal("expected at least one cluster, got 0")
	}
}

func TestCobaltStrikeClusterDetected(t *testing.T) {
	iocs := collector.LoadSampleIOCs()
	clusters := correlator.Correlate(iocs)

	found := false
	for _, c := range clusters {
		if c.SharedASN == "AS201814" && len(c.IOCs) >= 3 {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected Cobalt Strike cluster on AS201814 with 3+ IOCs")
	}
}

func TestCriticalSeverityPropagates(t *testing.T) {
	iocs := collector.LoadSampleIOCs()
	clusters := correlator.Correlate(iocs)

	hasCritical := false
	for _, c := range clusters {
		if c.Severity == "critical" {
			hasCritical = true
			break
		}
	}
	if !hasCritical {
		t.Error("expected at least one CRITICAL cluster from sample data")
	}
}

func TestNoEmptyClusters(t *testing.T) {
	iocs := collector.LoadSampleIOCs()
	clusters := correlator.Correlate(iocs)

	for _, c := range clusters {
		if len(c.IOCs) == 0 {
			t.Errorf("cluster %s has no IOCs", c.ID)
		}
	}
}

func TestSingleIOCIsUngrouped(t *testing.T) {
	// A single IOC with a unique ASN should not form a multi-indicator cluster
	iocs := []collector.IOC{
		{Value: "1.2.3.4", Type: collector.TypeIPv4, ASN: "AS99999",
			Severity: "high", Confidence: 80, Country: "DE"},
	}
	clusters := correlator.Correlate(iocs)

	if len(clusters) != 1 {
		t.Errorf("expected 1 cluster for single IOC, got %d", len(clusters))
	}
	if len(clusters[0].IOCs) != 1 {
		t.Errorf("expected cluster to contain 1 IOC, got %d", len(clusters[0].IOCs))
	}
}
