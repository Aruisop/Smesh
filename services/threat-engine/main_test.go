package main

import (
	"math"
	"testing"
)

func TestCalculateThreatScoreExplainsEveryContribution(t *testing.T) {
	result := AnomalyResult{
		AnomalyScore: 0.40,
		FailedAuth:   10,
		RequestRate:  75,
		IPEntropy:    0.80,
		EventType:    "brute_force",
	}

	score, explanation := calculateThreatScore(result)
	if math.Abs(score-0.75) > 0.0001 {
		t.Fatalf("expected score 0.75, got %.4f", score)
	}
	if explanation.BaseScore != 0.40 || explanation.Total != score {
		t.Fatalf("unexpected explanation totals: %+v", explanation)
	}
	if len(explanation.Contributions) != 4 {
		t.Fatalf("expected four rule contributions, got %d", len(explanation.Contributions))
	}
}

func TestCalculateThreatScoreReportsAppliedContributionAfterSaturation(t *testing.T) {
	result := AnomalyResult{
		AnomalyScore: 0.95,
		EventType:    "rogue_basestation",
	}

	score, explanation := calculateThreatScore(result)
	if score != 1.0 {
		t.Fatalf("expected saturated score 1.0, got %.4f", score)
	}
	if len(explanation.Contributions) != 1 || explanation.Contributions[0].Contribution != 0.05 {
		t.Fatalf("expected applied contribution 0.05, got %+v", explanation.Contributions)
	}
}

func TestNormalizeLegacyEventIsDeterministic(t *testing.T) {
	first := AnomalyResult{Timestamp: "2026-01-01T00:00:00Z"}
	second := AnomalyResult{Timestamp: "2026-01-01T00:00:00Z"}

	if err := normalizeAnomalyResult(&first, "100-0", `{"timestamp":"2026-01-01T00:00:00Z"}`); err != nil {
		t.Fatal(err)
	}
	if err := normalizeAnomalyResult(&second, "100-0", `{"timestamp":"2026-01-01T00:00:00Z"}`); err != nil {
		t.Fatal(err)
	}
	if first.EventID != second.EventID || first.CorrelationID != second.CorrelationID {
		t.Fatalf("legacy normalization was not deterministic: %+v %+v", first, second)
	}
}

func TestBuildThreatAlertPreservesLineageAndProvenance(t *testing.T) {
	result := AnomalyResult{
		SchemaVersion: anomalySchema,
		EventID:       "anomaly-evt-12345678",
		CorrelationID: "corr-12345678",
		Timestamp:     "2026-01-01T00:00:00Z",
		SrcIP:         "192.0.2.1",
		DstIP:         "10.0.0.1",
		EventType:     "signaling_storm",
		AnomalyScore:  0.60,
		Synthetic:     true,
		ScenarioID:    "scenario-1",
	}

	alert := buildThreatAlert(result)
	if alert.SchemaVersion != alertSchema || alert.SourceEventID != result.EventID {
		t.Fatalf("alert lineage is incomplete: %+v", alert)
	}
	if alert.CausationID != result.EventID || alert.CorrelationID != result.CorrelationID {
		t.Fatalf("alert causal chain is incorrect: %+v", alert)
	}
	if alert.RulesVersion != rulesVersion || alert.ScoreExplanation.Total != alert.ThreatScore {
		t.Fatalf("alert scoring provenance is incomplete: %+v", alert)
	}
	if !alert.Synthetic || alert.ScenarioID != "scenario-1" {
		t.Fatalf("alert simulation provenance was lost: %+v", alert)
	}
}

func TestRejectsUnsupportedSchema(t *testing.T) {
	result := AnomalyResult{SchemaVersion: "sentinel.anomaly-result.v99"}
	if err := normalizeAnomalyResult(&result, "101-0", `{}`); err == nil {
		t.Fatal("expected unsupported schema to be rejected")
	}
}
