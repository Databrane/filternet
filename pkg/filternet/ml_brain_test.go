package filternet

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAdaptiveBrainDriftAndRL(t *testing.T) {
	brain := NewAdaptiveBrain()

	// 1. Establish initial baseline around 60ms RST
	brain.ObserveAndAdapt(60.0, 5.0, false)
	brain.ObserveAndAdapt(61.0, 5.0, false)
	alerts := brain.ObserveAndAdapt(59.0, 5.0, false)
	if len(alerts) != 0 {
		t.Errorf("expected no drift alerts on initial baseline, got %v", alerts)
	}

	// 2. Simulate ISP shifting RST timing to 76ms (must persist 3 times to avoid false alarm)
	brain.ObserveAndAdapt(76.0, 6.0, false)
	brain.ObserveAndAdapt(77.0, 6.0, false)
	alerts = brain.ObserveAndAdapt(76.0, 6.0, false)
	if len(alerts) == 0 {
		t.Error("expected drift detection alert when RST shifted from 60ms to 76ms")
	}

	// 3. Test Reinforcement Learning updates
	brain.RecordOutcome("sni_spoof_pattern", true)
	brain.RecordOutcome("dns_clean_reality", false)

	bestKey, _ := brain.SelectBestStrategy()
	if bestKey != "sni_spoof_pattern" {
		t.Errorf("expected sni_spoof_pattern to be top strategy, got %q", bestKey)
	}

	// 4. Test Save and Load memory
	tmpFile := filepath.Join(t.TempDir(), "brain_memory.json")
	if err := brain.SaveMemory(tmpFile); err != nil {
		t.Fatalf("SaveMemory failed: %v", err)
	}
	if _, err := os.Stat(tmpFile); err != nil {
		t.Fatalf("memory file not created: %v", err)
	}

	loaded, err := LoadMemory(tmpFile)
	if err != nil {
		t.Fatalf("LoadMemory failed: %v", err)
	}
	if loaded.Baseline.SampleCount != brain.Baseline.SampleCount {
		t.Errorf("loaded sample count mismatch: got %d, want %d", loaded.Baseline.SampleCount, brain.Baseline.SampleCount)
	}
}

func TestAdaptiveBrainBlackoutDeadSwitch(t *testing.T) {
	brain := NewAdaptiveBrain()
	alerts := brain.ObserveAndAdapt(0, 95.0, true)
	if len(alerts) == 0 {
		t.Error("expected critical blackout alert")
	}
	bestKey, _ := brain.SelectBestStrategy()
	if bestKey != "deadswitch_dns_tunnel" {
		t.Errorf("expected deadswitch_dns_tunnel during blackout, got %q", bestKey)
	}
}
