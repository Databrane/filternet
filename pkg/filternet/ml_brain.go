package filternet

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sync"
	"time"
)

// StrategyArm represents an anti-censorship technique (including SNI-Spoofing & DNS patterns)
type StrategyArm struct {
	Name           string  `json:"name"`
	SNIMode        string  `json:"sni_mode"`        // e.g., "sni_spoof_mixed_pad", "split_5b", "clean_reality"
	DNSMode        string  `json:"dns_mode"`        // e.g., "bare_ip_doh", "clean_tcp53", "dnstt_emergency"
	FragmentRule   string  `json:"fragment_rule"`   // e.g., "1-5", "5-15", "tlshello"
	SuccessCount   int     `json:"success_count"`
	FailureCount   int     `json:"failure_count"`
	EstimatedScore float64 `json:"estimated_score"` // Adaptive RL weight (0.0 to 1.0)
}

// DPIBaseline stores the rolling statistical memory of ISP censorship behavior
type DPIBaseline struct {
	EMARSTLatencyMs float64   `json:"ema_rst_latency_ms"`
	EMAPacketLoss   float64   `json:"ema_packet_loss"`
	SampleCount     int       `json:"sample_count"`
	LastUpdated     time.Time `json:"last_updated"`
}

// AdaptiveBrain is an offline, self-updating ML engine with dual-layer memory and drift detection
type AdaptiveBrain struct {
	mu           sync.RWMutex
	Baseline     DPIBaseline            `json:"baseline"`
	ShortTermBuf []float64              `json:"short_term_rst_buf"` // Prevents false alarms from temporary antenna drops
	Strategies   map[string]StrategyArm `json:"strategies"`
	Alerts       []string               `json:"alerts"`
}

// NewAdaptiveBrain initializes the ML brain with proven anti-DPI strategies (SNI-Spoofing, DNS, Fragment)
func NewAdaptiveBrain() *AdaptiveBrain {
	return &AdaptiveBrain{
		ShortTermBuf: make([]float64, 0, 5),
		Strategies: map[string]StrategyArm{
			"sni_spoof_pattern": {
				Name:           "SNI-Spoofing + Pad-Before-SNI + Split-5B",
				SNIMode:        "sni_upper_mixed+pad_before_sni",
				DNSMode:        "bare_ip_doh",
				FragmentRule:   "1-5",
				EstimatedScore: 0.85,
			},
			"dns_clean_reality": {
				Name:           "Clean TCP/53 Bootstrap + VLESS Reality",
				SNIMode:        "clean_sni_reality",
				DNSMode:        "clean_tcp53",
				FragmentRule:   "10-30",
				EstimatedScore: 0.80,
			},
			"xhttp_micro_split": {
				Name:           "XHTTP + 10-Record TLS Micro-Split",
				SNIMode:        "rec_split_10",
				DNSMode:        "bare_ip_doh",
				FragmentRule:   "5-15",
				EstimatedScore: 0.75,
			},
			"deadswitch_dns_tunnel": {
				Name:           "Emergency UDP/53 DNS Tunnel (Dead-Switch)",
				SNIMode:        "none",
				DNSMode:        "dnstt_udp53",
				FragmentRule:   "none",
				EstimatedScore: 0.50,
			},
		},
	}
}

// ObserveAndAdapt ingests new probe measurements, detects DPI behavior drift (e.g., 60ms -> 76ms RST),
// and updates long-term memory only after confirming persistent changes.
func (b *AdaptiveBrain) ObserveAndAdapt(rstLatencyMs, packetLoss float64, allPortsBlocked bool) []string {
	b.mu.Lock()
	defer b.mu.Unlock()

	var currentAlerts []string

	// 1. Check for extreme blackout condition
	if allPortsBlocked && packetLoss > 85.0 {
		currentAlerts = append(currentAlerts, "CRITICAL: Layer-3/4 blackout detected. Switching priority to UDP/53 DNS Dead-Switch.")
		arm := b.Strategies["deadswitch_dns_tunnel"]
		arm.EstimatedScore = 0.99
		b.Strategies["deadswitch_dns_tunnel"] = arm
		return currentAlerts
	}

	// 2. Push into short-term buffer (size 3) to filter out temporary cellular jitter
	if rstLatencyMs > 0 {
		b.ShortTermBuf = append(b.ShortTermBuf, rstLatencyMs)
		if len(b.ShortTermBuf) > 3 {
			b.ShortTermBuf = b.ShortTermBuf[1:]
		}
	}

	// 3. Evaluate Concept Drift once short-term buffer has 3 consistent samples
	if len(b.ShortTermBuf) == 3 {
		shortAvg := (b.ShortTermBuf[0] + b.ShortTermBuf[1] + b.ShortTermBuf[2]) / 3.0

		if b.Baseline.SampleCount == 0 {
			b.Baseline.EMARSTLatencyMs = shortAvg
			b.Baseline.EMAPacketLoss = packetLoss
		} else {
			drift := math.Abs(shortAvg - b.Baseline.EMARSTLatencyMs)
			// Detect significant shift in ISP DPI injection timing (e.g. > 12ms shift)
			if drift > 12.0 {
				msg := fmt.Sprintf("DRIFT DETECTED: ISP DPI RST timing shifted from %.1fms to %.1fms. Recalibrating evasion weights.",
					b.Baseline.EMARSTLatencyMs, shortAvg)
				currentAlerts = append(currentAlerts, msg)
				b.Alerts = append(b.Alerts, msg)
			}
			// Exponential Moving Average (alpha = 0.3) for smooth adaptation
			alpha := 0.3
			b.Baseline.EMARSTLatencyMs = alpha*shortAvg + (1-alpha)*b.Baseline.EMARSTLatencyMs
			b.Baseline.EMAPacketLoss = alpha*packetLoss + (1-alpha)*b.Baseline.EMAPacketLoss
		}
		b.Baseline.SampleCount++
		b.Baseline.LastUpdated = time.Now().UTC()
	}

	return currentAlerts
}

// RecordOutcome applies Reinforcement Learning (Reward/Penalty) based on real connection success or failure
func (b *AdaptiveBrain) RecordOutcome(strategyKey string, succeeded bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	arm, exists := b.Strategies[strategyKey]
	if !exists {
		return
	}

	learningRate := 0.15
	if succeeded {
		arm.SuccessCount++
		arm.EstimatedScore = arm.EstimatedScore + learningRate*(1.0-arm.EstimatedScore)
	} else {
		arm.FailureCount++
		arm.EstimatedScore = arm.EstimatedScore - learningRate*(arm.EstimatedScore)
	}
	b.Strategies[strategyKey] = arm
}

// SelectBestStrategy returns the highest-scoring anti-DPI + DNS + SNI-Spoofing profile
func (b *AdaptiveBrain) SelectBestStrategy() (string, StrategyArm) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	var bestKey string
	var bestArm StrategyArm
	highest := -1.0

	for k, arm := range b.Strategies {
		if arm.EstimatedScore > highest {
			highest = arm.EstimatedScore
			bestKey = k
			bestArm = arm
		}
	}
	return bestKey, bestArm
}

// SaveMemory persists learned weights to disk without storing any user PII or IPs
func (b *AdaptiveBrain) SaveMemory(path string) error {
	b.mu.RLock()
	defer b.mu.RUnlock()

	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// LoadMemory restores previously learned DPI weights from disk
func LoadMemory(path string) (*AdaptiveBrain, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var brain AdaptiveBrain
	if err := json.Unmarshal(data, &brain); err != nil {
		return nil, err
	}
	if brain.Strategies == nil {
		return NewAdaptiveBrain(), nil
	}
	return &brain, nil
}
