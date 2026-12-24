package filternet

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"sort"
	"sync"
	"time"
)

// EndpointHealth tracks live latency and stability for a clean IP
type EndpointHealth struct {
	IP          string
	Latency     time.Duration
	FailCount   int
	LastChecked time.Time
	Healthy     bool
}

// FailoverPool maintains a self-healing pool of clean endpoints with background health checks
type FailoverPool struct {
	mu        sync.RWMutex
	endpoints map[string]*EndpointHealth
	sni       string
}

// NewFailoverPool creates a self-healing IP pool
func NewFailoverPool(ips []string, sni string) *FailoverPool {
	ep := make(map[string]*EndpointHealth, len(ips))
	for _, ip := range ips {
		ep[ip] = &EndpointHealth{IP: ip, Healthy: true, Latency: 999 * time.Millisecond}
	}
	return &FailoverPool{endpoints: ep, sni: sni}
}

// GetBestEndpoint returns the lowest-latency healthy IP, or an error if all are blocked
func (p *FailoverPool) GetBestEndpoint() (string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var candidates []*EndpointHealth
	for _, h := range p.endpoints {
		if h.Healthy {
			candidates = append(candidates, h)
		}
	}
	if len(candidates) == 0 {
		return "", errors.New("all endpoints in pool are degraded or blocked")
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Latency < candidates[j].Latency
	})
	return candidates[0].IP, nil
}

// ReportFailure immediately marks an endpoint unhealthy after consecutive failures
func (p *FailoverPool) ReportFailure(ip string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if h, ok := p.endpoints[ip]; ok {
		h.FailCount++
		if h.FailCount >= 2 {
			h.Healthy = false
		}
	}
}

// ProbeOnce runs a single health check cycle across all endpoints in the pool
func (p *FailoverPool) ProbeOnce(ctx context.Context) {
	p.mu.RLock()
	ips := make([]string, 0, len(p.endpoints))
	for ip := range p.endpoints {
		ips = append(ips, ip)
	}
	p.mu.RUnlock()

	for _, ip := range ips {
		select {
		case <-ctx.Done():
			return
		default:
		}
		res := probeTLSEndpoint(ctx, ip, p.sni, 2*time.Second)
		p.mu.Lock()
		if h, ok := p.endpoints[ip]; ok {
			h.LastChecked = time.Now()
			if res.Available {
				h.Healthy = true
				h.FailCount = 0
				h.Latency = res.RTT
			} else {
				h.FailCount++
				if h.FailCount >= 2 {
					h.Healthy = false
				}
			}
		}
		p.mu.Unlock()
	}
}

// CheckEmergencyDNS verifies if raw UDP/53 DNS queries still pass during extreme blackouts
func CheckEmergencyDNS(ctx context.Context, resolverIP string) bool {
	if resolverIP == "" {
		resolverIP = "1.1.1.1"
	}
	txID := make([]byte, 2)
	if _, err := rand.Read(txID); err != nil {
		return false
	}
	// Minimal standard DNS A-record query for "example.com"
	query := []byte{
		txID[0], txID[1], 0x01, 0x00,
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(resolverIP, "53"))
	if err != nil {
		return false
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return false
	}
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	return err == nil && n >= 12 && resp[0] == txID[0] && resp[1] == txID[1]
}
