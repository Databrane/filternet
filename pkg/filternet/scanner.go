package filternet

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"
)

// CleanIPResult holds the telemetry for a scanned endpoint.
type CleanIPResult struct {
	IP        string
	RTT       time.Duration
	TLSValid  bool
	Available bool
}

// ScanCIDRStealth scans a CIDR block using cryptographically random jitter and real TLS ClientHello
// to avoid triggering ISP NetFlow/DPI scan alerts.
func ScanCIDRStealth(ctx context.Context, cidr string, sni string, concurrency int, maxJitterMs int) ([]CleanIPResult, error) {
	if concurrency < 1 {
		concurrency = 1
	}

	ips, err := expandCIDR(cidr)
	if err != nil {
		return nil, err
	}

	// Thread-safe Fisher-Yates shuffle using crypto/rand
	for i := len(ips) - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err == nil {
			j := int(n.Int64())
			ips[i], ips[j] = ips[j], ips[i]
		}
	}

	var (
		results []CleanIPResult
		mu      sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, concurrency)
	)

	for _, ip := range ips {
		select {
		case <-ctx.Done():
			wg.Wait()
			return results, ctx.Err()
		default:
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(targetIP string) {
			defer wg.Done()
			defer func() { <-sem }()

			// Apply thread-safe random OPSEC jitter before probing
			if maxJitterMs > 0 {
				if n, err := rand.Int(rand.Reader, big.NewInt(int64(maxJitterMs))); err == nil {
					jitter := time.Duration(n.Int64()) * time.Millisecond
					select {
					case <-time.After(jitter):
					case <-ctx.Done():
						return
					}
				}
			}

			res := probeTLSEndpoint(ctx, targetIP, sni, 3*time.Second)
			if res.Available {
				mu.Lock()
				results = append(results, res)
				mu.Unlock()
			}
		}(ip)
	}

	wg.Wait()
	return results, nil
}

func probeTLSEndpoint(ctx context.Context, ip, sni string, timeout time.Duration) CleanIPResult {
	start := time.Now()
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return CleanIPResult{IP: ip, Available: false}
	}
	defer rawConn.Close()

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // Only testing handshake completion against DPI reset
	})
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return CleanIPResult{IP: ip, Available: false}
	}

	return CleanIPResult{
		IP:        ip,
		RTT:       time.Since(start),
		TLSValid:  true,
		Available: true,
	}
}

func expandCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR: %w", err)
	}
	var ips []string
	for currentIP := ip.Mask(ipnet.Mask); ipnet.Contains(currentIP); incIP(currentIP) {
		ips = append(ips, currentIP.String())
	}
	if len(ips) > 2 {
		return ips[1 : len(ips)-1], nil // Exclude network and broadcast addresses
	}
	return ips, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
