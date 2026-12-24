package filternet

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestFailoverPoolSelectionAndDegradation(t *testing.T) {
	pool := NewFailoverPool([]string{"10.0.0.1", "10.0.0.2"}, "example.com")

	pool.mu.Lock()
	pool.endpoints["10.0.0.1"].Latency = 30 * time.Millisecond
	pool.endpoints["10.0.0.2"].Latency = 90 * time.Millisecond
	pool.mu.Unlock()

	best, err := pool.GetBestEndpoint()
	if err != nil || best != "10.0.0.1" {
		t.Fatalf("expected 10.0.0.1, got %s (err=%v)", best, err)
	}

	// Simulate consecutive failures on primary IP
	pool.ReportFailure("10.0.0.1")
	pool.ReportFailure("10.0.0.1")

	best, err = pool.GetBestEndpoint()
	if err != nil || best != "10.0.0.2" {
		t.Fatalf("expected automatic failover to 10.0.0.2, got %s (err=%v)", best, err)
	}
}

func TestCheckEmergencyDNSLocalMock(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start mock UDP DNS server: %v", err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 512)
		n, addr, err := pc.ReadFrom(buf)
		if err == nil && n >= 12 {
			resp := make([]byte, 12)
			resp[0], resp[1] = buf[0], buf[1]
			resp[2] = 0x81 // Standard response
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	// Verify unreachable port/timeout returns false cleanly without panic
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if CheckEmergencyDNS(ctx, "127.0.0.254") {
		t.Error("expected false for non-responsive DNS IP")
	}
}
