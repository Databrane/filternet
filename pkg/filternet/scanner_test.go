package filternet

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestExpandCIDR(t *testing.T) {
	ips, err := expandCIDR("192.168.1.0/29")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if len(ips) != 6 {
		t.Fatalf("expected 6 usable IPs, got %d", len(ips))
	}
	if ips[0] != "192.168.1.1" || ips[len(ips)-1] != "192.168.1.6" {
		t.Errorf("unexpected IP boundaries: got first=%s, last=%s", ips[0], ips[len(ips)-1])
	}
	if _, err := expandCIDR("invalid-cidr"); err == nil {
		t.Error("expected error for invalid CIDR, got nil")
	}
}

func TestProbeTLSEndpoint(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	_, port, err := net.SplitHostPort(ts.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to parse test server address: %v", err)
	}

	ctx := context.Background()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatalf("failed to connect to mock TLS server: %v", err)
	}
	rawConn.Close()

	resClosed := probeTLSEndpoint(ctx, "127.0.0.1", "example.com", 200*time.Millisecond)
	if resClosed.Available && port != "443" {
		t.Errorf("expected closed port 443 to report Available=false")
	}
}

func TestScanCIDRStealthZeroJitter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	// Ensure maxJitterMs = 0 does not panic
	_, err := ScanCIDRStealth(ctx, "198.51.100.0/29", "example.com", 2, 0)
	if err != nil && err != context.DeadlineExceeded {
		t.Errorf("expected nil or context.DeadlineExceeded, got %v", err)
	}
}
