package netdetect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Microck/colab-share/internal/state"
)

func TestRecommendTransportMatrix(t *testing.T) {
	cases := []struct {
		name      string
		rep       Report
		wantTrans state.Transport
		wantBind  string
	}{
		{
			name: "tailscale running behind NAT",
			rep: Report{
				Tailscale: TailscaleStatus{Installed: true, Running: true, IPv4: "100.64.1.2"},
				LANIPs:    []string{"192.168.1.50"},
				PublicIP:  "203.0.113.10",
				Posture:   PostureNAT,
			},
			wantTrans: state.TransportTailscale,
			wantBind:  "100.64.1.2",
		},
		{
			name: "tailscale running on VPS with direct public IP",
			rep: Report{
				Tailscale:       TailscaleStatus{Installed: true, Running: true, IPv4: "100.64.1.2"},
				DirectPublicIPs: []string{"198.51.100.20"},
				PublicIP:        "198.51.100.20",
				Posture:         PostureDirectPublic,
			},
			wantTrans: state.TransportBoth,
			wantBind:  "0.0.0.0",
		},
		{
			name: "no tailscale on VPS with direct public IP",
			rep: Report{
				DirectPublicIPs: []string{"198.51.100.20"},
				PublicIP:        "198.51.100.20",
				Posture:         PostureDirectPublic,
			},
			wantTrans: state.TransportSSH,
			wantBind:  "0.0.0.0",
		},
		{
			name: "no tailscale behind CGNAT recommends isolated tailscale-node",
			rep: Report{
				Posture: PostureCGNAT,
			},
			wantTrans: state.TransportTailscaleNode,
			wantBind:  "127.0.0.1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := tc.rep
			RecommendFromReport(&rep)
			if rep.RecommendedTransport != tc.wantTrans {
				t.Fatalf("transport: got %q want %q", rep.RecommendedTransport, tc.wantTrans)
			}
			if rep.RecommendedBindIP != tc.wantBind {
				t.Fatalf("bindIP: got %q want %q", rep.RecommendedBindIP, tc.wantBind)
			}
		})
	}
}

func TestProbePublicIPRealHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.42\n"))
	}))
	defer srv.Close()

	ip := probePublicIP(context.Background(), []string{srv.URL})
	if ip != "198.51.100.42" {
		t.Fatalf("expected 198.51.100.42, got %q", ip)
	}
}

func TestPickFreePort(t *testing.T) {
	p, err := PickFreePort("127.0.0.1", 0)
	if err != nil || p <= 0 {
		t.Fatalf("PickFreePort ephemeral failed: port=%d err=%v", p, err)
	}
	p2, err := PickFreePort("127.0.0.1", 23222)
	if err != nil || p2 < 23222 {
		t.Fatalf("PickFreePort range failed: port=%d err=%v", p2, err)
	}
}
