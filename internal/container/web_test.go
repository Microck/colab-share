package container

import "testing"

func TestTunnelHostMustBeAQuickTunnel(t *testing.T) {
	if host, err := parseTunnelHost(`{"hostname":"one-two-three-four.trycloudflare.com"}`); err != nil || host != "one-two-three-four.trycloudflare.com" {
		t.Fatalf("%q %v", host, err)
	}
	// The guest's key goes to this host, so nothing else is accepted.
	for _, reply := range []string{"", "{}", `{"hostname":""}`, `{"hostname":"example.com/x.trycloudflare.com"}`, `{"hostname":"a.trycloudflare.com.example.com"}`} {
		if host, err := parseTunnelHost(reply); err == nil {
			t.Fatalf("accepted %q from %s", host, reply)
		}
	}
}
