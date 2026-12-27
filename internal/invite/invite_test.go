package invite

import (
	"context"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Microck/colab-share/internal/sshkeys"
	"github.com/Microck/colab-share/internal/state"
)

func TestInviteRoundTripAndKeyReconstruction(t *testing.T) {
	hostKP, err := sshkeys.GenerateEd25519("host")
	if err != nil {
		t.Fatalf("GenerateEd25519 host: %v", err)
	}
	guestKP, err := sshkeys.GenerateEd25519("colab-share-demo")
	if err != nil {
		t.Fatalf("GenerateEd25519 guest: %v", err)
	}

	sh := &state.Share{
		Name:             "demo",
		HostPublicKey:    hostKP.PublicKey,
		EphemeralKeySeed: hex.EncodeToString(guestKP.Seed),
		Endpoints: []state.Endpoint{
			{Kind: "tailscale", Host: "host.tailnet.ts.net", Port: 2222},
			{Kind: "ssh-public", Host: "198.51.100.10", Port: 2222},
		},
	}

	payload, err := FromShare(sh, true)
	if err != nil {
		t.Fatalf("FromShare: %v", err)
	}
	token, err := Encode(payload)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !IsToken(token) {
		t.Fatalf("expected cs1_ prefix, got %q", token)
	}
	if strings.ContainsAny(token, " \n\r") {
		t.Fatalf("invite token must be single-line, got %q", token)
	}

	decoded, err := Decode(token)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if decoded.Name != "demo" || len(decoded.Endpoints) != 2 || decoded.HostKey != hostKP.PublicKey {
		t.Fatalf("decoded mismatch: %+v", decoded)
	}

	rebuilt, err := decoded.ReconstructPrivateKey()
	if err != nil {
		t.Fatalf("ReconstructPrivateKey: %v", err)
	}
	if rebuilt.Fingerprint != guestKP.Fingerprint {
		t.Fatalf("rebuilt key fingerprint mismatch: got %q want %q", rebuilt.Fingerprint, guestKP.Fingerprint)
	}
}

func TestProbeEndpointsRealTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed: %v", err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	results := ProbeEndpoints(context.Background(), []state.Endpoint{
		{Kind: "tailscale", Host: "127.0.0.1", Port: closedPort},
		{Kind: "ssh-lan", Host: "127.0.0.1", Port: openPort},
	}, "auto", time.Second)

	if len(results) != 2 {
		t.Fatalf("expected 2 probe results, got %d", len(results))
	}
	if !results[0].Reachable || results[0].Endpoint.Port != openPort {
		t.Fatalf("expected open port %d first, got %+v", openPort, results[0])
	}
	if results[1].Reachable {
		t.Fatalf("expected closed port unreachable, got %+v", results[1])
	}
}

func TestRejectInvalidInviteBeforeConnecting(t *testing.T) {
	key, err := sshkeys.GenerateEd25519("host")
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Payload){
		func(p *Payload) { p.User = "root" },
		func(p *Payload) { p.Endpoints[0].Host = "not a host" },
		func(p *Payload) { p.Endpoints[0].Port = 65536 },
		func(p *Payload) { p.Endpoints[0].Kind = "unknown" },
		func(p *Payload) { p.HostKey = "" },
		func(p *Payload) { p.HostKey += "\n" + key.PublicKey },
	} {
		p := Payload{Name: "demo", User: "colab", HostKey: key.PublicKey, Endpoints: []state.Endpoint{{Kind: "ssh-lan", Host: "localhost", Port: 2222}}}
		change(&p)
		token, err := Encode(&p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(token); err == nil {
			t.Errorf("accepted invalid payload: %+v", p)
		}
	}
}
