package state

import (
	"os"
	"testing"
	"time"
)

func TestStoreAuthAndShareLifecycle(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	auth := &HostAuth{
		ClientID:     "cid",
		ClientSecret: "csec",
		RefreshToken: "rtok",
		TokenURI:     "https://oauth2.googleapis.com/token",
		Email:        "host@example.com",
		Source:       "oauth2",
	}
	if err := store.SaveAuth(auth); err != nil {
		t.Fatalf("SaveAuth: %v", err)
	}
	info, err := os.Stat(store.AuthPath())
	if err != nil {
		t.Fatalf("stat auth: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on auth.json, got %o", info.Mode().Perm())
	}

	loadedAuth, err := store.LoadAuth()
	if err != nil {
		t.Fatalf("LoadAuth: %v", err)
	}
	if loadedAuth.Email != "host@example.com" || loadedAuth.RefreshToken != "rtok" {
		t.Fatalf("unexpected loaded auth: %+v", loadedAuth)
	}

	sh := &Share{
		Name:             "gpu-friend",
		CreatedAt:        time.Now().UTC(),
		Transport:        TransportTailscale,
		Port:             2222,
		AdminPort:        18788,
		AdminSecret:      "adm",
		BrokerSecret:     "brk",
		Memory:           "512m",
		CPUs:             "1",
		NetworkName:      "colab-share-gpu-friend-net",
		BrokerContainer:  "colab-share-gpu-friend-broker",
		SandboxContainer: "colab-share-gpu-friend-sandbox",
		HomeVolume:       "colab-share-gpu-friend-home",
	}
	if err := store.SaveShare(sh); err != nil {
		t.Fatalf("SaveShare: %v", err)
	}

	// Single-share resolution should pick the sole share automatically.
	resolved, err := store.ResolveShare("")
	if err != nil {
		t.Fatalf("ResolveShare single: %v", err)
	}
	if resolved.Name != "gpu-friend" {
		t.Fatalf("resolved wrong share: %q", resolved.Name)
	}

	// Adding a second share makes omitted name ambiguous.
	sh2 := *sh
	sh2.Name = "second"
	if err := store.SaveShare(&sh2); err != nil {
		t.Fatalf("SaveShare second: %v", err)
	}
	if _, err := store.ResolveShare(""); err == nil {
		t.Fatal("expected error when multiple shares exist and name omitted")
	}

	if err := ValidateShareName("BAD_NAME"); err == nil {
		t.Fatal("expected error for invalid share name")
	}
}
