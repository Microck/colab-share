package web

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestGatewayFollowsTheShare(t *testing.T) {
	// A backend that echoes bytes, in place of the sandbox's SSH server.
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			conn, err := backend.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	var status atomic.Value
	status.Store(pageStatus{})
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(status.Load())
	}))
	defer broker.Close()

	g := &Gateway{Name: "alex", SSHAddr: backend.Addr().String(), StatusURL: broker.URL, StaticDir: "static"}
	srv := httptest.NewServer(g.Handler())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	if _, err := Dial(t.Context(), host); err == nil || !strings.Contains(err.Error(), "has closed") {
		t.Fatalf("open before the broker answered: %v", err)
	}
	if err := g.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	conn, err := Dial(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	message := []byte("SSH-2.0-test\r\n\x00\xff")
	if _, err := conn.Write(message); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(message))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != string(message) {
		t.Fatalf("got %q, %v", got, err)
	}

	// Another site's page must not reach the sandbox through a guest's browser.
	_, _, err = websocket.Dial(t.Context(), "ws://"+host+SSHPath, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"https://example.com"}}})
	if err == nil {
		t.Fatal("accepted another site")
	}

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), "app.js") || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("unexpected page: %v %s", resp.Header, page)
	}

	// Open connections end at the deadline, even if the broker has stopped.
	deadline := time.Now().Add(100 * time.Millisecond)
	status.Store(pageStatus{ClosesAt: &deadline})
	if err := g.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	broker.Close()
	ended := make(chan error, 1)
	go func() { _, err := conn.Read(got); ended <- err }()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("unexpected data")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("connection outlived the share")
	}
	if _, err := Dial(context.Background(), host); err == nil {
		t.Fatal("opened a closed share")
	}
}
