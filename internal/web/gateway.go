// Package web serves the browser terminal for a share and carries its SSH
// connections. The gateway holds no keys. It passes bytes to the sandbox's SSH
// server, which checks the guest's key as it does for any other client.
package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	// SSHPath carries SSH inside a WebSocket.
	SSHPath = "/ssh"

	maxConnections = 32
	statusInterval = 5 * time.Second
)

// Gateway configures the web server for one share.
type Gateway struct {
	Name      string // share name, so the host can tell its own link is up
	SSHAddr   string
	StatusURL string // the broker's page status
	StaticDir string

	mu     sync.Mutex
	status pageStatus
	slots  chan struct{}
}

// pageStatus mirrors broker.PageStatus. The images are built separately.
type pageStatus struct {
	Name      string     `json:"name"`
	Closed    bool       `json:"closed"`
	Paused    bool       `json:"paused"`
	ClosesAt  *time.Time `json:"closes_at,omitempty"`
	UnitsLeft *float64   `json:"units_left,omitempty"`
}

// Run keeps the share's status current until ctx ends.
func (g *Gateway) Run(ctx context.Context) {
	for {
		if err := g.refresh(ctx); err != nil && ctx.Err() == nil {
			log.Printf("could not read the share's status: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(statusInterval):
		}
	}
}

func (g *Gateway) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, statusInterval)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.StatusURL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("broker returned HTTP %d", resp.StatusCode)
	}
	var next pageStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&next); err != nil {
		return err
	}
	next.Name = g.Name
	g.mu.Lock()
	g.status = next
	g.mu.Unlock()
	return nil
}

// current checks the deadline itself, so a broker that stops answering can't
// keep the link open. Until the first answer the link stays closed.
func (g *Gateway) current() pageStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.status
	if st.Name == "" || st.ClosesAt != nil && !time.Now().Before(*st.ClosesAt) {
		st.Closed = true
	}
	st.Name = g.Name
	return st
}

// Handler serves the page, its status and the SSH connections.
func (g *Gateway) Handler() http.Handler {
	g.slots = make(chan struct{}, maxConnections)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(g.current())
	})
	mux.HandleFunc("GET "+SSHPath, g.handleSSH)
	mux.HandleFunc("GET /", g.handleStatic)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// The guest's key is in this page's memory, so nothing outside the
		// gateway may run in it, frame it or receive data from it.
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Robots-Tag", "noindex")
		mux.ServeHTTP(w, r)
	})
}

func (g *Gateway) handleStatic(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	// The client is stored compressed. Unpacked, it is about four times larger.
	if r.URL.Path == "/client.wasm" {
		w.Header().Set("Content-Type", "application/wasm")
		w.Header().Set("Content-Encoding", "gzip")
		r.URL.Path += ".gz"
	}
	http.FileServerFS(os.DirFS(g.StaticDir)).ServeHTTP(w, r)
}

func (g *Gateway) handleSSH(w http.ResponseWriter, r *http.Request) {
	if g.current().Closed {
		http.Error(w, "this share has closed", http.StatusGone)
		return
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}
	backend, err := net.DialTimeout("tcp", g.SSHAddr, 5*time.Second)
	if err != nil {
		log.Printf("could not reach the sandbox: %v", err)
		http.Error(w, "the sandbox is not running", http.StatusBadGateway)
		return
	}
	defer backend.Close()
	// Accept rejects other sites' pages by comparing Origin with Host.
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	conn := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	defer conn.Close()

	done := make(chan struct{}, 2)
	pipe := func(dst io.Writer, src io.Reader) {
		_, _ = io.Copy(dst, src)
		done <- struct{}{}
	}
	go pipe(backend, conn)
	go pipe(conn, backend)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			if g.current().Closed {
				return
			}
		}
	}
}

// Dial opens an SSH byte stream to a share's link.
func Dial(ctx context.Context, host string) (net.Conn, error) {
	scheme := "wss://"
	if strings.HasPrefix(host, "127.0.0.1:") {
		scheme = "ws://" // local tests have no certificate
	}
	ws, resp, err := websocket.Dial(ctx, scheme+host+SSHPath, nil)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusGone {
			return nil, fmt.Errorf("this share has closed")
		}
		return nil, err
	}
	return websocket.NetConn(context.WithoutCancel(ctx), ws, websocket.MessageBinary), nil
}
