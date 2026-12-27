package container

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Microck/colab-share/internal/broker"
)

// BrokerClient talks to a share's loopback-only broker admin listener.
type BrokerClient struct {
	BaseURL string
	Secret  string
	HTTP    *http.Client
}

func NewBrokerClient(adminPort int, adminSecret string) *BrokerClient {
	return &BrokerClient{
		BaseURL: fmt.Sprintf("http://127.0.0.1:%d", adminPort),
		Secret:  adminSecret,
		HTTP:    &http.Client{Timeout: 5 * time.Second},
	}
}

func (c *BrokerClient) Status(ctx context.Context) (*broker.Status, error) {
	return c.do(ctx, http.MethodGet, "/status", nil)
}

func (c *BrokerClient) Pause(ctx context.Context) (*broker.Status, error) {
	return c.do(ctx, http.MethodPost, "/pause", nil)
}

func (c *BrokerClient) Resume(ctx context.Context) (*broker.Status, error) {
	return c.do(ctx, http.MethodPost, "/resume", nil)
}

func (c *BrokerClient) SetTTL(ctx context.Context, ttlSeconds int64) (*broker.Status, error) {
	body, _ := json.Marshal(map[string]int64{"ttl_seconds": ttlSeconds})
	return c.do(ctx, http.MethodPost, "/ttl", body)
}

func (c *BrokerClient) WaitReady(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if _, err := c.Status(ctx); err == nil {
			return nil
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("broker admin endpoint did not become ready: %w", lastErr)
}

func (c *BrokerClient) do(ctx context.Context, method, path string, body []byte) (*broker.Status, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("broker admin %s %s returned HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var st broker.Status
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse broker status: %w", err)
	}
	return &st, nil
}
