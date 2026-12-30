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
	return c.status(ctx, http.MethodGet, "/status", nil)
}

func (c *BrokerClient) Pause(ctx context.Context) (*broker.Status, error) {
	return c.status(ctx, http.MethodPost, "/pause", nil)
}

func (c *BrokerClient) Resume(ctx context.Context) (*broker.Status, error) {
	return c.status(ctx, http.MethodPost, "/resume", nil)
}

func (c *BrokerClient) SetTTL(ctx context.Context, ttlSeconds int64) (*broker.Status, error) {
	body, _ := json.Marshal(map[string]int64{"ttl_seconds": ttlSeconds})
	return c.status(ctx, http.MethodPost, "/ttl", body)
}

// SetLimit changes the share's compute units. Zero removes the limit.
func (c *BrokerClient) SetLimit(ctx context.Context, units float64) (*broker.Status, error) {
	body, _ := json.Marshal(map[string]float64{"units": units})
	return c.status(ctx, http.MethodPost, "/limit", body)
}

// Release blocks the guest and stops the share's Colab runtimes. It can wait for
// one allocation to finish and then up to the broker's own limit to stop them.
func (c *BrokerClient) Release(ctx context.Context) (*broker.ReleaseResult, error) {
	slow := *c
	slow.HTTP = &http.Client{Timeout: 6 * time.Minute}
	var result broker.ReleaseResult
	if err := slow.do(ctx, http.MethodPost, "/release", nil, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func (c *BrokerClient) status(ctx context.Context, method, path string, body []byte) (*broker.Status, error) {
	var st broker.Status
	if err := c.do(ctx, method, path, body, &st); err != nil {
		return nil, err
	}
	return &st, nil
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

func (c *BrokerClient) do(ctx context.Context, method, path string, body []byte, out any) error {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("broker admin %s %s returned HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("parse broker response: %w", err)
	}
	return nil
}
