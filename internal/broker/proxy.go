package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	defaultColabURL = "https://colab.research.google.com"

	// Allocating a GPU can take over a minute. The admin client waits longer
	// than this, so `down` can outlast an allocation that is already running.
	colabTimeout = 150 * time.Second

	// Notebook IDs kept after a lookup. A guest retrying for scarce GPUs creates
	// a new ID each time, so the oldest ones drop off.
	maxPending = 20

	// How long a start with no known result may still turn into a runtime.
	startGrace = 10 * time.Minute

	// Marks refusals made by the broker, so the sandbox can tell them from
	// Google's own errors and print the reason.
	deniedHeader = "X-Colab-Share-Denied"
)

// colabReply holds the only parts of Google's response a guest may see.
// Response headers stay here because they can carry cookies.
type colabReply struct {
	status      int
	contentType string
	body        []byte
}

func (c *colabReply) decode(v any) error {
	// Colab prefixes JSON with this line to stop other sites from loading it.
	return json.Unmarshal(bytes.TrimPrefix(c.body, []byte(")]}'\n")), v)
}

func (c *colabReply) send(w http.ResponseWriter) {
	if c.contentType != "" {
		w.Header().Set("Content-Type", c.contentType)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(c.status)
	_, _ = w.Write(c.body)
}

func deny(w http.ResponseWriter, status int, reason string) {
	w.Header().Set(deniedHeader, "1")
	writeError(w, status, "access_denied", reason)
}

func colabFailed(w http.ResponseWriter, reason string) {
	writeError(w, http.StatusBadGateway, "upstream_error", reason)
}

// colab makes one account-level call with the host's token. Everything sent to
// Google is built here. Nothing is copied from the guest except checked values.
func (s *Server) colab(ctx context.Context, method, path string, query url.Values, xsrf string) (*colabReply, error) {
	token, err := s.accessToken(ctx)
	if err != nil {
		return nil, err
	}
	if query == nil {
		query = url.Values{}
	}
	query.Set("authuser", "0")
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader("{}")
	}
	req, err := http.NewRequestWithContext(ctx, method, s.cfg.ColabURL+path+"?"+query.Encode(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "colab-share")
	req.Header.Set("X-Colab-Client-Agent", "colab-cli")
	if xsrf != "" {
		req.Header.Set("X-Goog-Colab-Token", xsrf)
	}
	resp, err := s.colabClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach Colab: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("could not read Colab's response: %w", err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("Colab redirected the request (HTTP %d)", resp.StatusCode)
	}
	return &colabReply{resp.StatusCode, resp.Header.Get("Content-Type"), raw}, nil
}

// guest checks the share secret and the host's controls before a Colab call.
func (s *Server) guest(next func(context.Context, http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !constantTimeEqual(extractBearer(r.Header.Get("Authorization")), s.cfg.BrokerSecret) {
			deny(w, http.StatusUnauthorized, "invalid share secret")
			return
		}
		reply := &heldReply{header: w.Header()}
		s.guestCall(reply, r, next)
		reply.sendTo(w)
	}
}

func (s *Server) guestCall(w http.ResponseWriter, r *http.Request, next func(context.Context, http.ResponseWriter, *http.Request)) {
	// Stopping the share takes the write lock, so it sees the result of every
	// allocation that got past this check.
	s.inflight.RLock()
	defer s.inflight.RUnlock()
	if reason := s.admit(); reason != "" {
		deny(w, http.StatusForbidden, reason)
		return
	}
	if notice := s.notice(); notice != "" {
		w.Header().Set(noticeHeader, notice)
	}
	// Google may finish an allocation after the guest disconnects. Keep
	// reading, or the share loses track of a runtime that costs money.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), colabTimeout)
	defer cancel()
	next(ctx, w, r)
}

// heldReply keeps a response in memory until inflight is released. Otherwise a
// guest who stops reading could hold the lock and keep the share from stopping.
type heldReply struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (h *heldReply) Header() http.Header         { return h.header }
func (h *heldReply) WriteHeader(status int)      { h.status = status }
func (h *heldReply) Write(b []byte) (int, error) { return h.body.Write(b) }

func (h *heldReply) sendTo(w http.ResponseWriter) {
	w.WriteHeader(h.status)
	_, _ = w.Write(h.body.Bytes())
}

func (s *Server) admit() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn().UTC()
	if s.Paused {
		return "share is paused by host"
	}
	if s.expired(now) {
		return "share TTL has expired"
	}
	s.requestCount++
	s.lastRequestAt = &now
	return ""
}

func (s *Server) handleUsage(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	if s.limited() {
		// Skip a fresh reading while a runtime is starting. It can take minutes.
		if s.allocating.TryLock() {
			err := s.readMeter(ctx)
			s.allocating.Unlock()
			if err != nil {
				colabFailed(w, err.Error())
				return
			}
		}
		writeJSON(w, http.StatusOK, s.usage())
		return
	}
	reply, err := s.colab(ctx, http.MethodGet, "/tun/m/ccu-info", nil, "")
	if err != nil {
		colabFailed(w, err.Error())
		return
	}
	reply.send(w)
}

// handleAssignments hides runtimes this share did not start. Each listed entry
// includes a token that can run code on that runtime.
func (s *Server) handleAssignments(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	reply, err := s.colab(ctx, http.MethodGet, "/tun/m/assignments", nil, "")
	if err != nil {
		colabFailed(w, err.Error())
		return
	}
	if reply.status != http.StatusOK {
		reply.send(w)
		return
	}
	var list struct {
		Assignments []json.RawMessage `json:"assignments"`
	}
	if err := reply.decode(&list); err != nil {
		colabFailed(w, "Colab returned an unreadable runtime list")
		return
	}
	visible := make([]json.RawMessage, 0, len(list.Assignments))
	for _, raw := range list.Assignments {
		var item assignment
		if json.Unmarshal(raw, &item) == nil && s.owns(item.Endpoint) {
			visible = append(visible, raw)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"assignments": visible})
}

type assignment struct {
	Endpoint string `json:"endpoint"`
}

// handleAssign starts a runtime in Colab's two steps. GET looks up a notebook ID
// and returns either a one-time token or the runtime already using that ID.
// POST spends the token.
//
// The broker must see an ID unassigned before it sends a POST, and accepts a
// runtime only for an ID it sent one for. Otherwise a guest who learned the ID of
// the host's notebook could claim its runtime.
func (s *Server) handleAssign(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	query := url.Values{}
	for _, key := range []string{"nbh", "variant", "accelerator", "shape"} {
		if v := r.URL.Query().Get(key); v != "" {
			query.Set(key, v)
		}
	}
	notebook := query.Get("nbh")
	if notebook == "" || len(notebook) > 64 {
		deny(w, http.StatusBadRequest, "missing or invalid notebook ID")
		return
	}
	post := r.Method == http.MethodPost
	if post {
		if reason := s.refuseStart(notebook); reason != "" {
			deny(w, http.StatusForbidden, reason)
			return
		}
		// Read the meter on both sides of the start, so the rise in the
		// account's rate is the cost of this runtime.
		s.allocating.Lock()
		defer s.allocating.Unlock()
		if err := s.readMeter(ctx); err != nil && s.limited() {
			colabFailed(w, "could not check the share's compute units: "+err.Error())
			return
		}
		s.mu.Lock()
		usedUp := s.usedUp()
		s.mu.Unlock()
		if usedUp {
			deny(w, http.StatusForbidden, "this share has used all its compute units")
			return
		}
		// Save this first, so the runtime can be found even if Colab's answer is
		// lost or the broker restarts.
		err := s.changePolicy(func(p *accessPolicy) {
			p.Pending = without(p.Pending, notebook)
			p.Started = withoutKey(p.Started, notebook)
			p.Started[notebook] = s.nowFn().UTC()
		})
		if err != nil {
			deny(w, http.StatusInternalServerError, "the broker could not record this request")
			return
		}
	}

	reply, err := s.colab(ctx, r.Method, "/tun/m/assign", query, r.Header.Get("X-Goog-Colab-Token"))
	if err != nil {
		// The notebook stays in Started because Google may still start it.
		colabFailed(w, err.Error())
		return
	}
	var got assignment
	if reply.status == http.StatusOK {
		if err := reply.decode(&got); err != nil {
			colabFailed(w, "Colab returned an unreadable runtime")
			return
		}
	}

	switch {
	case got.Endpoint != "":
		if !s.owns(got.Endpoint) && !s.hasStarted(notebook) {
			deny(w, http.StatusForbidden, "that runtime was not started by this share")
			return
		}
		s.own(got.Endpoint, notebook)
		if post {
			// A failed reading is retried by Enforce and charged from here.
			s.record(func(p *accessPolicy) { p.charge(s.nowFn().UTC(), p.Rate, p.Balance) })
			if err := s.readMeter(ctx); err != nil {
				log.Printf("could not read the new runtime's cost: %v", err)
			}
			s.recheck()
		}
	case !post && reply.status == http.StatusOK:
		err := s.changePolicy(func(p *accessPolicy) {
			p.Pending = append(without(p.Pending, notebook), notebook)
			if extra := len(p.Pending) - maxPending; extra > 0 {
				p.Pending = p.Pending[extra:]
			}
		})
		if err != nil {
			deny(w, http.StatusInternalServerError, "the broker could not record this request")
			return
		}
	case post && reply.status >= 400 && reply.status < 500:
		// A clear refusal, such as no quota. Nothing was started.
		s.record(func(p *accessPolicy) { p.Started = withoutKey(p.Started, notebook) })
	}
	reply.send(w)
}

func (s *Server) handleUnassign(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	endpoint := r.PathValue("endpoint")
	if !s.owns(endpoint) {
		deny(w, http.StatusForbidden, "that runtime was not started by this share")
		return
	}
	reply, err := s.colab(ctx, r.Method, unassignPath(endpoint), nil, r.Header.Get("X-Goog-Colab-Token"))
	if err != nil {
		colabFailed(w, err.Error())
		return
	}
	if r.Method == http.MethodPost && reply.status == http.StatusOK {
		s.disown(endpoint)
		s.recheck()
	}
	reply.send(w)
}

func unassignPath(endpoint string) string { return "/tun/m/unassign/" + url.PathEscape(endpoint) }

// ReleaseResult reports what `down` stopped and what the host must check.
type ReleaseResult struct {
	Stopped []string `json:"stopped"`
	Failed  []string `json:"failed"`
}

// handleAdminRelease blocks the guest, waits for running calls, then stops every
// runtime the share started.
func (s *Server) handleAdminRelease(w http.ResponseWriter, r *http.Request) {
	if err := s.changePolicy(func(p *accessPolicy) { p.Paused = true }); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "cannot persist access policy")
		return
	}
	s.inflight.Lock()
	defer s.inflight.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), colabTimeout)
	defer cancel()
	writeJSON(w, http.StatusOK, s.releaseRuntimes(ctx))
}

// resolveStarted finds out what happened to starts that got no clear answer. The
// caller holds allocating, or inflight for writing.
func (s *Server) resolveStarted(ctx context.Context) error {
	s.mu.Lock()
	started := maps.Clone(s.Started)
	s.mu.Unlock()
	var errs []error
	for notebook, since := range started {
		var got assignment
		if err := s.colabJSON(ctx, http.MethodGet, "/tun/m/assign", url.Values{"nbh": {notebook}}, "", &got); err != nil {
			errs = append(errs, err)
		} else if got.Endpoint != "" {
			s.own(got.Endpoint, notebook)
		} else if s.nowFn().Sub(since) > startGrace {
			s.record(func(p *accessPolicy) { p.Started = withoutKey(p.Started, notebook) })
		}
	}
	return errors.Join(errs...)
}

// releaseRuntimes needs inflight held for writing.
func (s *Server) releaseRuntimes(ctx context.Context) ReleaseResult {
	result := ReleaseResult{Stopped: []string{}, Failed: []string{}}
	fail := func(what string, err error) {
		result.Failed = append(result.Failed, fmt.Sprintf("%s: %v", what, err))
	}

	if err := s.resolveStarted(ctx); err != nil {
		fail("unfinished request", err)
	}

	s.mu.Lock()
	owned := slices.Clone(s.Runtimes)
	s.mu.Unlock()
	if len(owned) == 0 {
		return result
	}
	// Colab ends idle runtimes by itself, so only stop those still listed.
	var list struct {
		Assignments []assignment `json:"assignments"`
	}
	if err := s.colabJSON(ctx, http.MethodGet, "/tun/m/assignments", nil, "", &list); err != nil {
		fail(strings.Join(owned, ", "), err)
		return result
	}
	for _, endpoint := range owned {
		if !slices.Contains(list.Assignments, assignment{endpoint}) {
			continue
		}
		var confirm struct {
			Token string `json:"token"`
		}
		err := s.colabJSON(ctx, http.MethodGet, unassignPath(endpoint), nil, "", &confirm)
		if err == nil {
			err = s.colabJSON(ctx, http.MethodPost, unassignPath(endpoint), nil, confirm.Token, nil)
		}
		if err != nil {
			fail(endpoint, err)
			continue
		}
		s.disown(endpoint)
		result.Stopped = append(result.Stopped, endpoint)
	}
	if len(result.Failed) == 0 {
		// Nothing is left to pay for, even if the next reading fails.
		s.record(func(p *accessPolicy) {
			p.charge(s.nowFn().UTC(), p.Rate, p.Balance)
			p.Rate, p.ShareRunning, p.UnpricedSince = 0, nil, time.Time{}
		})
	}
	return result
}

func (s *Server) colabJSON(ctx context.Context, method, path string, query url.Values, xsrf string, out any) error {
	reply, err := s.colab(ctx, method, path, query, xsrf)
	if err != nil {
		return err
	}
	if reply.status != http.StatusOK {
		return fmt.Errorf("Colab returned HTTP %d", reply.status)
	}
	if out == nil {
		return nil
	}
	return reply.decode(out)
}

func (s *Server) owns(endpoint string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return endpoint != "" && slices.Contains(s.Runtimes, endpoint)
}

func (s *Server) limited() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Limit > 0
}

func (s *Server) hasStarted(notebook string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.Started[notebook]
	return ok
}

// refuseStart returns why a notebook may not be sent to Colab, or nothing.
func (s *Server) refuseStart(notebook string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, again := s.Started[notebook]; again {
		return ""
	}
	if !slices.Contains(s.Pending, notebook) {
		return "this share has not looked up that notebook"
	}
	if len(s.Started) >= maxPending {
		return "too many starts have no answer from Colab yet, try again later"
	}
	return ""
}

// record notes something that already happened at Colab. Unlike changePolicy, it
// keeps the change when saving fails, so the broker can still stop the runtime.
func (s *Server) record(change func(*accessPolicy)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(&s.accessPolicy)
	if err := s.savePolicy(s.accessPolicy); err != nil {
		log.Printf("could not save runtime records: %v", err)
	}
}

func (s *Server) own(endpoint, notebook string) {
	s.record(func(p *accessPolicy) {
		if !slices.Contains(p.Runtimes, endpoint) && p.UnpricedSince.IsZero() {
			p.UnpricedSince = s.nowFn().UTC()
		}
		p.Runtimes = append(without(p.Runtimes, endpoint), endpoint)
		p.Started = withoutKey(p.Started, notebook)
	})
}

func (s *Server) disown(endpoint string) {
	s.record(func(p *accessPolicy) { p.Runtimes = without(p.Runtimes, endpoint) })
}

// without and withoutKey return copies, so a failed save never alters the live
// policy.
func without(list []string, item string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(v string) bool { return v == item })
}

func withoutKey(started map[string]time.Time, notebook string) map[string]time.Time {
	next := maps.Clone(started)
	if next == nil {
		next = map[string]time.Time{}
	}
	delete(next, notebook)
	return next
}
