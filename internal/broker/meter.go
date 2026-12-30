package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	// How often a share with runtimes checks what Colab charges for them.
	meterInterval = time.Minute

	// After a longer gap, the drop in the account's balance caps the charge.
	// The host's machine may have slept while Colab ended the runtimes.
	longGap = 10 * time.Minute

	// Warn the guest when less than this is left, so they can save their work.
	noticeBefore = 15 * time.Minute

	// A reading that takes longer counts as failed. Starting a runtime waits for
	// one, so this must leave time for the start itself.
	meterTimeout = 20 * time.Second

	// How long a limited share may run a runtime that has never been priced.
	unpricedLimit = 5 * time.Minute

	// Colab may take this long to include a new runtime in the account's rate.
	rateDelay = 3 * time.Minute

	noticeHeader = "X-Colab-Share-Notice"
)

// spending works out what one share costs. Colab reports a single hourly rate for
// the whole account, so the meter remembers which runtimes were on. When only the
// share's runtimes changed, the change in rate belongs to the share. When only the
// others changed, it belongs to them.
type spending struct {
	Limit   float64 `json:"limit"` // compute units, 0 for no limit
	Used    float64 `json:"used,omitempty"`
	Rate    float64 `json:"rate,omitempty"` // units per hour for this share
	Others  float64 `json:"others,omitempty"`
	Balance float64 `json:"balance,omitempty"` // the whole account

	MeteredAt     time.Time `json:"metered_at,omitzero"`
	ShareRunning  []string  `json:"share_running,omitempty"`
	OthersRunning []string  `json:"others_running,omitempty"`
	OthersMoved   bool      `json:"others_moved,omitempty"` // who changed last
	ShareMovedAt  time.Time `json:"share_moved_at,omitzero"`

	// UnpricedSince is when the share gained a runtime whose cost hasn't shown up
	// in the account's rate yet. Until it does, a rate of zero means unknown.
	UnpricedSince time.Time `json:"unpriced_since,omitzero"`
}

// left returns the units the share may still spend.
func (m *spending) left() float64 { return math.Max(0, m.Limit-m.Used) }

func (m *spending) usedUp() bool { return m.Limit > 0 && m.Used >= m.Limit }

// charge adds the cost since the last reading. It uses the higher of the old and
// new rates because a runtime may have started or stopped at any point between.
func (m *spending) charge(now time.Time, rate, balance float64) {
	gap := now.Sub(m.MeteredAt)
	if !m.MeteredAt.IsZero() && gap > 0 {
		cost := math.Max(m.Rate, rate) * gap.Hours()
		if spent := m.Balance - balance; gap > longGap && spent >= 0 {
			cost = math.Min(cost, spent)
		}
		m.Used += cost
	}
	m.MeteredAt = now
}

// observe applies one reading of the account.
func (m *spending) observe(now time.Time, share, others []string, accountRate, balance float64) {
	slices.Sort(share)
	slices.Sort(others)
	shareMoved := !slices.Equal(share, m.ShareRunning)
	othersMoved := !slices.Equal(others, m.OthersRunning)
	if shareMoved {
		m.ShareMovedAt = now
	}
	if shareMoved != othersMoved || len(share) == 0 && othersMoved {
		m.OthersMoved = othersMoved
	}

	var rate float64
	othersRate := accountRate
	switch {
	case len(share) == 0:
		// The rate can still include a runtime the share just stopped.
		if !m.OthersMoved && !m.MeteredAt.IsZero() {
			othersRate = math.Min(m.Others, accountRate)
		}
	case len(others) == 0:
		rate, othersRate = accountRate, 0
	case othersMoved && (shareMoved || !m.UnpricedSince.IsZero()):
		// The change in rate could belong to either side. Count everything
		// against the share, so a limit stops early instead of late.
		rate, othersRate = accountRate, 0
		m.OthersMoved = false
	case m.OthersMoved:
		rate = math.Min(m.Rate, accountRate)
		othersRate = accountRate - rate
	default:
		othersRate = math.Min(m.Others, accountRate)
		rate = accountRate - othersRate
	}
	if rate == 0 && len(share) > 0 && now.Sub(m.ShareMovedAt) >= rateDelay {
		// The share's runtimes look free, so an earlier reading was misleading.
		rate, othersRate = accountRate, 0
	}
	if rate > m.Rate || len(share) == 0 || now.Sub(m.UnpricedSince) >= rateDelay {
		m.UnpricedSince = time.Time{} // the cost showed up, or the runtime is free
	}
	m.charge(now, rate, balance)
	m.Rate, m.Others, m.Balance = rate, othersRate, balance
	m.ShareRunning, m.OthersRunning = share, others
}

// readMeter asks Colab what is running and what it costs. The caller holds
// allocating, so a new runtime can't be mistaken for one of the host's.
func (s *Server) readMeter(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, meterTimeout)
	defer cancel()
	if err := s.resolveStarted(ctx); err != nil {
		return err
	}
	var list struct {
		Assignments []assignment `json:"assignments"`
	}
	if err := s.colabJSON(ctx, http.MethodGet, "/tun/m/assignments", nil, "", &list); err != nil {
		return err
	}
	var account struct {
		Balance float64 `json:"currentBalance"`
		Rate    float64 `json:"consumptionRateHourly"`
	}
	if err := s.colabJSON(ctx, http.MethodGet, "/tun/m/ccu-info", nil, "", &account); err != nil {
		return err
	}
	s.record(func(p *accessPolicy) {
		var share, others []string
		for _, item := range list.Assignments {
			// A runtime the guest just stopped can stay listed for a moment.
			if slices.Contains(p.Runtimes, item.Endpoint) || slices.Contains(p.ShareRunning, item.Endpoint) {
				share = append(share, item.Endpoint)
			} else {
				others = append(others, item.Endpoint)
			}
		}
		p.observe(s.nowFn().UTC(), share, others, account.Rate, account.Balance)
	})
	return nil
}

// Enforce meters running runtimes and stops them when the timer ends or the
// compute units run out. It returns when ctx is cancelled.
func (s *Server) Enforce(ctx context.Context) {
	for {
		wait := s.enforceOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-time.After(wait):
		}
	}
}

// recheck makes Enforce look again now, because its next deadline has changed.
func (s *Server) recheck() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// enforceOnce returns how long to wait before the next check.
func (s *Server) enforceOnce(ctx context.Context) time.Duration {
	if s.hasRuntimes() && s.allocating.TryLock() {
		err := s.readMeter(ctx)
		s.allocating.Unlock()
		if err != nil {
			log.Printf("could not read compute-unit usage: %v", err)
		}
	}
	now := s.nowFn().UTC()
	// Keep charging at the last known rate if Colab can't be reached. A long gap
	// means this machine slept, so leave it for the next reading of the balance.
	s.mu.Lock()
	missed := s.Rate > 0 && s.MeteredAt.Before(now) && now.Sub(s.MeteredAt) <= longGap
	s.mu.Unlock()
	if missed {
		s.record(func(p *accessPolicy) { p.charge(now, p.Rate, p.Balance) })
	}

	if s.over() && s.hasRuntimes() {
		// Wait for calls in progress. Later ones are refused by the same checks.
		s.inflight.Lock()
		if !s.over() { // the host gave the share more while this waited
			s.inflight.Unlock()
			return time.Second
		}
		stopCtx, cancel := context.WithTimeout(ctx, colabTimeout)
		result := s.releaseRuntimes(stopCtx)
		cancel()
		s.inflight.Unlock()
		if len(result.Stopped) > 0 {
			log.Printf("share is over, stopped %s", strings.Join(result.Stopped, ", "))
		}
		if len(result.Failed) > 0 {
			log.Printf("share is over, but could not stop %s", strings.Join(result.Failed, "; "))
		}
		return meterInterval
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	wait := meterInterval
	if left, ok := s.timeLeft(now); ok && left > 0 {
		wait = min(wait, max(left, time.Second))
	}
	return wait
}

func (s *Server) hasRuntimes() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.Runtimes)+len(s.Started)+len(s.ShareRunning) > 0
}

func (s *Server) over() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn().UTC()
	unpriced := s.Limit > 0 && !s.UnpricedSince.IsZero() && now.Sub(s.UnpricedSince) >= unpricedLimit
	return s.expired(now) || s.usedUp() || unpriced
}

// expired and timeLeft need s.mu.
func (s *Server) expired(now time.Time) bool {
	return s.ExpiresAt != nil && !now.Before(*s.ExpiresAt)
}

// timeLeft returns when the timer or the units run out, whichever is sooner.
func (s *Server) timeLeft(now time.Time) (time.Duration, bool) {
	left, ok := time.Duration(0), false
	if s.ExpiresAt != nil {
		left, ok = s.ExpiresAt.Sub(now), true
	}
	if s.Limit > 0 && s.Rate > 0 {
		hours := math.Min(s.spending.left()/s.Rate, 24*365)
		if units := time.Duration(hours * float64(time.Hour)); !ok || units < left {
			left, ok = units, true
		}
	}
	return left, ok
}

// notice warns the guest shortly before their runtimes stop.
func (s *Server) notice() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	left, ok := s.timeLeft(s.nowFn().UTC())
	if !ok || left > noticeBefore || len(s.ShareRunning) == 0 {
		return ""
	}
	return fmt.Sprintf("Your runtimes stop in about %d min. Download your results now.", int(math.Ceil(left.Minutes())))
}

// usage is what `colab usage` shows on a share with a limit. It covers the share
// alone and hides the rest of the host's account.
func (s *Server) usage() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{
		"currentBalance":        s.spending.left(),
		"consumptionRateHourly": s.Rate,
		"assignmentsCount":      len(s.ShareRunning),
	}
}

func (s *Server) handleAdminLimit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Units float64 `json:"units"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || body.Units < 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid compute-unit limit")
		return
	}
	s.updatePolicy(w, func(p *accessPolicy) { p.Limit = body.Units })
	s.recheck()
}

// PageStatus tells the web page when the share closes. It holds no secrets.
type PageStatus struct {
	Closed    bool       `json:"closed"`
	Paused    bool       `json:"paused"`
	ClosesAt  *time.Time `json:"closes_at,omitempty"`
	UnitsLeft *float64   `json:"units_left,omitempty"`
}

func (s *Server) handlePageStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	st := PageStatus{Closed: s.expired(s.nowFn().UTC()), Paused: s.Paused, ClosesAt: s.ExpiresAt}
	if s.Limit > 0 {
		left := s.spending.left()
		st.UnitsLeft = &left
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, st)
}
