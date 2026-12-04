package auth

import (
	"context"
	"fmt"
	"maps"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/MoeForge/moego/json"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const CredentialConcurrencyField = "concurrency"

// CredentialConcurrencyLimit reads the per-record cap. Missing and zero are unlimited.
func (a *Auth) CredentialConcurrencyLimit() (int, error) {
	if a == nil {
		return 0, nil
	}
	v := a.Metadata[CredentialConcurrencyField]
	if v == nil {
		return 0, nil
	}
	const maximum = 1_000_000
	switch n := v.(type) {
	case int:
		if n >= 0 && n <= maximum {
			return n, nil
		}
	case int64:
		if n >= 0 && n <= maximum {
			return int(n), nil
		}
	case float64:
		if n >= 0 && n <= maximum && n == math.Trunc(n) {
			return int(n), nil
		}
	case json.Number:
		if value, err := strconv.ParseUint(string(n), 10, 32); err == nil && value <= maximum {
			return int(value), nil
		}
	}
	return 0, fmt.Errorf("concurrency must be an integer between 0 and %d", maximum)
}

// CredentialConcurrencySnapshot counts admitted standalone executions by credential ID.
// A nil map means this manager has no local admission authority.
func (m *Manager) CredentialConcurrencySnapshot() map[string]int {
	if m == nil || m.inFlightTracker == nil || m.HomeEnabled() {
		return nil
	}
	t := m.inFlightTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	return maps.Clone(t.byCredential)
}

func requestInFlightScope(ctx context.Context) *inFlightScope {
	if ctx == nil {
		return nil
	}
	scope, _ := ctx.Value(inFlightScopeContextKey{}).(*inFlightScope)
	return scope
}

// tryCredentialSlot claims one slot before the selected executor can run. The returned
// channel is closed on the next release; capturing it under the lock avoids lost wakeups.
func (m *Manager) tryCredentialSlot(s *inFlightScope, auth *Auth) (<-chan struct{}, error) {
	if s == nil {
		return nil, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if current := m.auths[auth.ID]; current != nil {
		auth = current
	}
	limit, err := auth.CredentialConcurrencyLimit()
	if err != nil {
		return nil, err
	}
	t := s.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	if limit > 0 && t.byCredential[auth.ID] >= limit {
		if t.slotChanged == nil {
			t.slotChanged = make(chan struct{})
			t.saturated = make(map[string]struct{})
		}
		t.saturated[auth.ID] = struct{}{}
		return t.slotChanged, nil
	}
	t.byCredential[auth.ID]++
	s.credential = auth.ID
	return nil, nil
}

func (s *inFlightScope) releaseCredential() {
	if s == nil {
		return
	}
	s.tracker.mu.Lock()
	defer s.tracker.mu.Unlock()
	s.releaseCredentialLocked()
}

func (s *inFlightScope) releaseCredentialLocked() {
	id := s.credential
	if id == "" {
		return
	}
	t := s.tracker
	s.credential = ""
	t.byCredential[id]--
	if t.byCredential[id] == 0 {
		delete(t.byCredential, id)
	}
	if _, contended := t.saturated[id]; contended {
		close(t.slotChanged)
		t.slotChanged = nil
		t.saturated = nil
	}
}

func (t *inFlightTracker) enterCredentialQueue(id string, capacity int) (func(), bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.waiting[id] >= capacity {
		return nil, false
	}
	t.waiting[id]++
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.waiting[id]--
		if t.waiting[id] == 0 {
			delete(t.waiting, id)
		}
	}, true
}

func localCredentialBusy() error {
	return wrapRequestStopError(&Error{Code: "credential_concurrency_exceeded", Message: "credential concurrency limit exceeded", HTTPStatus: http.StatusTooManyRequests})
}

// pickExecutionAuth uses the configured selector for every candidate, including
// pinned sessions. Capacity exclusions last only for one pass, never a retry round.
func (m *Manager) pickExecutionAuth(ctx context.Context, providers []string, model string, opts cliproxyexecutor.Options, tried map[string]struct{}) (*Auth, ProviderExecutor, string, error) {
	scope := requestInFlightScope(ctx)
	if scope == nil || m.HomeEnabled() {
		return m.pickNextMixedWithLazyDiscovery(ctx, providers, model, opts, tried)
	}
	scope.releaseCredential()
	pinned := pinnedAuthIDFromMetadata(opts.Metadata) != "" || committedAntigravityCredentialID(ctx) != ""
	var deadline, recheck <-chan time.Time
	for {
		excluded := tried
		var firstBusy string
		var changed <-chan struct{}
		for {
			auth, executor, provider, err := m.pickNextMixedWithLazyDiscovery(ctx, providers, model, opts, excluded)
			if err != nil {
				if firstBusy != "" && (isAuthNotFoundError(err) || isAuthUnavailableError(err)) {
					break
				}
				return nil, nil, "", err
			}
			if firstBusy != "" {
				if _, repeated := excluded[auth.ID]; repeated {
					break
				}
			}
			notify, err := m.tryCredentialSlot(scope, auth)
			if err != nil {
				return nil, nil, "", err
			}
			if notify == nil {
				return auth, executor, provider, nil
			}
			if firstBusy == "" {
				firstBusy, changed = auth.ID, notify
				excluded = maps.Clone(tried)
				if excluded == nil {
					excluded = make(map[string]struct{})
				}
			}
			excluded[auth.ID] = struct{}{}
			if pinned {
				break
			}
		}
		if deadline == nil {
			// Match Sub2API's fallback and pinned account wait budgets.
			maxWaiting, maxWait := 100, 30*time.Second
			if pinned {
				maxWaiting, maxWait = 3, 120*time.Second
			}
			leave, ok := scope.tracker.enterCredentialQueue(firstBusy, maxWaiting)
			if !ok {
				return nil, nil, "", localCredentialBusy()
			}
			defer leave()
			timer := time.NewTimer(maxWait)
			defer timer.Stop()
			deadline = timer.C
			// Also notice management changes to caps or eligible credentials.
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			recheck = ticker.C
		}
		select {
		case <-ctx.Done():
			return nil, nil, "", ctx.Err()
		case <-deadline:
			return nil, nil, "", localCredentialBusy()
		case <-changed:
		case <-recheck:
		}
	}
}
