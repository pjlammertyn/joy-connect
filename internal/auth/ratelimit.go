// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
)

const (
	defaultLimiterMaxKeys = 10000
	defaultLimiterIdleTTL = 15 * time.Minute
)

const (
	RateScopeLoginIP   = "login_ip"
	RateScopeLoginUser = "login_user"
	RateScopePrincipal = "principal"
	RateScopeExport    = "export"
)

type rateEntry struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

type scopeRule struct {
	perMin int
	burst  int
}

// Limiter provides token-bucket rate limiting backed by golang.org/x/time/rate with injectable clock.
type Limiter struct {
	clk     clock.Clock
	maxKeys int
	idleTTL time.Duration
	rules   map[string]scopeRule

	mu      sync.Mutex
	buckets map[string]map[string]*rateEntry
	calls   uint64
}

// NewLimiter creates a rate Limiter from API rate-limit configuration.
func NewLimiter(cfg config.RateLimitConfig, clk clock.Clock) *Limiter {
	if clk == nil {
		clk = clock.Real()
	}
	principalPerMin := cfg.PerPrincipalPerMin
	if principalPerMin <= 0 {
		principalPerMin = 600
	}
	principalBurst := cfg.Burst
	if principalBurst <= 0 {
		principalBurst = 100
	}
	loginIP := cfg.LoginPerIPPerMin
	if loginIP <= 0 {
		loginIP = 5
	}
	loginUser := cfg.LoginPerUserPerMin
	if loginUser <= 0 {
		loginUser = 10
	}
	exportPerMin := principalPerMin / 10
	if exportPerMin < 10 {
		exportPerMin = 10
	}

	return &Limiter{
		clk:     clk,
		maxKeys: defaultLimiterMaxKeys,
		idleTTL: defaultLimiterIdleTTL,
		rules: map[string]scopeRule{
			RateScopeLoginIP:   {perMin: loginIP, burst: loginIP},
			RateScopeLoginUser: {perMin: loginUser, burst: loginUser},
			RateScopePrincipal: {perMin: principalPerMin, burst: principalBurst},
			RateScopeExport:    {perMin: exportPerMin, burst: minInt(principalBurst, exportPerMin)},
		},
		buckets: make(map[string]map[string]*rateEntry, 4),
	}
}

// Allow consumes 1 token for (scope, key) at the current clock time.
// If rejected, retryAfter reports how long the caller must wait.
func (l *Limiter) Allow(scope, key string) (bool, time.Duration) {
	if l == nil || key == "" {
		return true, 0
	}
	rule, ok := l.rules[scope]
	if !ok || rule.perMin <= 0 {
		return true, 0
	}

	now := l.clk.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.calls++
	scopeMap, exists := l.buckets[scope]
	if !exists {
		scopeMap = make(map[string]*rateEntry)
		l.buckets[scope] = scopeMap
	}

	// Periodically sweep idle buckets so memory stays bounded under high-cardinality traffic.
	if l.calls%256 == 0 || len(scopeMap) >= l.maxKeys {
		l.evictLocked(scopeMap, now)
	}

	entry, ok := scopeMap[key]
	if !ok {
		limit := rate.Limit(float64(rule.perMin) / 60.0)
		entry = &rateEntry{
			lim: rate.NewLimiter(limit, rule.burst),
		}
		scopeMap[key] = entry
	}
	entry.lastSeen = now

	res := entry.lim.ReserveN(now, 1)
	if !res.OK() {
		return false, time.Second
	}
	delay := res.DelayFrom(now)
	if delay > 0 {
		res.CancelAt(now)
		if delay < time.Second {
			delay = time.Second
		}
		return false, delay
	}
	return true, 0
}

// AllowLoginIP enforces per-IP login rate limit (default 5/min).
func (l *Limiter) AllowLoginIP(ip string) (bool, time.Duration) {
	return l.Allow(RateScopeLoginIP, ip)
}

// AllowLoginUser enforces global per-username login rate limit across IPs (default 10/min).
func (l *Limiter) AllowLoginUser(username string) (bool, time.Duration) {
	return l.Allow(RateScopeLoginUser, username)
}

// AllowPrincipal enforces per-principal API rate limit (default 600/min, burst 100).
func (l *Limiter) AllowPrincipal(principalID string) (bool, time.Duration) {
	return l.Allow(RateScopePrincipal, principalID)
}

func (l *Limiter) evictLocked(scopeMap map[string]*rateEntry, now time.Time) {
	cutoff := now.Add(-l.idleTTL)
	for k, e := range scopeMap {
		if e.lastSeen.Before(cutoff) {
			delete(scopeMap, k)
		}
	}
	if len(scopeMap) < l.maxKeys {
		return
	}
	// If still at capacity after TTL sweep, evict the oldest entry.
	var oldestKey string
	var oldestTime time.Time
	for k, e := range scopeMap {
		if oldestKey == "" || e.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.lastSeen
		}
	}
	if oldestKey != "" {
		delete(scopeMap, oldestKey)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
