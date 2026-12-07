package web

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/networkshard/shardlure/internal/intel/abuseipdb"
)

const (
	maxReportEvidenceEntries = 1024
	reportEvidenceErrorTTL   = 2 * time.Second
)

type reportEvidenceEntry struct {
	candidates [2]abuseipdb.ReportCandidate
	at, used   time.Time
	err        error
}

// Reserve space once per incoming batch, not once per address. Refreshes and
// LRU eviction run under reportEvidenceMu; evidence scans never do.
func (s *Server) reserveReportEvidenceLocked(now time.Time, add int) {
	if s.reportEvidenceCache == nil {
		s.reportEvidenceCache = make(map[string]reportEvidenceEntry, add)
	}
	for key, entry := range s.reportEvidenceCache {
		if !entry.fresh(now) {
			delete(s.reportEvidenceCache, key)
		}
	}
	if excess := len(s.reportEvidenceCache) + add - maxReportEvidenceEntries; excess > 0 {
		keys := make([]string, 0, len(s.reportEvidenceCache))
		for key := range s.reportEvidenceCache {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool {
			return s.reportEvidenceCache[keys[i]].used.Before(s.reportEvidenceCache[keys[j]].used)
		})
		for _, key := range keys[:excess] {
			delete(s.reportEvidenceCache, key)
		}
	}
}

func (e reportEvidenceEntry) fresh(now time.Time) bool {
	ttl := statsTTL
	if e.err != nil {
		ttl = reportEvidenceErrorTTL
	}
	return now.Sub(e.at) < ttl
}

// reportCandidateForIPCached is advisory-only. POST paths always load fresh
// evidence. Cache raw source candidates, not a policy decision: settings,
// admin exclusions and staleness are checked again on every read.
func (s *Server) reportCandidateForIPCached(ctx context.Context, ip string) (abuseipdb.ReportCandidate, error) {
	out, err := s.cachedReportCandidates(ctx, []string{ip})
	if err != nil {
		return abuseipdb.ReportCandidate{}, err
	}
	return out[0], nil
}

// A nil target list asks for the whole advisory pool. Its IP discovery and
// evidence share a TTL and a cancellable single flight. A POST never comes here.
func (s *Server) cachedReportCandidates(ctx context.Context, requested []string) ([]abuseipdb.ReportCandidate, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		now := time.Now()
		s.reportEvidenceMu.Lock()
		targets := requested
		discover := targets == nil && (s.reportPoolAt.IsZero() || now.Sub(s.reportPoolAt) >= statsTTL)
		if targets == nil && !discover {
			targets = s.reportPoolIPs
		}
		var missing []string
		out := make([]abuseipdb.ReportCandidate, 0, len(targets))
		for _, ip := range targets {
			entry, ok := s.reportEvidenceCache[ip]
			if !ok || !entry.fresh(now) {
				missing = append(missing, ip)
				continue
			}
			if entry.err != nil {
				s.reportEvidenceMu.Unlock()
				return nil, entry.err
			}
			entry.used = now
			s.reportEvidenceCache[ip] = entry
			out = append(out, s.chooseReportCandidate(ip, entry.candidates, now))
		}
		if !discover && len(missing) == 0 {
			s.reportEvidenceMu.Unlock()
			return out, nil
		}
		if flight := s.reportEvidenceFlight; flight != nil {
			s.reportEvidenceMu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-flight:
				continue
			}
		}
		flight := make(chan struct{})
		s.reportEvidenceFlight = flight
		s.reportEvidenceMu.Unlock()

		var err error
		if discover {
			missing, err = s.st.ReportingIPs(ctx, now, 0)
		}
		var raw map[string][2]abuseipdb.ReportCandidate
		if err == nil {
			raw, err = s.loadReportEvidence(ctx, missing, now)
		}
		completed := time.Now()
		s.reportEvidenceMu.Lock()
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			for _, ip := range missing {
				delete(s.reportEvidenceCache, ip)
			}
			s.reserveReportEvidenceLocked(completed, len(missing))
			for _, ip := range missing {
				s.reportEvidenceCache[ip] = reportEvidenceEntry{candidates: raw[ip], at: completed, used: completed, err: err}
			}
			if discover && missing != nil {
				s.reportPoolAt, s.reportPoolIPs = completed, missing
			} else if discover && err == nil {
				s.reportPoolAt, s.reportPoolIPs = completed, nil
			}
		}
		s.reportEvidenceFlight = nil
		close(flight)
		s.reportEvidenceMu.Unlock()
		if err != nil {
			return nil, err
		}
		for _, ip := range missing {
			out = append(out, s.chooseReportCandidate(ip, raw[ip], completed))
		}
		return out, nil
	}
}
