package web

import (
	"context"
	"time"

	"github.com/networkshard/shardlure/internal/actor"
	"github.com/networkshard/shardlure/internal/intel/abuseipdb"
	"github.com/networkshard/shardlure/pkg/models"
)

// reportCandidateForIP evaluates each source independently. A cluster score
// cannot choose the source: the same IP may have a handshake-only Cowrie
// observation and confirmed journal brute-force evidence (or the reverse).
// Suggest applies the shared Vet and priority rules; rejected evidence is
// retained as a fallback so Report can explain its refusal. Counts are never
// summed across sources.
func (s *Server) reportCandidateForIP(ctx context.Context, ip string) (abuseipdb.ReportCandidate, error) {
	now := time.Now()
	cands, err := s.loadReportEvidence(ctx, []string{ip}, now)
	if err != nil {
		return abuseipdb.ReportCandidate{}, err
	}
	return s.chooseReportCandidate(ip, cands[ip], now), nil
}

func (s *Server) loadReportEvidence(ctx context.Context, ips []string, now time.Time) (map[string][2]abuseipdb.ReportCandidate, error) {
	out := make(map[string][2]abuseipdb.ReportCandidate, len(ips))
	err := actor.ReportEvidenceForIPs(ctx, s.st, ips, now, func(a *models.Actor) {
		pair := out[a.PrimaryIP]
		i := 0
		if a.Source == models.SourceCowrie {
			i = 1
		}
		pair[i] = abuseipdb.FromEvidence(a)
		out[a.PrimaryIP] = pair
	})
	return out, err
}

func (s *Server) chooseReportCandidate(ip string, cands [2]abuseipdb.ReportCandidate, now time.Time) abuseipdb.ReportCandidate {
	return abuseipdb.ChooseSource(ip, cands, s.abuseAdmin, s.abuseMinProbeLive(), now)
}

// recentCounts supplies the actor list and Brute-Force Radar. AbuseIPDB
// uses the reported IP's direct evidence, not this per-cluster view.
type recentCounts struct {
	counts map[string]int
	rates  map[string]float64
	hours  float64
}

// recentCountsCached shares the window scan across dashboard readers. A
// refresh error retains the previous observation rather than inventing zeros.
func (s *Server) recentCountsCached() *recentCounts {
	c, _ := s.ratesCache.get(&s.bg, statsTTL, func(ctx context.Context) (*recentCounts, time.Time, error) {
		counts, err := s.st.RecentEventCountsByActor(ctx, time.Now().Add(-recentRateWindow))
		if err != nil {
			return nil, time.Time{}, err
		}
		hours := recentRateWindow.Hours()
		rates := make(map[string]float64, len(counts))
		for id, n := range counts {
			rates[id] = float64(n) / hours
		}
		return &recentCounts{counts: counts, rates: rates, hours: hours}, time.Now(), nil
	})
	return c
}

// recentRatesCached is the rate view of recentCountsCached (nil before the
// first successful count).
func (s *Server) recentRatesCached() map[string]float64 {
	if c := s.recentCountsCached(); c != nil {
		return c.rates
	}
	return nil
}
