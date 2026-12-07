package web

import (
	"context"
	"time"

	"github.com/networkshard/shardlure/internal/actor"
	"github.com/networkshard/shardlure/internal/intel/abuseipdb"
	"github.com/networkshard/shardlure/pkg/models"
)

func (s *Server) loadReviewEvidence(ctx context.Context, ips []string, now time.Time) (map[string][2]abuseipdb.ReportCandidate, error) {
	out := make(map[string][2]abuseipdb.ReportCandidate, len(ips))
	err := actor.ReportEvidenceForIPs(ctx, s.st, ips, now, func(a *models.Actor) {
		pair := out[a.PrimaryIP]
		i := 0
		if a.Source == models.SourceCowrie {
			i = 1
		}
		pair[i] = newReportCandidate(a, a.AttemptsPerHour, a.LastSeen)
		out[a.PrimaryIP] = pair
	})
	return out, err
}
