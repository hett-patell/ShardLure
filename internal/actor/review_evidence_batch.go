package actor

import (
	"context"
	"encoding/hex"
	"fmt"
	"hash"
	"time"

	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

// ReportEvidenceForIPs streams one finished actor-shaped result per observed
// (IP, source). Targets must be distinct. The result is borrowed during emit.
func ReportEvidenceForIPs(ctx context.Context, st *store.Store, ips []string, now time.Time, emit func(*models.Actor)) error {
	var group reportGroup
	err := st.IterateReportEvidenceBatch(ctx, ips, now.Add(-store.ReportPoolMaxAge), now.Add(-store.RecentRateWindow), now, func(row *store.ReportEvidenceRow) {
		e := &row.Event
		if e.SrcIP != group.result.PrimaryIP || e.Source != group.result.Source {
			if group.result.EventCount > 0 {
				emit(group.finish())
			}
			group = reportGroup{result: models.Actor{PrimaryIP: e.SrcIP, Source: e.Source}, usernameHash: newUsernameHash()}
		}
		group.add(row)
	})
	if err == nil && group.result.EventCount > 0 {
		emit(group.finish())
	}
	return err
}

type reportGroup struct {
	result       models.Actor
	features     playbookFeatures
	previousUser string
	clientID     int64
	usernameHash hash.Hash
	recentCount  int
}

func (g *reportGroup) add(row *store.ReportEvidenceRow) {
	e := &row.Event
	result := &g.result
	g.recentCount += row.RecentCount
	result.EventCount += row.Count
	if result.FirstSeen.IsZero() || row.First.Before(result.FirstSeen) {
		result.FirstSeen = row.First
	}
	if row.Last.After(result.LastSeen) {
		result.LastSeen = row.Last
	}
	// The store groups usernames, so exact dedup needs one previous value,
	// not an attacker-sized map. Hash in sorted order for builder parity.
	if e.Username != "" && e.Username != "?" && e.Username != g.previousUser {
		addUsernameHash(g.usernameHash, e.Username)
		g.features.add(e.Username)
		g.previousUser = e.Username
	}
	if e.Source == models.SourceCowrie {
		result.Flags |= CowrieEventFlags(e)
		// Preserve the first recorded nonempty banner despite username order.
		if e.SSHClient != "" && (g.clientID == 0 || e.ID < g.clientID) {
			g.clientID, result.SSHClient = e.ID, e.SSHClient
		}
	}
}

func (g *reportGroup) finish() *models.Actor {
	result, features := &g.result, &g.features
	window := result.LastSeen.Sub(result.FirstSeen).Hours()
	aph := float64(result.EventCount) / max(window, minWindowHours)
	result.UniqueUsers = features.users
	if features.users > 0 {
		result.UsernameHash = hex.EncodeToString(g.usernameHash.Sum(nil)[:8])
	}
	result.Playbook = features.classify(aph)
	result.Intent = "unknown"
	if result.Source == models.SourceCowrie {
		stats := &CowrieStats{Flags: result.Flags}
		tunnel, payload := stats.has(models.ActorFlagTunnel), stats.has(models.ActorFlagPayload)
		deploy := stats.has(models.ActorFlagDeployCmd)
		result.Playbook = cowriePlaybook(result.Playbook, result.SSHClient,
			stats.has(models.ActorFlagAuth), stats.has(models.ActorFlagCommand), tunnel, payload)
		result.Intent = ClassifyIntent(tunnel, payload, stats.has(models.ActorFlagProbe), deploy)
		result.ProbeScore = cowrieProbeScore(stats, aph)
		result.Confidence = ConfidenceCowrieBase
		if payload || deploy {
			result.Confidence = ConfidenceCowriePayload
		}
		result.GeneratedNotes = fmt.Sprintf("%d events, %d usernames", result.EventCount, features.users)
	} else {
		result.ProbeScore = journalProbeScore(result.EventCount, aph, features.users)
		result.Confidence = ConfidenceJournalBase
		if window >= minWindowHours && aph > 100 {
			result.Confidence = ConfidenceJournalHighAPH
		}
		result.GeneratedNotes = fmt.Sprintf("%d distinct usernames", features.users)
	}
	result.DerivedCurrent = true
	// Classification uses the observed seven-day evidence span. Ranking and
	// generated report comments describe the fixed recent window, not a burst
	// two days ago. A quiet day must not erase otherwise valid evidence.
	result.AttemptsPerHour = float64(g.recentCount) / store.RecentRateWindow.Hours()
	return result
}
