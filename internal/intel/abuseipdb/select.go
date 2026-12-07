package abuseipdb

import (
	"sort"
	"time"

	"github.com/networkshard/shardlure/internal/netmatch"
)

type rankedSource struct {
	candidate ReportCandidate
	priority  int // -1 when refused by Vet
}

func rankSource(c ReportCandidate, admin *netmatch.Set, floor int, now time.Time) rankedSource {
	p := -1
	if ok, _ := Vet(c, admin, floor, now); ok {
		p, _ = scoreOne(SuggestInput{Cand: c}, now, false)
	}
	return rankedSource{candidate: c, priority: p}
}

func (r rankedSource) betterThan(old rankedSource) bool {
	if r.priority != old.priority {
		return r.priority > old.priority
	}
	if r.priority < 0 && r.candidate.EventCount != old.candidate.EventCount {
		return r.candidate.EventCount > old.candidate.EventCount
	}
	return r.candidate.LastSeen.After(old.candidate.LastSeen)
}

// ChooseSource never mixes evidence from different sources. The common
// one-source case has no ranking work; the caller still runs Vet before use.
func ChooseSource(ip string, pair [2]ReportCandidate, admin *netmatch.Set, floor int, now time.Time) ReportCandidate {
	a, b := pair[0], pair[1]
	if a.SrcIP != ip {
		if b.SrcIP == ip {
			return b
		}
		return ReportCandidate{SrcIP: ip}
	}
	if b.SrcIP == ip && rankSource(b, admin, floor, now).betterThan(rankSource(a, admin, floor, now)) {
		return b
	}
	return a
}

// SelectCandidates picks one independent source's evidence per IP and orders
// targets by the same priority as Suggest. Counts are never combined. If no
// source passes Vet, keep the largest evidence set so Report can explain the
// refusal. Selection is not authorization: Report always re-runs Vet.
func SelectCandidates(candidates []ReportCandidate, admin *netmatch.Set, minProbe int, now time.Time) []ReportCandidate {
	byIP := make(map[string]rankedSource, len(candidates))
	for _, cand := range candidates {
		selected := rankSource(cand, admin, minProbe, now)
		if old, exists := byIP[cand.SrcIP]; !exists || selected.betterThan(old) {
			byIP[cand.SrcIP] = selected
		}
	}
	out := make([]ReportCandidate, 0, len(byIP))
	for _, selected := range byIP {
		out = append(out, selected.candidate)
	}
	sort.Slice(out, func(i, j int) bool {
		pi, pj := byIP[out[i].SrcIP].priority, byIP[out[j].SrcIP].priority
		if pi != pj {
			return pi > pj
		}
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].SrcIP < out[j].SrcIP
	})
	return out
}
