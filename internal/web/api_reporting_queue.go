package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/networkshard/shardlure/internal/intel/abuseipdb"
	"github.com/networkshard/shardlure/internal/intel/threatfox"
	"github.com/networkshard/shardlure/internal/intel/urlhaus"
	"github.com/networkshard/shardlure/internal/store"
)

const (
	reportingQueueIPLimit      = 50
	reportingQueueHistoryLimit = 50
)

type reportingQueueDecision struct {
	State    string `json:"state"`
	Reason   string `json:"reason"`
	Evidence string `json:"evidence,omitempty"`
	At       string `json:"at,omitempty"`
}

type reportingQueueIndicator struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type reportingQueueRow struct {
	reportingQueueIndicator
	Decisions map[store.ReportingQueueProvider]reportingQueueDecision `json:"decisions"`
}

type reportingQueueProvider struct {
	ID        store.ReportingQueueProvider `json:"id"`
	Enabled   bool                         `json:"enabled"`
	Available bool                         `json:"available"`
	Note      string                       `json:"note,omitempty"`
}

type reportingQueueResponse struct {
	GeneratedAt string                   `json:"generatedAt"`
	Providers   []reportingQueueProvider `json:"providers"`
	Rows        []reportingQueueRow      `json:"rows"`
}

type reportingQueueSource struct {
	reportingQueueProvider
	disabledReason string
	receipts       map[string]store.ReportingQueueReceipt
}

func (p *reportingQueueSource) unavailable(ctx context.Context, part string, err error) {
	p.Available = false
	p.Note += " " + part + " unavailable."
	if ctx.Err() == nil {
		logOperationError("reporting queue "+string(p.ID)+" "+part, err)
	}
}

type reportingQueueBuilder struct {
	rows  map[reportingQueueIndicator]map[store.ReportingQueueProvider]reportingQueueDecision
	files map[string]reportingArtifactClassification
	now   time.Time
}

// handleReportingQueue combines current policy reviews and local receipts. A
// missing applicable decision was not rechecked; it is never a provider verdict.
func (s *Server) handleReportingQueue(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := reportingQueueBuilder{
		rows:  make(map[reportingQueueIndicator]map[store.ReportingQueueProvider]reportingQueueDecision),
		files: make(map[string]reportingArtifactClassification),
		now:   time.Now(),
	}
	abuseDisabled := ""
	switch {
	case !s.abuseEnabledLive():
		abuseDisabled = "AbuseIPDB reporting is disabled."
	case strings.TrimSpace(s.abuseKeyLive()) == "":
		abuseDisabled = "AbuseIPDB API key is not configured."
	}
	abuseCHDisabled := ""
	if strings.TrimSpace(s.abuseCHKeyLive()) == "" {
		abuseCHDisabled = "abuse.ch Auth-Key is not configured."
	}
	urlhausDays := s.urlhausActiveDaysLive()
	threatfoxDays := threatfoxActiveDaysFromQuery("")
	abuse := newReportingQueueSource(store.ReportingQueueAbuseIPDB, abuseDisabled,
		fmt.Sprintf("Up to %d IPs from the seven-day observation pool and %d recent local reports. Selected IPs are matched to the ledger even outside the history sample.", reportingQueueIPLimit, reportingQueueHistoryLimit))
	uhaus := newReportingQueueSource(store.ReportingQueueURLhaus, abuseCHDisabled,
		fmt.Sprintf("Up to %d unsettled, confirmed-fetch URLs from the last %d day(s) and %d recent local receipts. Exact visible URLs are also matched to older receipts. URLs with userinfo, a query, or a fragment are omitted; no live lookup.", maxURLhausCandidates, urlhausDays, reportingQueueHistoryLimit))
	tfox := newReportingQueueSource(store.ReportingQueueThreatFox, abuseCHDisabled,
		fmt.Sprintf("Up to %d confirmed fetches from the last %d day(s) whose artifact URL is not settled, and %d recent local receipts. Rejected fetches show only the URL; additional IOCs come only from successful vetting. Exact visible IOCs are also matched to older receipts. URLs with userinfo, a query, or a fragment are omitted; no live lookup.", maxThreatFoxCandidates, threatfoxDays, reportingQueueHistoryLimit))

	s.queueAbuseIPDBCandidates(ctx, &q, &abuse)
	s.queueArtifactCandidates(ctx, &q, &uhaus, urlhausDays, maxURLhausCandidates)
	s.queueArtifactCandidates(ctx, &q, &tfox, threatfoxDays, maxThreatFoxCandidates)

	sources := []*reportingQueueSource{&abuse, &uhaus, &tfox}
	for _, p := range sources {
		s.queueReportingHistory(ctx, &q, p)
	}
	rewindow := s.abuseRewindowLive()
	for _, p := range sources {
		s.queueReportingReceipts(ctx, &q, p, rewindow)
	}
	if ctx.Err() != nil {
		return
	}

	out := reportingQueueResponse{
		GeneratedAt: q.now.UTC().Format(time.RFC3339Nano),
		Providers:   []reportingQueueProvider{abuse.reportingQueueProvider, uhaus.reportingQueueProvider, tfox.reportingQueueProvider},
		Rows:        make([]reportingQueueRow, 0, len(q.rows)),
	}
	for key, decisions := range q.rows {
		if len(decisions) > 0 {
			out.Rows = append(out.Rows, reportingQueueRow{key, decisions})
		}
	}
	sort.Slice(out.Rows, func(i, j int) bool {
		a, b := out.Rows[i], out.Rows[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Value < b.Value
	})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(out)
}

func newReportingQueueSource(id store.ReportingQueueProvider, disabledReason, note string) reportingQueueSource {
	if disabledReason != "" {
		note = disabledReason + " " + note
	}
	note += " A missing applicable decision was not rechecked."
	return reportingQueueSource{
		reportingQueueProvider: reportingQueueProvider{ID: id, Enabled: disabledReason == "", Available: true, Note: note},
		disabledReason:         disabledReason,
		receipts:               make(map[string]store.ReportingQueueReceipt),
	}
}

func (s *Server) queueAbuseIPDBCandidates(ctx context.Context, q *reportingQueueBuilder, p *reportingQueueSource) {
	ips, err := s.st.ReportingIPs(ctx, q.now, reportingQueueIPLimit)
	if err != nil {
		p.unavailable(ctx, "IP discovery", err)
		return
	}
	var evidence map[string][2]abuseipdb.ReportCandidate
	if p.Enabled && len(ips) > 0 {
		evidence, err = s.loadReportEvidence(ctx, ips, q.now)
		if err != nil {
			p.unavailable(ctx, "Current IP evidence", err)
		}
	}
	minProbe := s.abuseMinProbeLive()
	for _, ip := range ips {
		key, visible := queueReportingIndicator("ip", strings.TrimSpace(ip))
		if !visible {
			continue
		}
		var decision reportingQueueDecision
		switch {
		case !p.Enabled:
			decision = reportingQueueDecision{State: "not_rechecked", Reason: p.disabledReason}
		case err != nil:
			decision = reportingQueueDecision{State: "not_rechecked", Reason: "Current IP evidence is unavailable."}
		default:
			candidate := s.chooseReportCandidate(ip, evidence[ip], q.now)
			if candidate.EventCount == 0 {
				decision = reportingQueueDecision{State: "not_rechecked", Reason: "No current observations were available to vet this IP."}
			} else {
				ok, reason := abuseipdb.Vet(candidate, s.abuseAdmin, minProbe, q.now)
				decision = reportingQueueVetted(ok, reason,
					fmt.Sprintf("%d observations across %d usernames (one source)", candidate.EventCount, candidate.UniqueUsers), candidate.LastSeen)
			}
		}
		q.offer(key, p.ID, decision)
	}
}

func (s *Server) queueArtifactCandidates(ctx context.Context, q *reportingQueueBuilder, p *reportingQueueSource, activeDays, limit int) {
	rows, err := s.st.ReportingQueueArtifacts(ctx, p.ID, q.now, activeDays, limit)
	if err != nil {
		p.unavailable(ctx, "Current artifact candidates", err)
		return
	}
	for _, r := range rows {
		if ctx.Err() != nil {
			return
		}
		key, visible := queueReportingIndicator("url", r.URL)
		if !p.Enabled {
			if visible {
				q.offer(key, p.ID, reportingQueueDecision{State: "not_rechecked", Reason: p.disabledReason})
			}
			continue
		}
		switch p.ID {
		case store.ReportingQueueURLhaus:
			if visible {
				c := projectURLhausCandidate(store.URLhausCandidateRow(r), q.classify(r.LocalPath).kind)
				ok, reason := urlhaus.Vet(c, q.now, urlhaus.VetOptions{ActiveDays: activeDays})
				q.offer(key, p.ID, reportingQueueVetted(ok, reason, "Confirmed artifact fetch", c.FetchedAt))
			}
		case store.ReportingQueueThreatFox:
			c := projectThreatFoxCandidate(store.ThreatFoxCandidateRow(r), q.classify(r.LocalPath))
			ok, malware, iocs, reason := threatfox.Vet(c, q.now, threatfox.VetOptions{ActiveDays: activeDays})
			if !ok {
				if visible {
					q.offer(key, p.ID, reportingQueueVetted(false, reason, "Confirmed artifact fetch", c.FetchedAt))
				}
				continue
			}
			decision := reportingQueueVetted(true, "", "Confirmed artifact fetch; Malpedia: "+malware, c.FetchedAt)
			for _, ioc := range iocs {
				if key, visible := queueReportingIndicator(ioc.Type, ioc.Value); visible {
					q.offer(key, p.ID, decision)
				}
			}
		}
	}
}

func (q *reportingQueueBuilder) classify(path string) reportingArtifactClassification {
	if path == "" {
		return reportingArtifactClassification{}
	}
	cls, ok := q.files[path]
	if !ok {
		cls = classifyReportingArtifact(path)
		q.files[path] = cls
	}
	return cls
}

func reportingQueueVetted(ok bool, reason, evidence string, at time.Time) reportingQueueDecision {
	state := "rejected"
	if ok {
		state, reason = "eligible", "Passed local reporting policy; no matching receipt blocks it."
	}
	decision := reportingQueueDecision{State: state, Reason: reason, Evidence: evidence}
	if !at.IsZero() {
		decision.At = at.UTC().Format(time.RFC3339Nano)
	}
	return decision
}

func (q *reportingQueueBuilder) add(key reportingQueueIndicator) map[store.ReportingQueueProvider]reportingQueueDecision {
	decisions := q.rows[key]
	if decisions == nil {
		decisions = make(map[store.ReportingQueueProvider]reportingQueueDecision)
		q.rows[key] = decisions
	}
	return decisions
}

func (q *reportingQueueBuilder) offer(key reportingQueueIndicator, provider store.ReportingQueueProvider, decision reportingQueueDecision) {
	decisions := q.add(key)
	// An exact IOC can come from several fetches. One vetted fetch is enough,
	// but rejected fetches never generate speculative secondary IOCs.
	if previous, ok := decisions[provider]; !ok || (previous.State != "eligible" && decision.State == "eligible") {
		decisions[provider] = decision
	}
}

func (s *Server) queueReportingHistory(ctx context.Context, q *reportingQueueBuilder, p *reportingQueueSource) {
	rows, err := s.st.ReportingQueueReceipts(ctx, p.ID, reportingQueueHistoryLimit, nil)
	if err != nil {
		p.unavailable(ctx, "Recent local receipts", err)
	}
	for _, receipt := range rows {
		if key, visible := queueReportingIndicator(receipt.Kind, receipt.Value); visible {
			q.add(key)
			p.receipts[receipt.Value] = receipt
		}
	}
}

func (s *Server) queueReportingReceipts(ctx context.Context, q *reportingQueueBuilder, p *reportingQueueSource, rewindow time.Duration) {
	values := make([]string, 0, len(q.rows))
	for key := range q.rows {
		if p.appliesTo(key.Kind) {
			values = append(values, key.Value)
		}
	}
	// This is bounded by the candidate and recent-history caps. Matching all
	// visible applicable values (including other providers' URLs) makes the
	// history cap separate from the actual dedup decision for a displayed IOC.
	if len(values) > 0 {
		rows, err := s.st.ReportingQueueReceipts(ctx, p.ID, 0, values)
		if err != nil {
			p.unavailable(ctx, "Exact local receipt matching", err)
		} else {
			clear(p.receipts)
		}
		for _, receipt := range rows {
			p.receipts[receipt.Value] = receipt
			if key, visible := queueReportingIndicator(receipt.Kind, receipt.Value); visible {
				q.add(key)
			}
		}
		for key, decisions := range q.rows {
			if !p.appliesTo(key.Kind) {
				continue
			}
			current, reviewed := decisions[p.ID]
			if receipt, found := p.receipts[key.Value]; found {
				if receiptKey, visible := queueReportingIndicator(receipt.Kind, receipt.Value); visible && receiptKey == key {
					decisions[p.ID] = reportingQueueRecorded(p.ID, receipt, current, reviewed, q.now, rewindow)
				} else if reviewed {
					decisions[p.ID] = reportingQueueDecision{State: "not_rechecked", Reason: "The local ledger deduplicates this value under a different IOC type."}
				}
			} else if err != nil && reviewed && current.State != "not_rechecked" {
				decisions[p.ID] = reportingQueueDecision{State: "not_rechecked", Reason: "The local submission ledger could not be checked for this indicator."}
			}
		}
	}
}

func (p *reportingQueueSource) appliesTo(kind string) bool {
	switch p.ID {
	case store.ReportingQueueAbuseIPDB:
		return kind == "ip"
	case store.ReportingQueueURLhaus:
		return kind == "url"
	case store.ReportingQueueThreatFox:
		return kind == "url" || kind == "ip:port" || kind == "domain" || kind == "sha256"
	}
	return false
}

func reportingQueueRecorded(provider store.ReportingQueueProvider, receipt store.ReportingQueueReceipt, current reportingQueueDecision, reviewed bool, now time.Time, rewindow time.Duration) reportingQueueDecision {
	decision := reportingQueueDecision{State: "submitted", Reason: "Accepted submission recorded in the local ledger.", At: receipt.At.UTC().Format(time.RFC3339Nano)}
	switch provider {
	case store.ReportingQueueAbuseIPDB:
		if receipt.Status == "reported" {
			if rewindow <= 0 || !receipt.At.Before(now.Add(-rewindow)) {
				decision.Reason = "Accepted report recorded in the local ledger; the re-report window still blocks another report."
			} else if reviewed && current.State != "not_rechecked" {
				current.Evidence += "; previous local report at " + decision.At + " is outside the re-report window"
				return current
			} else {
				decision.Reason = "Accepted report recorded in the local ledger; the re-report window expired, but current eligibility was not rechecked."
			}
			return decision
		}
	case store.ReportingQueueURLhaus:
		switch receipt.Status {
		case "ok", "submitted":
			return decision
		case store.URLhausStatusAlreadyListed:
			decision.State, decision.Reason = "already_listed", "Local receipt says URLhaus already listed this URL; no submission was made."
			return decision
		case store.URLhausStatusAlreadyQueued:
			decision.State, decision.Reason = "already_listed", "Local receipt says URLhaus had already queued this URL; no submission was made."
			return decision
		}
	case store.ReportingQueueThreatFox:
		switch receipt.Status {
		case "ok", "submitted":
			return decision
		case "duplicate", "duplicated":
			decision.State, decision.Reason = "already_listed", "Local receipt says ThreatFox already listed this IOC; it was not a new contribution."
			return decision
		}
	}
	decision.State, decision.Reason = "not_rechecked", "Local ledger entry has an unrecognized status."
	return decision
}

func queueReportingIndicator(kind, value string) (reportingQueueIndicator, bool) {
	switch kind {
	case "url":
		// Never redact into a different (and potentially colliding) IOC.
		// Query and fragment values can contain credentials or session secrets.
		u, err := url.Parse(strings.TrimSpace(value))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
			return reportingQueueIndicator{}, false
		}
	case "ip":
		if _, err := netip.ParseAddr(value); err != nil {
			return reportingQueueIndicator{}, false
		}
	case "ip:port":
		if _, err := netip.ParseAddrPort(value); err != nil {
			return reportingQueueIndicator{}, false
		}
	case "domain":
		if !strings.Contains(value, ".") || strings.ContainsAny(value, " \t\r\n/@:?#") {
			return reportingQueueIndicator{}, false
		}
	case threatfox.IOCTypeSHA256:
		if len(value) != 64 || strings.ContainsFunc(value, func(r rune) bool {
			return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F')
		}) {
			return reportingQueueIndicator{}, false
		}
		kind = "sha256"
	default:
		return reportingQueueIndicator{}, false
	}
	return reportingQueueIndicator{Kind: kind, Value: value}, true
}
