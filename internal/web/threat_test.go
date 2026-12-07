package web

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/store"
)

func TestSensorActivityBlockJSON(t *testing.T) {
	now := time.Date(2026, 9, 22, 9, 0, 0, 0, time.FixedZone("fixture", 2*60*60))
	activity := store.WindowActivity{
		Since: now.Add(-sensorActivityWindow), Until: now, JournalAccepted: 6,
		Cowrie: store.CowrieActivity{Connected: 12, Accepted: 1, Commands: 2, Upload: 3, Download: 4, Tunnel: 5},
	}
	end := store.ActivityBaselineEnd(activity.Since)
	median := 8.0
	baseline := store.ActivityBaseline{Start: end.AddDate(0, 0, -7), End: end, ObservedDays: 4, MedianConnected: &median}
	payload, err := json.Marshal(buildSensorActivityBlock(activity, &baseline))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"window_start":"2026-09-21T07:00:00Z","window_end":"2026-09-22T07:00:00Z",` +
		`"cowrie":{"connected":12,"accepted":1,"commands":2,"upload":3,"download":4,"tunnel":5},"journal_accepted":6,` +
		`"baseline":{"start":"2026-09-14T00:00:00Z","end":"2026-09-21T00:00:00Z","observed_days":4,"expected_days":7,` +
		`"minimum_days":3,"median_connected":8,"connected_ratio":1.5}}`
	if string(payload) != want {
		t.Fatalf("payload = %s; want %s", payload, want)
	}
}

func TestSensorActivityBlockDistinguishesMissingComparisonFromZero(t *testing.T) {
	activity := store.WindowActivity{JournalAccepted: 2}
	pending := buildSensorActivityBlock(activity, nil)
	if pending.Baseline != nil || pending.JournalAccepted != 2 {
		t.Fatalf("unavailable baseline lost live activity or reported coverage: %+v", pending)
	}
	for _, observed := range []int{0, 2} {
		baseline := &store.ActivityBaseline{ObservedDays: observed}
		got := buildSensorActivityBlock(activity, baseline)
		if got.Baseline == nil || got.Baseline.ObservedDays != observed ||
			got.Baseline.MedianConnected != nil || got.Baseline.ConnectedRatio != nil {
			t.Fatalf("observed %d: invalid coverage/comparison: %+v", observed, got.Baseline)
		}
		payload, err := json.Marshal(got)
		if err != nil || !strings.Contains(string(payload), `"median_connected":null,"connected_ratio":null`) {
			t.Fatalf("observed %d: payload = %s, %v", observed, payload, err)
		}
	}
	median := 42.0
	baseline := &store.ActivityBaseline{ObservedDays: 3, MedianConnected: &median}
	got := buildSensorActivityBlock(activity, baseline)
	if got.Baseline == nil || got.Baseline.ConnectedRatio == nil || *got.Baseline.ConnectedRatio != 0 {
		t.Fatalf("zero connected sessions with known history: %+v", got.Baseline)
	}
}

// TestNoRateDisplayUsesTheLifetimeAverage pins every place that renders a "/h"
// figure to the WINDOWED rate. Actor.AttemptsPerHour is a lifetime mean; the
// Brute-Force Radar was ranking and printing it, which showed eight attackers
// that had been silent for 8 to 39 days as the "most aggressive".
//
// Asserted on the source because the wiring is what regresses: a new panel that
// copies `a.AttemptsPerHour` into a rate field reintroduces the bug silently.
func TestNoRateDisplayUsesTheLifetimeAverage(t *testing.T) {
	// Whitespace-insensitive: gofmt re-aligns struct fields whenever a
	// neighbouring field name changes length, so a literal-substring check
	// silently stops matching. A mutation test caught exactly that - the
	// mutation was a no-op and the assertion looked like it had failed to fire.
	banned := regexp.MustCompile(
		`(RateHour|AttemptsPerHour)\s*:\s*\w+\.AttemptsPerHour`)
	for _, name := range []string{"intel.go", "server.go", "api_intel.go"} {
		src := readSource(t, name)
		if m := banned.FindString(src); m != "" {
			t.Errorf("%s contains %q: a rate shown to the operator, or used to weight a "+
				"report, must come from store.RecentRatesByActor and not the lifetime average",
				name, m)
		}
	}
	// And the radar must use the windowed ranking (from the cached windowed
	// counts, TopActorRatesFromCounts, since fix round 1).
	if !strings.Contains(readSource(t, "intel.go"), "TopActorRatesFromCounts") {
		t.Error("radar no longer ranks by the windowed counts")
	}
	if strings.Contains(readSource(t, "intel.go"), "TopActorsByRate(") {
		t.Error("radar reverted to TopActorsByRate, which orders by the lifetime average")
	}
}

// TestWindowedPanelsDiscloseSampling pins the fix for silently sampled panels.
// The windowed-analytics fetch is capped, so on a busy deployment these panels
// describe a SAMPLE. The server already set an advisory header, but no panel
// reads response headers, so the numbers rendered as window totals — measured at
// 200,000 of 533,647 events with half the long tail missing.
// The list of capped handlers is DERIVED, not hardcoded. The previous version
// of this test enumerated four response types and asserted `>= 4`, so it passed
// at exactly four while SEVEN handlers capped their window — the graph endpoint
// and both IOC file exports disclosed nothing in their bodies for months. A
// count threshold cannot detect the handler you forgot to add to it; counting
// the actual eventsForWindowCached call sites can.
func TestWindowedPanelsDiscloseSampling(t *testing.T) {
	// Scan EVERY .go file in the package, not just api_intel.go: the
	// derivation exists because a hardcoded panel count missed the handler
	// nobody added to it, and a per-file scope is the same defect one level
	// up — a new handler in intel.go or a future api_*.go would be invisible.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var capped, disclosed, headers int
	var srcAll strings.Builder
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src := readSource(t, name)
		srcAll.WriteString(src)
		// Every handler that caps its analysis must disclose it in-band: JSON
		// endpoints via a Sampled body field, file exports via ioc.Coverage (a
		// downloaded file cannot carry the advisory response header). The
		// definition site in server.go doesn't count itself: countOccurrences
		// matches the call spelling `s.eventsForWindowCached(`, and the method
		// is declared `func (s *Server) eventsForWindowCached(`.
		capped += countOccurrences(src, "s.eventsForWindowCached(")
		disclosed += countOccurrences(src, "sampledWindow(len(events)") +
			countOccurrences(src, "ioc.Coverage{")
		headers += countOccurrences(src, "discloseWindowTruncation(w,")
	}
	if capped == 0 {
		t.Fatal("no eventsForWindowCached call sites found — the derivation is scanning the wrong thing")
	}
	if disclosed < capped {
		t.Errorf("%d handlers cap the window but only %d disclose it in-band; "+
			"a capped analysis renders as a window total with nothing said about it",
			capped, disclosed)
	}
	// Header disclosure must keep pace too — it is what a non-browser client sees.
	if headers < capped {
		t.Errorf("%d handlers cap the window but only %d set the advisory header", capped, headers)
	}

	src := srcAll.String()
	for _, resp := range []string{"mitreResponse", "ttpResponse", "deobfResponse", "iocListResponse"} {
		i := strings.Index(src, "type "+resp+" struct {")
		if i < 0 {
			t.Errorf("%s not found", resp)
			continue
		}
		if !strings.Contains(src[i:i+strings.Index(src[i:], "}")], "Sampled") {
			t.Errorf("%s has no Sampled field: a capped analysis would render as a "+
				"window total with nothing said about it", resp)
		}
	}

	// And the dashboard must actually render it, in every windowed panel.
	// Count CALL sites only: `+ sampledNote(` is how every panel appends the
	// note to its meta line. The bare-substring count used here previously
	// also matched the function DEFINITION, so the effective threshold was one
	// panel lower than it claimed — one panel could drop its disclosure with
	// the count still green, the exact defect class this test exists to kill.
	if !strings.Contains(intelHTML, "function sampledNote(") {
		t.Fatal("no sampledNote renderer in the dashboard")
	}
	if n := strings.Count(intelHTML, "+ sampledNote("); n < 5 {
		t.Errorf("sampledNote rendered in %d panels, want >= 5 (MITRE, TTP, IOC, deobf, graph)", n)
	}
	if strings.Count(intelHTML, "sampledNote(") != strings.Count(intelHTML, "+ sampledNote(")+1 {
		t.Errorf("sampledNote references that are neither the definition nor a `+ sampledNote(` " +
			"call site — the call-site census above may be undercounting; align the usage or the test")
	}
}

// countOccurrences counts non-overlapping instances of sub outside comment
// lines, so a rationale comment naming a helper cannot inflate the tally.
func countOccurrences(src, sub string) int {
	n := 0
	for _, line := range strings.Split(src, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "//") {
			continue
		}
		n += strings.Count(line, sub)
	}
	return n
}

// TestWordlistCountsInSQL pins the wordlist fix: it must aggregate in the
// database, not fold a capped window of events in memory. Folding made it
// understate every count by ~60% and drop 47% of the distinct usernames.
func TestWordlistCountsInSQL(t *testing.T) {
	src := readSource(t, "api_intel.go")
	i := strings.Index(src, "func (s *Server) handleIntelWordlist(")
	if i < 0 {
		t.Fatal("wordlist handler not found")
	}
	body := src[i : i+3000]
	for _, banned := range []string{"wordlist.CollectUsernames(", "wordlist.CollectPasswords(", "wordlist.CollectCombos("} {
		if strings.Contains(body, banned) {
			t.Errorf("wordlist still folds events in memory via %s; that path is capped "+
				"and silently samples the window", banned)
		}
	}
	for _, want := range []string{"TopUsernamesSince", "TopPasswordsSince", "TopCombosSince"} {
		if !strings.Contains(body, want) {
			t.Errorf("wordlist does not use %s", want)
		}
	}
}

// TestBarChartsStateTheirUnit pins the v2.2.0 unit labels. Event kinds and
// Sources count EVENTS; Playbooks and Intent count ACTORS — six-figure and
// four-figure bars side by side with only a time scope said nothing about why.
// The labels shipped with no test at all, so a template edit could drop one
// silently. Exact-string on the h2 because that is precisely what an operator
// reads; if the wording changes deliberately, change it here in the same
// commit.
func TestBarChartsStateTheirUnit(t *testing.T) {
	for chart, unit := range map[string]string{
		"Event kinds": "(events, all-time)",
		"Sources":     "(events, all-time)",
		"Playbooks":   "(actors, all-time)",
		"Intent":      "(actors, all-time)",
	} {
		i := strings.Index(intelHTML, "<h2>"+chart+" ")
		if i < 0 {
			t.Errorf("chart heading %q not found in intel.html", chart)
			continue
		}
		line := intelHTML[i:]
		if j := strings.Index(line, "</h2>"); j > 0 {
			line = line[:j]
		}
		if !strings.Contains(line, unit) {
			t.Errorf("%s heading does not state its unit %q — two different units render "+
				"side by side with nothing distinguishing them: %q", chart, unit, line)
		}
	}
}
