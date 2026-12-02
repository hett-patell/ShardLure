package otx

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func testEvidence() Evidence {
	return Evidence{
		URL:        "https://drop.payloads.net/amd64.sh",
		SHA256:     strings.Repeat("a", 64),
		FileKind:   "Shell script",
		CapturedAt: time.Date(2026, time.November, 20, 10, 11, 12, 345, time.UTC),
	}
}

func TestBuildPairsUseEarliestTimestamp(t *testing.T) {
	early := testEvidence()
	early.CapturedAt = early.CapturedAt.In(time.FixedZone("local-secret", 2*60*60))
	late := early
	late.CapturedAt = early.CapturedAt.Add(3 * time.Hour)
	rotated := early
	rotated.SHA256 = strings.Repeat("b", 64)
	rotated.CapturedAt = early.CapturedAt.Add(time.Hour)
	secondURL := early
	secondURL.URL = "http://9.9.9.9/a"
	secondURL.CapturedAt = early.CapturedAt.Add(2 * time.Hour)

	pulse, err := Build([]Evidence{late, secondURL, rotated, early})
	if err != nil {
		t.Fatal(err)
	}
	withoutDuplicate, err := Build([]Evidence{early, rotated, secondURL})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(pulse)
	if err != nil {
		t.Fatal(err)
	}
	otherWire, err := json.Marshal(withoutDuplicate)
	if err != nil {
		t.Fatal(err)
	}
	if string(wire) != string(otherWire) {
		t.Fatal("shuffling and deduplicating the input changed the reviewed pulse")
	}
	if len(pulse.Name) > 64 || !strings.Contains(pulse.Name, "2026-11-20") {
		t.Fatalf("invalid generated title: %q", pulse.Name)
	}
	for _, obs := range []struct {
		evidence Evidence
		at       string
	}{
		{early, "2026-11-20T10:11:12Z"},
		{rotated, "2026-11-20T11:11:12Z"},
		{secondURL, "2026-11-20T12:11:12Z"},
	} {
		note := fmt.Sprintf("%s: %s (%s)", obs.at, obs.evidence.SHA256, obs.evidence.FileKind)
		var matches int
		for _, i := range pulse.Indicators {
			if i.Type == "URL" && i.Indicator == obs.evidence.URL {
				matches += strings.Count(i.Description, note)
			}
		}
		if matches != 1 {
			t.Fatalf("URL indicator %q did not preserve the exact tuple %q", obs.evidence.URL, note)
		}
	}
	for _, unexpected := range []string{"local-secret", "2026-11-20T13:11:12Z", ".000000345", "+02:00"} {
		if strings.Contains(string(wire), unexpected) {
			t.Fatalf("pulse leaked non-public or duplicate metadata: %q", unexpected)
		}
	}
	var actual struct {
		Public     bool                     `json:"public"`
		TLP        string                   `json:"TLP"`
		Indicators []map[string]interface{} `json:"indicators"`
	}
	if err := json.Unmarshal(wire, &actual); err != nil {
		t.Fatal(err)
	}
	if !actual.Public || actual.TLP != "white" || len(actual.Indicators) != 4 {
		t.Fatalf("unexpected publication fields: %s", wire)
	}
	want := []struct{ kind, value string }{
		{"URL", secondURL.URL}, {"URL", early.URL},
		{"FileHash-SHA256", early.SHA256}, {"FileHash-SHA256", rotated.SHA256},
	}
	for i, ind := range actual.Indicators {
		if ind["type"] != want[i].kind || ind["indicator"] != want[i].value {
			t.Fatalf("indicator %d was not the exact sorted value: %+v", i, ind)
		}
		active, ok := ind["is_active"]
		if i < 2 && (!ok || active != false) || i >= 2 && ok {
			t.Fatalf("unexpected active indicator flag: %+v", ind)
		}
	}
	if notes := pulse.Indicators[1].Description; !strings.Contains(notes, early.SHA256) || !strings.Contains(notes, rotated.SHA256) {
		t.Fatalf("URL note did not describe both historical payloads: %q", notes)
	}
	if notes := pulse.Indicators[2].Description; !strings.Contains(notes, "2026-11-20T10:11:12Z") || strings.Contains(notes, "https://") {
		t.Fatalf("SHA-256 note did not preserve the earliest capture without linking to payload URLs: %q", notes)
	}
}

func TestBuildRejectsUnsafeEvidenceWithoutEchoingIt(t *testing.T) {
	for _, unsafe := range []string{
		"https://user:private-secret@drop.payloads.net/amd64",
		"https://drop.payloads.net/amd64?token=private-secret",
		"https://drop.payloads.net/amd64?", "https://drop.payloads.net/amd64#",
		"https://drop.payloads.net/%2e%2e/amd64", "https://drop.payloads.net/a/../amd64",
		"https://drop.payloads.net/a//amd64", "https://drop.payloads.net/a\\amd64",
		"https://drop.payloads.net/ñ", "https:drop.payloads.net/amd64",
		"cowrie-download:private-secret", "http://127.0.0.1/payload",
		"http://[::ffff:8.8.8.8]/payload", "http://[fe80::1%25eth0]/payload",
		"http://127.1/payload", "http://x.0x7f/payload", "https://drop.internal/amd64",
		"https://drop.payloads.net./amd64", "https://Drop.payloads.net/amd64",
		"https://drop..net/amd64", "https://drop.payloads.net:/amd64",
		"https://drop.payloads.net:443/amd64", "https://drop.payloads.net:65536/amd64",
		"https://www.bit.ly/payload", "https://raw.githubusercontent.com/bin/payload",
		"https://downloads.busybox.net/bin/payload", "https://drop.payloads.net/" + strings.Repeat("a", maxPathBytes),
	} {
		t.Run(unsafe, func(t *testing.T) {
			e := testEvidence()
			e.URL = unsafe
			p, err := Build([]Evidence{testEvidence(), e})
			if err == nil || p.Name != "" || p.Indicators != nil || strings.Contains(err.Error(), unsafe) || strings.Contains(err.Error(), "private-secret") {
				t.Fatalf("expected full rejection without the input URL, got %+v, %v", p, err)
			}
		})
	}

	for _, mutate := range []func(*Evidence){
		func(e *Evidence) { e.SHA256 = strings.ToUpper(e.SHA256) },
		func(e *Evidence) { e.SHA256 = strings.Repeat("g", 64) },
		func(e *Evidence) { e.SHA256 = e.SHA256[:63] },
		func(e *Evidence) { e.FileKind = "private-secret" },
		func(e *Evidence) { e.FileKind = "SSH key" },
		func(e *Evidence) { e.CapturedAt = time.Time{} },
	} {
		e := testEvidence()
		mutate(&e)
		if _, err := Build([]Evidence{e}); err == nil || strings.Contains(err.Error(), "private-secret") {
			t.Fatalf("expected sanitized metadata error, got %v", err)
		}
	}
}

func TestBuildRejectsOverflowInsteadOfTruncating(t *testing.T) {
	if _, err := Build(nil); err == nil || !strings.Contains(err.Error(), "select at least one") {
		t.Fatalf("expected helpful empty-selection error, got %v", err)
	}
	tests := []struct {
		name     string
		n        int
		generate func(*Evidence, int)
	}{
		{"too many distinct pairs", maxEvidence + 1, func(e *Evidence, i int) {
			e.URL += fmt.Sprint(i)
			e.SHA256 = fmt.Sprintf("%064x", i+1)
		}},
		{"single URL note overflow", 7, func(e *Evidence, i int) {
			e.SHA256 = fmt.Sprintf("%064x", i+1)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			evidence := make([]Evidence, tc.n)
			for i := range evidence {
				evidence[i] = testEvidence()
				tc.generate(&evidence[i], i)
			}
			if tc.name == "too many distinct pairs" {
				if p, err := Build(evidence[:maxEvidence]); err != nil || len(p.Indicators) != 2*maxEvidence || len(p.Description) > maxPulseDescription {
					t.Fatalf("a large, reviewed Pulse did not fit the OTX description budget: %v", err)
				}
			}
			if p, err := Build(evidence); !errors.Is(err, errTooMuchEvidence) || p.Name != "" || p.Indicators != nil {
				t.Fatalf("expected complete rejection on overflow, got %+v, %v", p, err)
			}
		})
	}
}
