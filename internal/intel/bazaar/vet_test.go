package bazaar

import (
	"testing"
	"time"
)

func TestVet(t *testing.T) {
	now := time.Date(2026, 7, 3, 12, 0, 0, 0, time.UTC)
	fresh := now.Add(-2 * 24 * time.Hour)  // 2 days ago: within policy
	stale := now.Add(-65 * 24 * time.Hour) // 65 days ago: the archive case

	cases := []struct {
		name    string
		cand    Candidate
		cls     Classification
		wantOK  bool
		wantSub string // substring expected in the reject reason (when !wantOK)
	}{
		{
			name:    "fresh manual ELF rejects (format is not proof)",
			cand:    Candidate{SizeBytes: 1_500_000, Origin: "manual", ObservedAt: fresh},
			cls:     Classification{FileKind: "ELF", Tags: []string{"elf", "aarch64", "linux"}},
			wantOK:  false,
			wantSub: "unconfirmed",
		},
		{
			name:    "fresh manual PE rejects (format is not proof)",
			cand:    Candidate{SizeBytes: 4096, Origin: "manual", ObservedAt: fresh},
			cls:     Classification{FileKind: "PE executable", Tags: []string{"exe", "linux"}},
			wantOK:  false,
			wantSub: "unconfirmed",
		},
		{
			// A cut-short capture is not a sample. Provenance would otherwise
			// accept it (the attacker did fetch it), so this case pins that the
			// completeness reject wins over every accept signal.
			name:    "truncated ELF fetched in session rejects (incomplete)",
			cand:    Candidate{SizeBytes: 6_979_584, Origin: "cowrie_file_download", ObservedAt: fresh},
			cls:     Classification{FileKind: "ELF", Tags: []string{"elf", "linux"}, Truncated: true},
			wantOK:  false,
			wantSub: "incomplete sample",
		},
		{
			name:    "truncated ELF with a family still rejects (incomplete)",
			cand:    Candidate{SizeBytes: 1_540_096, Origin: "cowrie_download", ObservedAt: fresh},
			cls:     Classification{FileKind: "ELF", Tags: []string{"elf", "linux", "miner"}, Family: "XMRig", Truncated: true},
			wantOK:  false,
			wantSub: "incomplete sample",
		},
		{
			name:    "truncated harvested second stage rejects (incomplete wins over harvest rule)",
			cand:    Candidate{SizeBytes: 3_211_264, Origin: "quarantine_fetch", ObservedAt: fresh, Depth: 1},
			cls:     Classification{FileKind: "ELF", Tags: []string{"elf", "linux"}, Truncated: true},
			wantOK:  false,
			wantSub: "incomplete sample",
		},
		{
			name:    "fresh unconfirmed ELF rejected even with fetch provenance",
			cand:    Candidate{SizeBytes: 1_500_000, Origin: "cowrie_download", ObservedAt: fresh},
			cls:     Classification{FileKind: "ELF", Tags: []string{"elf", "aarch64", "linux"}},
			wantOK:  false,
			wantSub: "unconfirmed",
		},
		{
			name:   "fresh fetched known-family sample accepts (family)",
			cand:   Candidate{SizeBytes: 4096, Origin: "cowrie_download", ObservedAt: fresh},
			cls:    Classification{FileKind: "Shell script", Family: "RedTail", Tags: []string{"bash", "script", "linux"}},
			wantOK: true,
		},
		{
			name:    "fresh unconfirmed script rejected even with fetch provenance",
			cand:    Candidate{SizeBytes: 2048, Origin: "cowrie_download", ObservedAt: fresh},
			cls:     Classification{FileKind: "Shell script", Tags: []string{"bash", "script", "linux"}}, // no family, no malware tag
			wantOK:  false,
			wantSub: "unconfirmed",
		},
		{
			name:    "stale ELF rejects (10-day policy) — the archive case",
			cand:    Candidate{SizeBytes: 1_500_000, Origin: "cowrie_download", ObservedAt: stale},
			cls:     Classification{FileKind: "ELF", Tags: []string{"elf", "x86-64"}},
			wantOK:  false,
			wantSub: "stale",
		},
		{
			name:    "SSH public key rejects (benign) — 389B archive pubkey",
			cand:    Candidate{SizeBytes: 389, Origin: "cowrie_download", ObservedAt: fresh},
			cls:     Classification{FileKind: "SSH key", Tags: []string{"ssh-key"}},
			wantOK:  false,
			wantSub: "benign",
		},
		{
			name:    "1-byte junk rejects (too small)",
			cand:    Candidate{SizeBytes: 1, Origin: "cowrie_download", ObservedAt: fresh},
			cls:     Classification{FileKind: "unknown", Tags: []string{"unknown"}},
			wantOK:  false,
			wantSub: "small",
		},
		{
			name:    "tty transcript rejects (not a sample)",
			cand:    Candidate{SizeBytes: 5000, Origin: "cowrie_tty", ObservedAt: fresh},
			cls:     Classification{FileKind: "unknown"},
			wantOK:  false,
			wantSub: "tty",
		},
		{
			name:    "fresh unknown NOT fetched rejects (unconfirmed)",
			cand:    Candidate{SizeBytes: 5000, Origin: "manual", ObservedAt: fresh},
			cls:     Classification{FileKind: "unknown", Tags: []string{"unknown", "linux"}},
			wantOK:  false,
			wantSub: "unconfirmed",
		},
		// Harvested second stages (depth > 0): a URL found written in a
		// captured script, not fetched by the attacker. Provenance alone no
		// longer accepts; a family or behaviour tag still does, and hard
		// rejects still win (final review I2).
		{
			name:    "harvested benign ELF rejects (provenance is not proof at depth 1)",
			cand:    Candidate{SizeBytes: 1_500_000, Origin: "quarantine_fetch", ObservedAt: fresh, Depth: 1},
			cls:     Classification{FileKind: "ELF", Tags: []string{"elf", "x86-64", "linux"}},
			wantOK:  false,
			wantSub: ReasonHarvestedNoSignal,
		},
		{
			name:    "harvested script at depth 2 rejects without a signal",
			cand:    Candidate{SizeBytes: 2048, Origin: "quarantine_fetch", ObservedAt: fresh, Depth: 2},
			cls:     Classification{FileKind: "Shell script", Tags: []string{"bash", "script", "linux"}},
			wantOK:  false,
			wantSub: ReasonHarvestedNoSignal,
		},
		{
			name:   "harvested sample with a family accepts",
			cand:   Candidate{SizeBytes: 1_500_000, Origin: "quarantine_fetch", ObservedAt: fresh, Depth: 1},
			cls:    Classification{FileKind: "ELF", Family: "XMRig", Tags: []string{"elf", "miner"}},
			wantOK: true,
		},
		{
			name:   "harvested sample with a behaviour tag accepts",
			cand:   Candidate{SizeBytes: 2048, Origin: "quarantine_fetch", ObservedAt: fresh, Depth: 1},
			cls:    Classification{FileKind: "Shell script", Tags: []string{"bash", "dropper"}},
			wantOK: true,
		},
		{
			name:    "harvested sample with a family still rejects when stale (hard reject wins)",
			cand:    Candidate{SizeBytes: 1_500_000, Origin: "quarantine_fetch", ObservedAt: stale, Depth: 1},
			cls:     Classification{FileKind: "ELF", Family: "XMRig", Tags: []string{"elf", "miner"}},
			wantOK:  false,
			wantSub: "stale",
		},
		{
			name:    "depth 0 quarantine fetch still requires a malware signal",
			cand:    Candidate{SizeBytes: 1_500_000, Origin: "quarantine_fetch", ObservedAt: fresh, Depth: 0},
			cls:     Classification{FileKind: "ELF", Tags: []string{"elf", "x86-64", "linux"}},
			wantOK:  false,
			wantSub: "unconfirmed",
		},
		{
			name:    "unknown ObservedAt treated as stale (fail-safe)",
			cand:    Candidate{SizeBytes: 1_500_000, Origin: "cowrie_download"}, // zero ObservedAt
			cls:     Classification{FileKind: "ELF", Tags: []string{"elf"}},
			wantOK:  false,
			wantSub: "stale",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, reason := Vet(c.cand, c.cls, now)
			if ok != c.wantOK {
				t.Fatalf("Vet ok=%v want %v (reason=%q)", ok, c.wantOK, reason)
			}
			if !ok && c.wantSub != "" && !contains(reason, c.wantSub) {
				t.Errorf("reject reason %q does not contain %q", reason, c.wantSub)
			}
		})
	}
}

func TestVetFreshnessDaysOverride(t *testing.T) {
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	fourDaysAgo := now.Add(-4 * 24 * time.Hour)
	nineDaysAgo := now.Add(-9 * 24 * time.Hour)
	twelveDaysAgo := now.Add(-12 * 24 * time.Hour)

	freshELF := Candidate{SizeBytes: 100_000, Origin: "cowrie_download", ObservedAt: fourDaysAgo}
	cls := Classification{FileKind: "ELF", Family: "XMRig", Tags: []string{"elf"}}

	// 4-day-old sample with FreshnessDays=3 should be rejected as stale
	ok, reason := Vet(freshELF, cls, now, VetOptions{FreshnessDays: 3})
	if ok {
		t.Fatalf("expected rejection with FreshnessDays=3 for 4-day-old sample")
	}
	if !contains(reason, "3-day") {
		t.Errorf("reason %q should mention 3-day policy", reason)
	}

	// Same sample without override (default 10) should accept
	ok, _ = Vet(freshELF, cls, now)
	if !ok {
		t.Fatal("4-day-old sample should pass with default 10-day window")
	}

	// A value above the hard ceiling cannot loosen policy: it still uses the
	// default 10-day window, under which a 9-day-old sample remains eligible.
	nineDayELF := Candidate{SizeBytes: 100_000, Origin: "cowrie_download", ObservedAt: nineDaysAgo}
	ok, reason = Vet(nineDayELF, cls, now, VetOptions{FreshnessDays: 15})
	if !ok {
		t.Fatalf("9-day-old sample should pass under hard 10-day ceiling (reason=%q)", reason)
	}

	// The same attempted override must not admit a sample older than 10 days.
	oldELF := Candidate{SizeBytes: 100_000, Origin: "cowrie_download", ObservedAt: twelveDaysAgo}
	ok, reason = Vet(oldELF, cls, now, VetOptions{FreshnessDays: 15})
	if ok {
		t.Fatal("12-day-old sample should be rejected despite FreshnessDays=15")
	}
	if !contains(reason, "10-day") {
		t.Errorf("reason %q should mention hard 10-day policy", reason)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestVetDoesNotTreatProvenanceAloneAsMalwareEvidence(t *testing.T) {
	now := time.Now()
	ok, reason := Vet(Candidate{Origin: "quarantine_fetch", SizeBytes: 4096, ObservedAt: now},
		Classification{FileKind: "Shell script", Tags: []string{"bash", "script"}}, now)
	if ok || !contains(reason, "unconfirmed") {
		t.Fatalf("plain script from a logged transfer: accepted=%v reason=%q", ok, reason)
	}
}
