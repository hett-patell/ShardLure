package bazaar

import (
	"fmt"
	"sort"
	"time"
)

// MalwareBazaar submission policy (https://bazaar.abuse.ch/, "Submission
// Policy") is enforced HERE, in one place, so both the CLI `share` command
// and the dashboard upload button obey it — and so nothing benign, junk, or
// stale ever reaches the MB API (repeated violations get an account banned):
//
//   - confirmed malware only (no benign / suspicious files)
//   - adware/PUP is not malware
//   - no samples older than 10 days
//   - no file infectors
//
// Executable structure and delivery provenance are not proof of malware.

const (
	// MinSampleBytes floors sample size. Below this it's control-plane noise
	// (empty markers, 1-byte scp probes, truncated fetches), never a real
	// sample. The archive holds literal 1- and 2-byte "downloads".
	//
	// Exported so the candidate-selection query can use THIS number instead of
	// inventing its own. store.ArtifactsForShare used `size_bytes > 1024`,
	// which pre-rejected 13 samples in 64..1024 B that Vet was willing to
	// judge — a dropper script is routinely a few hundred bytes. A pre-filter
	// stricter than the policy gate is a second, invisible policy.
	MinSampleBytes = 64
	// defaultFreshnessDays is MB's hard 10-day rule, measured from first observation.
	defaultFreshnessDays = 10
)

// malwareTags are behaviour tags Classify attaches that, on their own, confirm
// the file is malware, independent of provenance. Executable-format tags such
// as elf/exe are classification metadata and deliberately do not appear here.
var malwareTags = map[string]bool{
	"miner": true, "dropper": true, "botnet": true,
	"scanner": true, "proxyware": true, "ransomware": true, "rootkit": true,
}

// fetchedOrigins selects archives that can have confirmed transfer evidence.
var fetchedOrigins = map[string]bool{
	"quarantine_fetch":     true,
	"cowrie_download":      true,
	"cowrie_file_download": true,
}

// ShareableOrigins returns the provenances that can ever reach MalwareBazaar,
// so a candidate-selection query narrows to exactly what Vet accepts rather
// than guessing. Sorted for a stable SQL string.
//
// This exists because store.ArtifactsForShare and the dashboard's
// isUploadEligible both filtered `origin LIKE '%download%'`, which does not
// match "quarantine_fetch" — the capture runner's OWN fetches, i.e. precisely
// the novel-threat path the provenance signal above was written for. On the
// reference deployment that silently hid 10 unshared payloads (18.6 MB) from
// the CLI, and hid two family-identified droppers (Traffmonetizer, Komari)
// from the dashboard, because the aggregated payload row reports the NEWEST
// row's origin and theirs was quarantine_fetch.
//
// Note the asymmetry: an origin in this set is *permitted to be considered*,
// not accepted. Vet still decides, and for a non-family sample it requires a
// fetched origin anyway. cowrie_tty is absent here and hard-rejected by Vet.
func ShareableOrigins() []string {
	out := make([]string, 0, len(fetchedOrigins))
	for o := range fetchedOrigins {
		out = append(out, o)
	}
	sort.Strings(out)
	return out
}

// benignKinds are Classify FileKinds that are NOT malware and must never be
// shipped to MB (they're honeypot bait/artefacts or attacker key material,
// not samples).
var benignKinds = map[string]bool{
	"SSH key": true,
}

const (
	ReasonHarvestedNoSignal   = "harvested second-stage sample without a family or behaviour signal"
	ReasonIncompleteSample    = "incomplete sample: file ends before its declared ELF structure"
	ReasonUnconfirmedTransfer = "transfer completion unconfirmed; retain locally until independently downloaded"
	ReasonUnconfirmedMalware  = "unconfirmed: no family or behaviour malware signal"
)

// VetOptions holds optional policy overrides for Vet.
type VetOptions struct {
	FreshnessDays int // 1..9 tightens policy; 0, 10, or invalid = hard default (10)
}

// Vet decides whether a single candidate may be submitted to MalwareBazaar.
// Returns (false, reason) to skip. now is injected for testability.
//
// Order matters: hard rejects (policy violations / benign / junk) come first
// and win over any malware signal, then the accept signals are evaluated.
func Vet(c Candidate, cls Classification, now time.Time, opts ...VetOptions) (bool, string) {
	freshDays := defaultFreshnessDays
	if len(opts) > 0 && opts[0].FreshnessDays > 0 && opts[0].FreshnessDays < defaultFreshnessDays {
		freshDays = opts[0].FreshnessDays
	}
	maxFreshness := time.Duration(freshDays) * 24 * time.Hour
	// --- hard rejects -------------------------------------------------
	if c.Origin == "cowrie_tty" {
		return false, "tty transcript, not a malware sample"
	}
	if c.SizeBytes < MinSampleBytes {
		return false, "too small to be a real sample"
	}
	// Completeness: a download or SFTP upload that died mid-transfer leaves a
	// valid prefix behind, which Classify proves from the ELF headers
	// (Truncated). Reject before the signal checks so no family, behaviour tag
	// or provenance can wave a fragment through.
	if cls.Truncated {
		return false, ReasonIncompleteSample
	}
	if cls.HeaderMalformed {
		return false, "malformed file structure; completeness could not be verified"
	}
	if c.UnconfirmedTransfer {
		return false, ReasonUnconfirmedTransfer
	}
	if benignKinds[cls.FileKind] {
		return false, "benign content (" + cls.FileKind + ")"
	}
	// Freshness: MB rejects samples older than 10 days. Measure from first
	// observation in the honeypot, not artifact-registration time. A zero
	// ObservedAt (unknown) is treated as stale — better to skip than risk a
	// policy strike on a sample we can't date.
	if c.ObservedAt.IsZero() || now.Sub(c.ObservedAt) > maxFreshness {
		return false, fmt.Sprintf("stale: older than %d-day freshness policy", freshDays)
	}

	if c.ObservedAt.After(now.Add(time.Hour)) {
		return false, "capture time is in the future (clock skew?)"
	}
	if cls.HasMalwareSignal() {
		if !fetchedOrigins[c.Origin] {
			return false, "unsupported evidence origin"
		}
		return true, ""
	}
	if c.Depth > 0 && fetchedOrigins[c.Origin] && cls.FileKind != "" && cls.FileKind != "unknown" {
		return false, ReasonHarvestedNoSignal
	}
	return false, ReasonUnconfirmedMalware
}

// HasMalwareSignal distinguishes positive classifier evidence from a known
// format alone; factors such as file provenance still belong to the caller.
func (cls Classification) HasMalwareSignal() bool {
	if cls.Truncated || cls.HeaderMalformed || benignKinds[cls.FileKind] {
		return false
	}
	if cls.Family != "" {
		return true
	}
	for _, tag := range cls.Tags {
		if malwareTags[tag] {
			return true
		}
	}
	return false
}
