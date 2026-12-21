package bazaar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/networkshard/shardlure/internal/observability"
	"strings"
	"time"

	"github.com/networkshard/shardlure/internal/intel/intelutil"
)

// Candidate is one row from artifacts considered for upload. The
// orchestrator (Share) filters the artifacts table down to a slice of
// these and feeds them to the per-sample pipeline. Caller (cmd) is
// responsible for the actual artifacts query so this package stays
// store-agnostic — easier to unit-test without spinning up sqlite.
// Deliberately NO SrcIP/SessionID fields: those must never reach abuse.ch
// (they identify the honeypot host and session), and not carrying them at
// all is the strongest guarantee a future buildComment/buildReferences
// change can't leak them.
type Candidate struct {
	SHA256    string
	LocalPath string
	SizeBytes int64
	CreatedAt time.Time
	// Origin records how we obtained the verified archive snapshot.
	Origin string
	// UnconfirmedTransfer is set for upload/local-only archives or missing
	// Cowrie linkage; a verified hash is not evidence of transfer completion.
	UnconfirmedTransfer bool
	// ObservedAt is when the sample was FIRST seen in the honeypot (event ts),
	// NOT when our capture runner registered the artifact row (that's
	// CreatedAt, which is "now" for re-imported archives). Vet enforces MB's
	// 10-day freshness rule against this.
	ObservedAt time.Time
	// Depth describes discovery (zero for direct, above zero for harvested).
	// Neither depth nor provenance by itself confirms maliciousness.
	Depth int
}

// UploadRecorder is the slice of *store.Store we depend on. Kept
// minimal so the bazaar package never imports store directly (and
// vice versa) — avoids a circular import path through any future
// dashboard endpoint.
type UploadRecorder interface {
	BazaarUploadRecorded(sha string) (bool, error)
	RecordBazaarUpload(sha, status, mbURL string, at time.Time) error
}

// Options bundles the runtime knobs for one Share invocation. All
// fields are required; ShareWithOptions errors loudly on missing
// values rather than silently defaulting, because uploading to the
// wrong endpoint or with an empty key would be an embarrassing bug.
type Options struct {
	EvidenceDir   string // trusted, configured archive root (never inferred from a row)
	APIKey        string
	Endpoint      string
	ExtraTags     []string
	MaxBytes      int64
	FreshnessDays int // 1..9 tightens policy; all other values use the hard 10-day default
	DryRun        bool
	Anonymous     bool
	Comment       string // operator-supplied comment appended to per-sample context
	RateLimit     time.Duration
	OnProgress    func(c Candidate, classification Classification, result *Result, err error)
	// MaxUploads bounds how many samples this run may SUBMIT (0 = unbounded).
	// It counts samples that cleared Vet — i.e. the ones about to leave the box,
	// whether via a real POST or a --dry-run preview.
	//
	// The bound belongs HERE, after the gate, not in the caller's candidate
	// slice. `share bazaar --limit` used to truncate the candidate list before
	// Share saw it, and since candidates arrive newest-first and most of them are
	// already in the dedup ledger, the default --limit=10 spent its whole budget
	// on ten already-shared hashes and uploaded nothing — on the reference
	// deployment, `--limit=10` reported "skipped=10" and printed no samples at
	// all, while `--limit=0` found 16 vettable ones behind them. A limit meant to
	// cap API calls was instead capping how far down the list we looked.
	MaxUploads int
	// OnLimitReached fires at most once, when MaxUploads stopped the run early,
	// with the number of candidates never examined. Callers report it so a
	// bounded run never looks like an exhausted one.
	OnLimitReached func(unexamined int)
}

// Errors surfaced to callers. Kept as sentinels so the CLI can map
// them to specific exit codes (e.g. missing API key is a config bug,
// upstream rejection is operational).
var (
	ErrMissingAPIKey = errors.New("bazaar: missing API key")
	ErrEmptyBatch    = errors.New("bazaar: no candidates to upload")
)

// Share submits each candidate to MalwareBazaar. The pipeline:
//
//  1. Skip if size > MaxBytes (server-side cap) or size == 0.
//  2. Skip if BazaarUploadRecorded returns true (already shipped).
//  3. Classify on disk → tag set + optional family.
//  4. Apply the local MalwareBazaar submission-policy gate.
//  5. POST to MalwareBazaar with combined (ExtraTags + classification),
//     stopping once Options.MaxUploads submissions have been made.
//  6. On accepted response, RecordBazaarUpload so the next run skips it.
//
// Every local skip reports through OnProgress. That is a contract, not a
// nicety: a skip the caller can't see becomes an unexplained number in the
// summary line, and two branches here used to be silent (empty sha, already in
// the ledger), which is why a default run could print "skipped=10" and not one
// sample.
//
// Returns (uploaded, skipped, error). uploaded counts both inserted
// and file_already_known responses (both mean "MB has it"); skipped
// counts local skips and upstream semantic rejections. error is the FIRST upload-level error
// encountered — we don't fail-fast on a single bad sample, but we do
// surface the error to the caller so the CLI can exit non-zero.
func Share(ctx context.Context, rec UploadRecorder, candidates []Candidate, opts Options) (uploaded, skipped int, firstErr error) {
	if strings.TrimSpace(opts.APIKey) == "" && !opts.DryRun {
		return 0, 0, ErrMissingAPIKey
	}
	if len(candidates) == 0 {
		return 0, 0, ErrEmptyBatch
	}
	opts.MaxBytes = snapshotLimit(opts.MaxBytes)
	if opts.RateLimit == 0 {
		opts.RateLimit = 2 * time.Second
	}

	c := NewClient(opts.Endpoint)
	// submitted counts samples that cleared Vet and were therefore sent (or, in
	// dry-run, previewed). MaxUploads bounds THIS, not the candidates examined.
	submitted := 0
	var lastAttempt time.Time
	for i, cand := range candidates {
		if ctx.Err() != nil {
			return uploaded, skipped, ctx.Err()
		}
		if opts.MaxUploads > 0 && submitted >= opts.MaxUploads {
			// Budget spent. Everything from i onward is unexamined, which is a
			// different thing from "nothing left to share" — say so.
			if opts.OnLimitReached != nil {
				opts.OnLimitReached(len(candidates) - i)
			}
			break
		}

		// Pre-flight filters. These do NOT consult Classify because
		// the classify call costs disk IO; cheap rejects come first.
		if cand.SHA256 == "" {
			skipped++
			// Report it: an unexplained bump in the skipped total is unreadable to
			// the operator, and this loop's two silent branches (here and the
			// dedup one below) accounted for every one of the 10 skips a default
			// run showed with no per-sample output at all.
			if opts.OnProgress != nil {
				opts.OnProgress(cand, Classification{}, &Result{Status: "skipped"},
					errors.New("skip: artifact has no sha256, cannot dedup"))
			}
			continue
		}
		if cand.SizeBytes <= 0 || cand.SizeBytes > opts.MaxBytes {
			skipped++
			if opts.OnProgress != nil {
				opts.OnProgress(cand, Classification{}, nil,
					fmt.Errorf("skip: size %d outside (0, %d]", cand.SizeBytes, opts.MaxBytes))
			}
			continue
		}
		alreadyUploaded, err := rec.BazaarUploadRecorded(cand.SHA256)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if alreadyUploaded {
			skipped++
			// Silent before: on a deployment with a populated ledger this is the
			// most common skip by far (43 of 43 hashes on the reference box), so
			// staying quiet made "skipped=10" look like a policy rejection or a
			// bug rather than "MalwareBazaar already has these".
			if opts.OnProgress != nil {
				opts.OnProgress(cand, Classification{}, &Result{Status: "already_shared"},
					errors.New("skip: already recorded in bazaar_uploads"))
			}
			continue
		}

		if cand.Origin == "cowrie_tty" {
			skipped++
			if opts.OnProgress != nil {
				opts.OnProgress(cand, Classification{}, &Result{Status: "skipped"}, errors.New("tty transcript, not a malware sample"))
			}
			continue
		}
		release, err := acquireEvidenceSlot(ctx)
		if err != nil {
			return uploaded, skipped, err
		}
		snapshot, cls, err := readVerifiedEvidence(ctx, opts.EvidenceDir, cand, opts.MaxBytes)
		if err != nil {
			release()
			if ctx.Err() != nil {
				return uploaded, skipped, ctx.Err()
			}
			skipped++
			if opts.OnProgress != nil {
				opts.OnProgress(cand, Classification{}, &Result{Status: "skipped"}, err)
			}
			continue
		}

		// MalwareBazaar submission-policy gate. Runs AFTER classify (it needs
		// the file kind/family) but BEFORE any network call — so a benign,
		// junk, or stale sample is skipped locally and never touches the MB
		// API. This is the single enforcement point for both the CLI and the
		// dashboard upload button.
		if ok, reason := Vet(cand, cls, time.Now(), VetOptions{FreshnessDays: opts.FreshnessDays}); !ok {
			release()
			skipped++
			if opts.OnProgress != nil {
				opts.OnProgress(cand, cls, &Result{Status: "skipped"}, errors.New(reason))
			}
			continue
		}

		// Compose the final tag set: per-sample (cls.Tags) ∪
		// operator-supplied (opts.ExtraTags). Sanitisation happens
		// inside the client too, but doing it here gives us a clean
		// preview for --dry-run output.
		tags := append([]string{}, cls.Tags...)
		tags = append(tags, opts.ExtraTags...)
		tags = sanitiseTags(tags)

		comment := buildComment(cand, cls, opts.Comment)

		sub := Submission{
			Filename:       cand.SHA256,
			Anonymous:      opts.Anonymous,
			Tags:           tags,
			Comment:        comment,
			DeliveryMethod: "other",
		}

		if opts.DryRun {
			release()
			// Counts against MaxUploads so --dry-run --limit N previews exactly
			// the N samples the real run would send.
			submitted++
			if opts.OnProgress != nil {
				opts.OnProgress(cand, cls, &Result{Status: "dry-run"}, nil)
			}
			continue
		}

		if err := intelutil.WaitForProviderAttempt(ctx, lastAttempt, opts.RateLimit); err != nil {
			release()
			return uploaded, skipped, err
		}

		res, uerr := c.Upload(ctx, opts.APIKey, bytes.NewReader(snapshot), cand.SHA256, sub)
		lastAttempt = time.Now()
		release()

		// Counted on attempt, not on acceptance: MaxUploads bounds what we send
		// to abuse.ch, and a rejected POST was still a call we made.
		submitted++

		if uerr != nil {
			if opts.OnProgress != nil {
				opts.OnProgress(cand, cls, res, uerr)
			}
			var semanticErr *SemanticError
			if errors.As(uerr, &semanticErr) {
				skipped++
				if firstErr == nil {
					firstErr = uerr
				}
				if semanticErr.Fatal() {
					// The same account/key would reject every remaining sample.
					return uploaded, skipped, errors.Join(firstErr, uerr)
				}
			} else {
				if firstErr == nil {
					firstErr = uerr
				}
				// Don't sleep on transport errors — let the next iteration go.
				continue
			}
		} else {
			if res.IsAccepted() {
				if rerr := rec.RecordBazaarUpload(cand.SHA256, res.Status, res.SampleURL, time.Now().UTC()); rerr != nil {
					observability.DurableShare(ctx, observability.MalwareBazaar, rerr, 1)
					if opts.OnProgress != nil {
						opts.OnProgress(cand, cls, res, rerr)
					}
					// The provider accepted the sample, but without a ledger row a
					// later run can upload it again. Stop before sending more samples.
					return uploaded, skipped, errors.Join(firstErr, rerr)
				}
				uploaded++
				observability.DurableShare(ctx, observability.MalwareBazaar, nil, 1)
			}
			if opts.OnProgress != nil {
				opts.OnProgress(cand, cls, res, nil)
			}
		}
	}
	return uploaded, skipped, firstErr
}

// buildComment assembles the "context.comment" value sent to abuse.ch.
// We want it to be useful enough to make the upload findable later
// (operator label, sample family) but NOT to leak honeypot-internal
// identifiers (cowrie session IDs may correlate to real attacker
// activity we don't want public). Trim aggressively.
func buildComment(c Candidate, cls Classification, extra string) string {
	parts := []string{"Captured by ShardLure honeypot."}
	if cls.Family != "" {
		parts = append(parts, "Suspected family: "+cls.Family+".")
	}
	if cls.FileKind != "" {
		parts = append(parts, "File kind: "+cls.FileKind+".")
	}
	if !c.CreatedAt.IsZero() {
		parts = append(parts, "Captured: "+c.CreatedAt.UTC().Format("2006-01-02")+".")
	}
	if extra != "" {
		parts = append(parts, extra)
	}
	return strings.Join(parts, " ")
}
