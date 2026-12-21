package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

// The durable coverage series is deliberately coarser than the 5 s runtime
// poll/follower cadence: a bucket is only "covered" when a full bracket of
// observations exists across it. Event volume, decoy hits and historical
// backfill never create coverage; a missing sample, a restart or an epoch
// boundary stays unknown.
const (
	ResearchCoverageBucketSeconds = 300
	ResearchCoverageBucket        = ResearchCoverageBucketSeconds * time.Second
	// A 5 s recorder produces ~60 samples per bucket. Requiring a sample near
	// each edge, no large hole in the middle, and at least two samples catches
	// a mid-bucket restart or a stalled recorder without requiring every
	// individual tick to survive scheduling jitter.
	ResearchCoverageMinSamples   = 2
	ResearchCoverageEdgeGrace    = 15 * time.Second
	ResearchCoverageMaxSampleGap = 30 * time.Second
	// Coverage is operational state, not forensic evidence. Twenty-one days
	// keeps two adjacent 7 day comparison windows plus aligned-hour and
	// boundary context; the series stays under ~12k counted source buckets.
	ResearchCoverageRetention = 21 * 24 * time.Hour
	ResearchCoverageMaxWindow = 7 * 24 * time.Hour
	ResearchCoverageMaxBatch  = 64

	// v1 counted normalized file_download records as one kind of behavior;
	// v2 classifies the original evidence. Their aggregates are not interchangeable.
	ResearchSensorSchema = "shardlure.research.sensor/v2"

	// Explicit deployment metadata. Every value is a bounded operator-written
	// tag; none is derived from hostname, configuration content or a secret.
	ResearchSensorIDEnv      = "SHARDLURE_RESEARCH_SENSOR_ID"
	ResearchEpochEnv         = "SHARDLURE_RESEARCH_EPOCH"
	ResearchProfileEnv       = "SHARDLURE_RESEARCH_PROFILE"
	ResearchCowrieVersionEnv = "SHARDLURE_RESEARCH_COWRIE_VERSION"
)

var (
	ErrResearchCoverageWindow = errors.New("research coverage: window must be aligned to 5 minute buckets and span at most 7 days")
	ErrResearchCoverageSource = errors.New("research coverage: unsupported source")
)

const (
	researchCoverageTable = `CREATE TABLE IF NOT EXISTS research_coverage (
  bucket INTEGER NOT NULL,
  source TEXT NOT NULL,
  epoch TEXT NOT NULL DEFAULT '',
  samples INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0,
  skipped INTEGER NOT NULL DEFAULT 0,
  first_at INTEGER NOT NULL DEFAULT 0,
  last_at INTEGER NOT NULL DEFAULT 0,
  max_gap INTEGER NOT NULL DEFAULT 0,
  recorder TEXT NOT NULL DEFAULT '',
  restarts INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (bucket, source, epoch)
)`
	researchCoverageIndex = `CREATE INDEX IF NOT EXISTS idx_research_coverage_source_bucket ON research_coverage(source, bucket)`
)

// A branch build may already have created the optional table without a later
// annotation column. Heal it once rather than failing every coverage read.
var researchCoverageColumns = []struct{ name, ddl string }{
	{"skipped", `ALTER TABLE research_coverage ADD COLUMN skipped INTEGER NOT NULL DEFAULT 0`},
	{"recorder", `ALTER TABLE research_coverage ADD COLUMN recorder TEXT NOT NULL DEFAULT ''`},
	{"restarts", `ALTER TABLE research_coverage ADD COLUMN restarts INTEGER NOT NULL DEFAULT 0`},
}

// ResearchCoverageSample is one observation from a runtime collector. OK=false
// is a confirmed known failure; callers never record a sample for a source they
// did not observe, so missing evidence remains unknown rather than healthy.
type ResearchCoverageSample struct {
	At       time.Time
	Source   models.Source
	Epoch    string
	Recorder string // process/boot fence, not an identity or secret
	OK       bool
	// Skipped is the parse/unmodelled-event count reported by the exact read.
	// It is annotation, not proof of a source gap: Cowrie emits eventids the
	// collector intentionally ignores, while oversized/malformed lines are
	// also counted here. It never creates or removes coverage by itself.
	Skipped int
}

// ResearchCoveragePoint is the durable aggregate for one (bucket, source,
// epoch). State is intentionally derived, not stored: a row written while the
// bucket was in progress becomes judgeable only when the bucket is complete.
type ResearchCoveragePoint struct {
	Bucket   time.Time
	Source   models.Source
	Epoch    string
	Samples  int
	Failures int
	Skipped  int
	First    time.Time
	Last     time.Time
	MaxGap   time.Duration
	Restarts int
}

// Complete reports a strictly observed bucket: at least two samples, a sample
// near each edge, no hole above the recorder tolerance, no boot-fence restart,
// and no known failure. The epoch may be the empty local epoch. It says nothing
// about Cowrie listener reachability, only about the collector's read bracket.
func (p ResearchCoveragePoint) Complete() bool {
	if p.Failures != 0 || p.Restarts != 0 || p.Samples < ResearchCoverageMinSamples || p.First.IsZero() || p.Last.IsZero() {
		return false
	}
	end := p.Bucket.Add(ResearchCoverageBucket)
	if !p.Bucket.Equal(p.Bucket.Truncate(ResearchCoverageBucket)) || p.Bucket.IsZero() ||
		p.First.Before(p.Bucket) || p.First.After(p.Bucket.Add(ResearchCoverageEdgeGrace)) ||
		p.Last.Before(end.Add(-ResearchCoverageEdgeGrace)) || !p.Last.Before(end) {
		return false
	}
	if p.MaxGap <= 0 || p.MaxGap > ResearchCoverageMaxSampleGap {
		return false
	}
	// The aggregate must be able to explain the observed span: N samples
	// have at most N-1 gaps. Divide rather than multiplying an untrusted
	// sample count by a duration (which can overflow on restored data).
	span := p.Last.Sub(p.First)
	minIntervals := 1 + (span-1)/p.MaxGap // ceil(span / MaxGap); span is positive by the edge checks
	return int64(p.Samples-1) >= int64(minIntervals)
}

// ensureCoverageTable only publishes readiness after commit, like the canary
// ledger. A busy database, cancellation, or failed upgrade is retried on the
// next operation using the same Store, without running DDL on the hot path.
func (s *Store) ensureCoverageTable(ctx context.Context, ready *atomic.Bool, create func(*sql.Tx) error) error {
	if ready.Load() {
		return nil
	}
	err := s.WithTxContext(ctx, func(tx *sql.Tx) error {
		if ready.Load() {
			return nil
		}
		return create(tx)
	})
	if err == nil {
		ready.Store(true)
	}
	return err
}

func (s *Store) ensureResearchCoverage(ctx context.Context) error {
	return s.ensureCoverageTable(ctx, &s.researchCoverageReady, func(tx *sql.Tx) error {
		// Reserve SQLite's writer slot before inspecting an older branch
		// schema; two live processes must not race a deferred ALTER.
		if _, err := tx.ExecContext(ctx, "UPDATE schema_migrations SET version=version WHERE 0;"+researchCoverageTable); err != nil {
			return err
		}
		for _, column := range researchCoverageColumns {
			var exists bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_table_info('research_coverage') WHERE name=?)", column.name).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				if _, err := tx.ExecContext(ctx, column.ddl); err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(ctx, researchCoverageIndex)
		return err
	})
}

func researchCoverageBucketStart(t time.Time) int64 {
	return t.UTC().Unix() / ResearchCoverageBucketSeconds * ResearchCoverageBucketSeconds
}

func validResearchCoverageSource(source models.Source) bool {
	return source == models.SourceCowrie || source == models.SourceJournal
}

// ResearchCoverageBracket accumulates one source/epoch/recorder in constant
// space, even when the live polling interval is shorter than one second. Only
// real observations advance it. A recorder hands off a value copy after the
// UTC bucket closes; a lost handoff or transaction can never split a bracket.
type ResearchCoverageBracket struct {
	point    ResearchCoveragePoint
	recorder string
}

func (b ResearchCoverageBracket) Bucket() time.Time { return b.point.Bucket }

// Observe returns false for an empty time, clock reversal or mismatched fence.
// Live callers discard such a bracket rather than turning its tail into proof.
func (b *ResearchCoverageBracket) Observe(s ResearchCoverageSample) bool {
	if s.At.IsZero() {
		return false
	}
	at := s.At.UTC().Truncate(time.Second)
	bucket := at.Truncate(ResearchCoverageBucket)
	p := &b.point
	if p.Samples == 0 {
		p.Bucket, p.First, p.Last = bucket, at, at
		p.Source, p.Epoch, b.recorder = s.Source, s.Epoch, s.Recorder
	} else if !p.Bucket.Equal(bucket) || p.Source != s.Source || p.Epoch != s.Epoch || b.recorder != s.Recorder || at.Before(p.Last) {
		return false
	}
	p.Samples++
	if !s.OK {
		p.Failures++
	}
	p.Skipped += max(s.Skipped, 0)
	p.MaxGap = max(p.MaxGap, at.Sub(p.Last))
	p.Last = at
	return true
}

// RecordResearchCoverage accepts bounded batches of individual observations,
// used e.g. to import a known series. Live recorders instead atomically submit
// closed aggregates; the same upsert and reader semantics apply to both.
func (s *Store) RecordResearchCoverage(ctx context.Context, samples []ResearchCoverageSample) error {
	if len(samples) > ResearchCoverageMaxBatch {
		return fmt.Errorf("research coverage: %d samples exceeds batch bound %d", len(samples), ResearchCoverageMaxBatch)
	}
	brackets := make([]ResearchCoverageBracket, 0, len(samples))
	for _, sample := range samples {
		var b ResearchCoverageBracket
		if b.Observe(sample) {
			brackets = append(brackets, b)
		}
	}
	return s.recordResearchCoverageBrackets(ctx, brackets)
}

// RecordClosedResearchCoverage persists every observation of a finished live
// bucket or none of them. Do not publish a healthy prefix of an open bucket.
func (s *Store) RecordClosedResearchCoverage(ctx context.Context, bracket ResearchCoverageBracket) error {
	if bracket.point.Samples == 0 {
		return nil
	}
	return s.recordResearchCoverageBrackets(ctx, []ResearchCoverageBracket{bracket})
}

func (s *Store) recordResearchCoverageBrackets(ctx context.Context, brackets []ResearchCoverageBracket) error {
	if len(brackets) == 0 {
		return nil
	}
	if err := s.ensureResearchCoverage(ctx); err != nil {
		return err
	}
	const upsert = `INSERT INTO research_coverage
(bucket, source, epoch, samples, failures, skipped, first_at, last_at, max_gap, recorder, restarts, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
ON CONFLICT(bucket, source, epoch) DO UPDATE SET
  samples = research_coverage.samples + excluded.samples,
  failures = research_coverage.failures + excluded.failures,
  skipped = research_coverage.skipped + excluded.skipped,
  restarts = research_coverage.restarts +
    CASE WHEN research_coverage.recorder != excluded.recorder THEN 1 ELSE 0 END,
  max_gap = MAX(research_coverage.max_gap, excluded.max_gap,
    CASE WHEN research_coverage.last_at > 0 AND excluded.first_at > research_coverage.last_at
         THEN excluded.first_at - research_coverage.last_at ELSE 0 END),
  first_at = MIN(research_coverage.first_at, excluded.first_at),
  last_at = MAX(research_coverage.last_at, excluded.last_at),
  recorder = excluded.recorder,
  updated_at = excluded.updated_at`
	return s.WithTxContext(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, upsert)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, b := range brackets {
			p := b.point
			if !validResearchCoverageSource(p.Source) {
				return ErrResearchCoverageSource
			}
			epoch, _ := NormalizeResearchTag(p.Epoch)
			recorder := b.recorder
			if len(recorder) > 64 {
				recorder = recorder[:64]
			}
			if _, err := stmt.ExecContext(ctx, p.Bucket.Unix(), p.Source, epoch, p.Samples, p.Failures, p.Skipped,
				p.First.Unix(), p.Last.Unix(), int64(p.MaxGap/time.Second), recorder, formatFixedUTC(time.Now())); err != nil {
				return err
			}
		}
		return nil
	})
}

func researchCoverageBounds(since, until time.Time) (start, end int64, err error) {
	since, until = since.UTC(), until.UTC()
	if !until.After(since) || until.Sub(since) > ResearchCoverageMaxWindow {
		return 0, 0, ErrResearchCoverageWindow
	}
	if since.Unix()%ResearchCoverageBucketSeconds != 0 || until.Unix()%ResearchCoverageBucketSeconds != 0 {
		return 0, 0, ErrResearchCoverageWindow
	}
	return since.Unix(), until.Unix(), nil
}

// ResearchCoverageBetween returns the raw compact buckets in [since, until).
// Callers align to ResearchCoverageBucket; the result is bounded by the 7 day
// ceiling (4032 rows at most for both sources).
func (s *Store) ResearchCoverageBetween(ctx context.Context, since, until time.Time) ([]ResearchCoveragePoint, error) {
	start, end, err := researchCoverageBounds(since, until)
	if err != nil {
		return nil, err
	}
	if err := s.ensureResearchCoverage(ctx); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT bucket, source, epoch, samples, failures, skipped, first_at, last_at, max_gap, restarts
FROM research_coverage WHERE bucket>=? AND bucket<? ORDER BY bucket, source, epoch`, start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResearchCoveragePoint
	for rows.Next() {
		var bucket, first, last, maxGap int64
		var source, epoch string
		var samples, failures, skipped, restarts int
		if err := rows.Scan(&bucket, &source, &epoch, &samples, &failures, &skipped, &first, &last, &maxGap, &restarts); err != nil {
			return nil, err
		}
		out = append(out, ResearchCoveragePoint{
			Bucket: time.Unix(bucket, 0).UTC(), Source: models.Source(source), Epoch: epoch,
			Samples: samples, Failures: failures, Skipped: skipped,
			First: time.Unix(first, 0).UTC(), Last: time.Unix(last, 0).UTC(),
			MaxGap: time.Duration(maxGap) * time.Second, Restarts: restarts,
		})
	}
	return out, rows.Err()
}

// ResearchCoverageEpoch returns whether every bucket in the aligned window has
// exactly one strictly complete row, and the single epoch those rows carry.
// When SHARDLURE_RESEARCH_EPOCH is set, only that declared epoch counts, so a
// window on the far side of an epoch change is not silently comparable.
func (s *Store) ResearchCoverageEpoch(ctx context.Context, source models.Source, since, until time.Time) (epoch string, covered bool, err error) {
	if !validResearchCoverageSource(source) {
		return "", false, ErrResearchCoverageSource
	}
	start, end, err := researchCoverageBounds(since, until)
	if err != nil {
		return "", false, err
	}
	points, err := s.ResearchCoverageBetween(ctx, since, until)
	if err != nil {
		return "", false, err
	}
	byBucket := make(map[int64][]ResearchCoveragePoint, int((end-start)/ResearchCoverageBucketSeconds))
	for _, point := range points {
		if point.Source != source {
			continue
		}
		byBucket[point.Bucket.Unix()] = append(byBucket[point.Bucket.Unix()], point)
	}
	declared := ""
	if tag, ok := NormalizeResearchTag(os.Getenv(ResearchEpochEnv)); ok {
		declared = tag
	}
	first := true
	for bucket := start; bucket < end; bucket += ResearchCoverageBucketSeconds {
		rows := byBucket[bucket]
		if len(rows) != 1 || !rows[0].Complete() {
			return "", false, nil
		}
		if declared != "" && rows[0].Epoch != declared {
			return "", false, nil
		}
		if first {
			epoch = rows[0].Epoch
			first = false
		} else if rows[0].Epoch != epoch {
			return "", false, nil
		}
	}
	return epoch, true, nil
}

// ResearchCoveredCowrie is the strict bool used by behavior comparisons. It
// does not inspect event counts and never treats an empty series as quiet.
func (s *Store) ResearchCoveredCowrie(ctx context.Context, since, until time.Time) (bool, error) {
	_, covered, err := s.ResearchCoverageEpoch(ctx, models.SourceCowrie, since, until)
	return covered, err
}

// ResearchHourActivity is one UTC hour of source-scoped event aggregates.
// Each Cowrie count is distinct eligible sessions within one category; a
// session can appear in several. Unclassified files are a data-quality count.
type ResearchHourActivity struct {
	Start           time.Time
	Cowrie          ResearchHourSessions
	JournalAccepted int64
}

// ResearchHourSessions keeps snapshot semantics separate from the historical
// WindowActivity Download count, which includes other kinds of file event.
type ResearchHourSessions struct {
	Connected, Accepted, Commands, Tunnels      int64
	Uploads, NetworkDownloads, DownloadFailures int64
	Redirects, StdinWrites, UnclassifiedFiles   int64
}

// ResearchHourActivityBetween applies the same eligibility and exact-time
// window as before, but uses the weekly report's file evidence classifier.
// Only the manifest caller can decide whether an absent hour was covered.
func (s *Store) ResearchHourActivityBetween(ctx context.Context, since, until time.Time) ([]ResearchHourActivity, error) {
	since, until = since.UTC(), until.UTC()
	if !until.After(since) || until.Sub(since) > ResearchCoverageMaxWindow {
		return nil, ErrResearchCoverageWindow
	}
	// This is a time-window aggregate, not a session lookup: don't let the
	// low-selectivity source prefix send SQLite through all Cowrie history.
	predicate := "(+" + cowrieActivityScope + " AND kind IN ('connect','accepted','command','file_upload','file_download','tunnel'))" +
		" OR (+source='journal' AND kind='accepted')"
	// Do not carry unrelated raw log bodies through the time window. For an
	// upload the normalized kind already suffices; only downloads need raw.
	window, args := globalEventTimeBranches("id,source,kind,session_id,CASE WHEN kind='file_download' THEN raw END AS raw", &since, predicate, nil)
	rows, err := s.db.QueryContext(ctx, `SELECT substr(exact_ts,1,13) AS hour,
		CASE WHEN source='journal' THEN 'journal_accepted'
		     WHEN kind IN ('file_upload','file_download') THEN `+fileActivityKindSQL+`
		     ELSE kind END AS signal,
		COUNT(DISTINCT CASE WHEN source='journal' THEN id ELSE session_id END)
		FROM (`+window+`) e WHERE exact_ts<? GROUP BY hour,signal ORDER BY hour,signal`,
		append(args, formatFixedUTC(until))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResearchHourActivity
	var previous string
	for rows.Next() {
		var hour, signal string
		var n int64
		if err := rows.Scan(&hour, &signal, &n); err != nil {
			return nil, err
		}
		if len(out) == 0 || hour != previous {
			start, err := time.Parse("2006-01-02T15", hour)
			if err != nil {
				return nil, fmt.Errorf("research activity hour %q: %w", hour, err)
			}
			out = append(out, ResearchHourActivity{Start: start})
			previous = hour
		}
		item := &out[len(out)-1]
		switch signal {
		case "connect":
			item.Cowrie.Connected = n
		case "accepted":
			item.Cowrie.Accepted = n
		case "command":
			item.Cowrie.Commands = n
		case "tunnel":
			item.Cowrie.Tunnels = n
		case "upload":
			item.Cowrie.Uploads = n
		case "download":
			item.Cowrie.NetworkDownloads = n
		case "download_failed":
			item.Cowrie.DownloadFailures = n
		case "redirect":
			item.Cowrie.Redirects = n
		case "stdin":
			item.Cowrie.StdinWrites = n
		case "unknown":
			item.Cowrie.UnclassifiedFiles = n
		case "journal_accepted":
			item.JournalAccepted = n
		default:
			return nil, errors.New("research hour: unsupported activity class")
		}
	}
	return out, rows.Err()
}

// PruneResearchCoverage removes buckets older than cutoff. The series is tiny
// (two sources, 288 buckets/day), so one bounded DELETE is enough.
func (s *Store) PruneResearchCoverage(ctx context.Context, cutoff time.Time) error {
	if err := s.ensureResearchCoverage(ctx); err != nil {
		return err
	}
	return s.WithTxContext(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM research_coverage WHERE bucket<?`, researchCoverageBucketStart(cutoff))
		return err
	})
}

func (s *Store) execWriteContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.db.ExecContext(ctx, query, args...)
}

// NormalizeResearchTag accepts only a bounded operator-written identity tag.
// Empty or unsafe values are unknown; nothing is hashed, serialized or inferred
// from local configuration.
func NormalizeResearchTag(raw string) (string, bool) {
	tag := strings.TrimSpace(raw)
	if tag == "" || len(tag) > 64 {
		return "", false
	}
	for i := range len(tag) {
		c := tag[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return "", false
		}
	}
	return tag, true
}

// ResearchDeployment identifies this sensor for an aggregate manifest. Sensor
// ID, epoch, profile and the actual Cowrie version are explicit operator tags;
// only the collector build version comes from build info. Empty fields mean
// unknown and must not be synthesized by a caller.
type ResearchDeployment struct {
	SensorID, Epoch, Profile string
	// Version is the ShardLure collector build; CowrieVersion is the actual
	// pinned honeypot version from explicit operator metadata. They are never
	// conflated.
	Version       string
	CowrieVersion string
}

func (d ResearchDeployment) Complete() bool {
	return d.SensorID != "" && d.Epoch != "" && d.Profile != "" && d.CowrieVersion != ""
}

// ResearchDeploymentMeta reads the explicit deployment tags once per call.
func ResearchDeploymentMeta() ResearchDeployment {
	var d ResearchDeployment
	if tag, ok := NormalizeResearchTag(os.Getenv(ResearchSensorIDEnv)); ok {
		d.SensorID = tag
	}
	if tag, ok := NormalizeResearchTag(os.Getenv(ResearchEpochEnv)); ok {
		d.Epoch = tag
	}
	if tag, ok := NormalizeResearchTag(os.Getenv(ResearchProfileEnv)); ok {
		d.Profile = tag
	}
	if tag, ok := NormalizeResearchTag(os.Getenv(ResearchCowrieVersionEnv)); ok {
		d.CowrieVersion = tag
	}
	d.Version = researchBuildVersion()
	return d
}

func researchBuildVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := strings.TrimSpace(info.Main.Version); v != "" && v != "(devel)" {
			if tag, ok := NormalizeResearchVersion(v); ok {
				return tag
			}
		}
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" && len(setting.Value) >= 12 {
				if tag, ok := NormalizeResearchVersion(setting.Value[:12]); ok {
					return tag
				}
			}
		}
	}
	return "unknown"
}

// NormalizeResearchVersion validates a bounded build/version string. It is
// separate from an identity tag because semantic versions may contain '+'.
func NormalizeResearchVersion(raw string) (string, bool) {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > 64 {
		return "", false
	}
	for i := range len(v) {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == '-', c == '+':
		default:
			return "", false
		}
	}
	return v, true
}
