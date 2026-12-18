package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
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

	// Explicit deployment metadata. Every value is a bounded operator-written
	// tag; none is derived from hostname, configuration content or a secret.
	ResearchSensorSchema     = "shardlure.research.sensor/v1"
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

// ensureResearchCoverage creates the optional series once per Store. An
// existing database pays no DDL until the recorder first runs.
func (s *Store) ensureResearchCoverage() error {
	s.onceResearchCoverage.Do(func() {
		if _, err := s.execWrite(researchCoverageTable); err != nil {
			s.errResearchCoverage = err
			return
		}
		for _, column := range researchCoverageColumns {
			exists, err := s.columnExists("research_coverage", column.name)
			if err != nil {
				s.errResearchCoverage = err
				return
			}
			if !exists {
				if _, err := s.execWrite(column.ddl); err != nil {
					s.errResearchCoverage = err
					return
				}
			}
		}
		_, s.errResearchCoverage = s.execWrite(researchCoverageIndex)
	})
	return s.errResearchCoverage
}

func researchCoverageBucketStart(t time.Time) int64 {
	return t.UTC().Unix() / ResearchCoverageBucketSeconds * ResearchCoverageBucketSeconds
}

func validResearchCoverageSource(source models.Source) bool {
	return source == models.SourceCowrie || source == models.SourceJournal
}

// RecordResearchCoverage upserts a bounded batch into the compact series. The
// max_gap update uses the previous last sample in the same bucket/epoch, so one
// missing stretch is preserved even when the following sample is good.
func (s *Store) RecordResearchCoverage(ctx context.Context, samples []ResearchCoverageSample) error {
	if len(samples) == 0 {
		return nil
	}
	if len(samples) > ResearchCoverageMaxBatch {
		return fmt.Errorf("research coverage: %d samples exceeds batch bound %d", len(samples), ResearchCoverageMaxBatch)
	}
	if err := s.ensureResearchCoverage(); err != nil {
		return err
	}
	const upsert = `INSERT INTO research_coverage
(bucket, source, epoch, samples, failures, skipped, first_at, last_at, max_gap, recorder, restarts, updated_at)
VALUES (?, ?, ?, 1, ?, ?, ?, ?, 0, ?, 0, ?)
ON CONFLICT(bucket, source, epoch) DO UPDATE SET
  samples = research_coverage.samples + 1,
  failures = research_coverage.failures + excluded.failures,
  skipped = research_coverage.skipped + excluded.skipped,
  restarts = research_coverage.restarts +
    CASE WHEN research_coverage.recorder != excluded.recorder THEN 1 ELSE 0 END,
  max_gap = MAX(research_coverage.max_gap,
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
		for _, sample := range samples {
			if sample.At.IsZero() {
				continue
			}
			if !validResearchCoverageSource(sample.Source) {
				return ErrResearchCoverageSource
			}
			epoch := sample.Epoch
			if tag, ok := NormalizeResearchTag(epoch); ok {
				epoch = tag
			} else {
				epoch = ""
			}
			at := sample.At.UTC().Unix()
			failures := 0
			if !sample.OK {
				failures = 1
			}
			recorder := sample.Recorder
			if len(recorder) > 64 {
				recorder = recorder[:64]
			}
			skipped := sample.Skipped
			if skipped < 0 {
				skipped = 0
			}
			if _, err := stmt.ExecContext(ctx, researchCoverageBucketStart(sample.At), sample.Source, epoch,
				failures, skipped, at, at, recorder, formatFixedUTC(time.Now())); err != nil {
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
	if err := s.ensureResearchCoverage(); err != nil {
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

// ResearchHourActivity is one UTC hour of source-scoped event aggregates. A
// session is counted once per hour for each signal it contributed to.
type ResearchHourActivity struct {
	Start           time.Time
	Cowrie          CowrieActivity
	JournalAccepted int
}

// ResearchHourActivityBetween groups the same eligible signals as
// WindowActivityBetween into UTC hours using the exact event time column. It is
// a bounded aggregate for the coverage/sensor views; zeros mean a covered quiet
// hour, never that an unobserved hour was quiet.
func (s *Store) ResearchHourActivityBetween(ctx context.Context, since, until time.Time) ([]ResearchHourActivity, error) {
	since, until = since.UTC(), until.UTC()
	if !until.After(since) || until.Sub(since) > ResearchCoverageMaxWindow {
		return nil, ErrResearchCoverageWindow
	}
	predicate := "(" + cowrieActivityScope + " AND kind IN ('connect','accepted','command','file_upload','file_download','tunnel'))" +
		" OR (source='journal' AND kind='accepted')"
	window, args := globalEventTimeBranches("source,kind,session_id", &since, predicate, nil)
	rows, err := s.db.QueryContext(ctx, `SELECT substr(exact_ts,1,13) AS hour,
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='connect'),
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='accepted'),
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='command'),
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='file_upload'),
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='file_download'),
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='tunnel'),
		COUNT(*) FILTER (WHERE source='journal')
		FROM (`+window+`) WHERE exact_ts>=? AND exact_ts<? GROUP BY hour ORDER BY hour`,
		append(args, formatFixedUTC(since), formatFixedUTC(until))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResearchHourActivity
	for rows.Next() {
		var hour string
		var item ResearchHourActivity
		if err := rows.Scan(&hour, &item.Cowrie.Connected, &item.Cowrie.Accepted, &item.Cowrie.Commands,
			&item.Cowrie.Upload, &item.Cowrie.Download, &item.Cowrie.Tunnel, &item.JournalAccepted); err != nil {
			return nil, err
		}
		parsed, err := time.Parse("2006-01-02T15", hour)
		if err != nil {
			return nil, fmt.Errorf("research activity hour %q: %w", hour, err)
		}
		item.Start = parsed.UTC()
		out = append(out, item)
	}
	return out, rows.Err()
}

// PruneResearchCoverage removes buckets older than cutoff. The series is tiny
// (two sources, 288 buckets/day), so one bounded DELETE is enough.
func (s *Store) PruneResearchCoverage(ctx context.Context, cutoff time.Time) error {
	if err := s.ensureResearchCoverage(); err != nil {
		return err
	}
	if _, err := s.execWriteContext(ctx, `DELETE FROM research_coverage WHERE bucket<?`, researchCoverageBucketStart(cutoff)); err != nil {
		return err
	}
	return nil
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
