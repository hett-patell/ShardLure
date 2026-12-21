package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
)

// ListenerBindState records a local observation. No state asserts external
// reachability or that a remote peer completed an SSH handshake.
type ListenerBindState int

const (
	ListenerBindUnknown ListenerBindState = iota
	ListenerBindUnbound
	ListenerBindUnverified // kernel LISTEN entry, Cowrie ownership not established
	ListenerBindVerified   // exact configured bind and verified Cowrie socket owner
)

type ListenerHealthSample struct {
	At                          time.Time
	Port                        int
	State                       ListenerBindState
	Epoch, Recorder, Generation string // local fences, never exported
}

const listenerHealthDDL = `CREATE TABLE IF NOT EXISTS listener_health (
 bucket INTEGER NOT NULL, port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
 state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 3), epoch TEXT NOT NULL,
 recorder TEXT NOT NULL, generation TEXT NOT NULL, samples INTEGER NOT NULL,
 first_at INTEGER NOT NULL, last_at INTEGER NOT NULL, max_gap INTEGER NOT NULL,
 mixed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(bucket,port)
) WITHOUT ROWID`

var errListenerHealthSample = errors.New("listener health: invalid sample or batch")

func listenerHealthFenceValid(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-' || r == '_')
	}) == -1
}

// RecordListenerHealth stores one bracket per five minutes/port. A change of
// recorder, deployed endpoint, service invocation or result invalidates the
// whole bracket even if later observations are good again.
func (s *Store) RecordListenerHealth(ctx context.Context, samples []ListenerHealthSample) error {
	if len(samples) == 0 {
		return nil
	}
	return s.RecordClosedListenerHealth(ctx, [][]ListenerHealthSample{samples}, false)
}

// At ten-second cadence a 5-minute bracket normally has about 30 groups.
// Bound both write work and pending memory even on clock anomalies or a
// burst of sampler ticks.
const (
	ListenerHealthMaxGroups = 64
	ListenerHealthMaxPorts  = 9 // managed primary plus up to eight optional endpoints
)

// RecordClosedListenerHealth commits a whole bracket in one transaction. A
// failed later group must roll back the earlier ones, including any sample
// within the closing-edge grace that otherwise might already certify a port.
// uncertain invalidates known rows without inventing a time or configured port
// for a probe whose evidence was unavailable or straddled the UTC boundary.
func (s *Store) RecordClosedListenerHealth(ctx context.Context, groups [][]ListenerHealthSample, uncertain bool) error {
	if len(groups) == 0 {
		return nil
	}
	if len(groups) > ListenerHealthMaxGroups {
		return errListenerHealthSample
	}
	var bucket int64
	for index, samples := range groups {
		if len(samples) == 0 || len(samples) > ListenerHealthMaxPorts {
			return errListenerHealthSample
		}
		tick := samples[0].At.UTC().Unix()
		if index == 0 {
			bucket = researchCoverageBucketStart(samples[0].At)
		}
		if tick <= 0 || researchCoverageBucketStart(samples[0].At) != bucket {
			return errListenerHealthSample
		}
		var ports [ListenerHealthMaxPorts]int
		for i, x := range samples {
			if x.At.UTC().Unix() != tick || x.Port < 1 || x.Port > 65535 ||
				x.State < ListenerBindUnknown || x.State > ListenerBindVerified ||
				!listenerHealthFenceValid(x.Recorder) || !listenerHealthFenceValid(x.Generation) ||
				x.State == ListenerBindVerified && x.Generation == "unavailable" ||
				slices.Contains(ports[:i], x.Port) {
				return errListenerHealthSample
			}
			ports[i] = x.Port
		}
	}
	if err := s.ensureCoverageTable(ctx, &s.listenerHealthReady, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, listenerHealthDDL)
		return err
	}); err != nil {
		return err
	}
	const upsert = `INSERT INTO listener_health(bucket,port,state,epoch,recorder,generation,samples,first_at,last_at,max_gap,mixed)
 VALUES(?,?,?,?,?,?,1,?,?,0,?)
 ON CONFLICT(bucket,port) DO UPDATE SET
 samples=listener_health.samples+CASE WHEN excluded.last_at>listener_health.last_at THEN 1 ELSE 0 END,
 mixed=MAX(listener_health.mixed, excluded.mixed, excluded.state<>listener_health.state OR excluded.epoch<>listener_health.epoch
  OR excluded.recorder<>listener_health.recorder OR excluded.generation<>listener_health.generation
  OR excluded.last_at<listener_health.last_at),
 max_gap=MAX(listener_health.max_gap,excluded.last_at-listener_health.last_at),
 last_at=MAX(listener_health.last_at,excluded.last_at)`
	return s.WithTxContext(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, upsert)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, samples := range groups {
			tick := samples[0].At.UTC().Unix()
			for _, x := range samples {
				epoch, _ := NormalizeResearchTag(x.Epoch)
				if _, err := stmt.ExecContext(ctx, bucket, x.Port, x.State, epoch, x.Recorder, x.Generation, tick, tick, uncertain); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// PruneListenerHealth does not create a series. The UTC cutoff is well outside
// the current sampling windows when the runtime runs periodic maintenance.
func (s *Store) PruneListenerHealth(ctx context.Context, cutoff time.Time) error {
	present, err := snapshotTablePresent(ctx, s.db, "listener_health")
	if err != nil || !present {
		return err
	}
	return s.WithTxContext(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "DELETE FROM listener_health WHERE bucket<?", researchCoverageBucketStart(cutoff))
		return err
	})
}

type IntelYieldListenerHealth struct {
	SeriesAvailable      bool                     `json:"series_available"`
	BucketSeconds        int                      `json:"bucket_seconds"`
	SharedHealthyBuckets int                      `json:"shared_healthy_buckets"`
	Ports                []IntelYieldListenerPort `json:"ports"`
}

type IntelYieldListenerPort struct {
	Port                     int    `json:"port"`
	SampledConfiguredBuckets int    `json:"sampled_configured_buckets"`
	ObservedBoundBuckets     int    `json:"observed_bound_buckets"`
	VerifiedBoundBuckets     int    `json:"verified_bound_buckets"`
	HealthyBuckets           int    `json:"healthy_buckets"`
	UnboundBuckets           int    `json:"unbound_buckets"`
	UnknownBuckets           int    `json:"unknown_buckets"`
	SharedConnectedSessions  *int64 `json:"shared_connected_sessions"`
}

type listenerCollectorFence struct{ epoch, recorder string }

// readIntelYieldListenerHealth joins only bracketed listener samples to a
// bracketed read of this collector and epoch. A restart remains unknown.
// Shared windows require at least two ports sampled during the report window
// and a verified, collector-covered bucket for *every* such port.
func readIntelYieldListenerHealth(ctx context.Context, tx *sql.Tx, start, end time.Time, covered map[int64]listenerCollectorFence) (IntelYieldListenerHealth, []int64, error) {
	out := IntelYieldListenerHealth{BucketSeconds: ResearchCoverageBucketSeconds, Ports: []IntelYieldListenerPort{}}
	present, err := snapshotTablePresent(ctx, tx, "listener_health")
	if err != nil || !present {
		return out, nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT bucket,port,state,epoch,recorder,generation,samples,first_at,last_at,max_gap,mixed
 FROM listener_health WHERE bucket>=? AND bucket<? ORDER BY bucket,port`, start.Unix(), end.Unix())
	if err != nil {
		return out, nil, err
	}
	defer rows.Close()
	out.SeriesAvailable = true
	n := int(end.Sub(start) / ResearchCoverageBucket)
	perPort := make(map[int]*IntelYieldListenerPort)
	common := make(map[int64]int)
	for rows.Next() {
		var at, first, last, maxGap int64
		var port, samples, mixed int
		var state ListenerBindState
		var epoch, recorder, generation string
		if err := rows.Scan(&at, &port, &state, &epoch, &recorder, &generation, &samples, &first, &last, &maxGap, &mixed); err != nil {
			return out, nil, err
		}
		if at%ResearchCoverageBucketSeconds != 0 || port < 1 || port > 65535 {
			continue
		}
		p := perPort[port]
		if p == nil {
			p = &IntelYieldListenerPort{Port: port, UnknownBuckets: n}
			perPort[port] = p
		}
		p.SampledConfiguredBuckets++
		if mixed != 0 || maxGap <= 0 || maxGap > int64(ResearchCoverageMaxSampleGap/time.Second) ||
			!listenerHealthFenceValid(recorder) || !listenerHealthFenceValid(generation) ||
			state == ListenerBindVerified && generation == "unavailable" {
			continue
		}
		point := ResearchCoveragePoint{Bucket: time.Unix(at, 0).UTC(), Samples: samples,
			First: time.Unix(first, 0).UTC(), Last: time.Unix(last, 0).UTC(), MaxGap: time.Duration(maxGap) * time.Second}
		if !point.Complete() {
			continue
		}
		switch state {
		case ListenerBindUnbound:
			p.UnboundBuckets++
			p.UnknownBuckets--
		case ListenerBindUnverified:
			p.ObservedBoundBuckets++
		case ListenerBindVerified:
			p.ObservedBoundBuckets++
			p.VerifiedBoundBuckets++
			p.UnknownBuckets--
			if fence, ok := covered[at]; ok && fence.epoch == epoch && fence.recorder == recorder {
				p.HealthyBuckets++
				common[at]++
			}
		}
	}
	if err := rows.Err(); err != nil {
		return out, nil, err
	}
	for _, p := range perPort {
		out.Ports = append(out.Ports, *p)
	}
	slices.SortFunc(out.Ports, func(a, b IntelYieldListenerPort) int { return a.Port - b.Port })
	var shared []int64
	if len(perPort) >= 2 {
		for at, count := range common {
			if count == len(perPort) {
				shared = append(shared, at)
			}
		}
	}
	slices.Sort(shared)
	out.SharedHealthyBuckets = len(shared)
	return out, shared, nil
}
