package store

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

// ReportEvidenceRow folds observations with identical classification inputs.
// Event carries the representative fields and the minimum ID (first banner).
type ReportEvidenceRow struct {
	Event              models.Event
	First, Last        time.Time
	Count, RecentCount int
}

// IterateReportEvidenceBatch groups direct evidence by IP, source, and username.
// The result is borrowed during fn. For a large pool a single time-indexed
// pass costs less than revisiting the entire history of each target by IP.
func (s *Store) IterateReportEvidenceBatch(ctx context.Context, ips []string, since, recentSince, until time.Time, fn func(*ReportEvidenceRow)) error {
	for len(ips) != 0 {
		n := min(len(ips), reportIPLimit)
		if err := s.reportEvidencePage(ctx, ips[:n], since, recentSince, until, fn); err != nil {
			return err
		}
		ips = ips[n:]
	}
	return ctx.Err()
}

const reportEvidenceColumns = "id, src_ip, source, username, kind, ssh_client, command, sha256"
const reportEvidenceTime = "(CASE WHEN ts_unix_ns IS NULL THEN " + legacyEventTimeSQL + " ELSE ts END)"

func reportEvidenceQuery(ips []string, byTime bool) string {
	var params strings.Builder
	for i := range ips {
		if i != 0 {
			params.WriteByte(',')
		}
		params.WriteByte('?')
		params.WriteString(strconv.Itoa(i + 4))
	}
	filter := "src_ip IN (" + params.String() + ") AND actor_id<>'' AND source IN ('journal','cowrie')"
	var scoped string
	if byTime {
		// The native side seeks both bounds. Legacy normalization is separate
		// so sparse pre-v20 rows don't turn an indexed range into a CASE scan.
		scoped = "SELECT " + reportEvidenceColumns + ",ts AS observed FROM events INDEXED BY idx_events_ts " +
			"WHERE ts_unix_ns IS NOT NULL AND ts BETWEEN ?1 AND ?2 AND " + filter +
			" UNION ALL SELECT " + reportEvidenceColumns + "," + legacyEventTimeSQL + " AS observed FROM events INDEXED BY idx_events_legacy_ts " +
			"WHERE ts_unix_ns IS NULL AND " + filter + " AND " + legacyEventTimeSQL + " BETWEEN ?1 AND ?2"
	} else {
		scoped = "SELECT " + reportEvidenceColumns + "," + reportEvidenceTime + " AS observed FROM events INDEXED BY idx_events_ip " +
			"WHERE " + filter + " AND " + reportEvidenceTime + " BETWEEN ?1 AND ?2"
	}
	return "WITH observed_events AS (" + scoped + `) SELECT
src_ip, source, COALESCE(username,'') COLLATE BINARY,
CASE WHEN source='cowrie' THEN kind ELSE '' END,
COALESCE(CASE WHEN source='cowrie' THEN ssh_client END,''),
COALESCE(CASE WHEN source='cowrie' AND kind='command' THEN command END,''),
COALESCE(CASE WHEN source='cowrie' THEN sha256 END,''),
MIN(id), MIN(observed), MAX(observed), COUNT(*), SUM(observed >= ?3)
FROM observed_events GROUP BY 1,2,3,4,5,6,7 ORDER BY 1,2 DESC,3`
}

func (s *Store) reportEvidencePage(ctx context.Context, ips []string, since, recentSince, until time.Time, fn func(*ReportEvidenceRow)) error {
	args := make([]any, 0, len(ips)+3)
	args = append(args, formatFixedUTC(since), formatFixedUTC(until), formatFixedUTC(recentSince))
	for _, ip := range ips {
		args = append(args, ip)
	}
	// Single-IP and explicitly selected batches (up to 15) stay IP-scoped.
	rows, err := s.db.QueryContext(ctx, reportEvidenceQuery(ips, len(ips) > 15), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var r ReportEvidenceRow
	e := &r.Event
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		var first, last string
		if err := rows.Scan(&e.SrcIP, &e.Source, &e.Username, &e.Kind, &e.SSHClient, &e.Command, &e.SHA256, &e.ID, &first, &last, &r.Count, &r.RecentCount); err != nil {
			return err
		}
		r.First, err = parseTime(first)
		if err != nil {
			return err
		}
		r.Last = r.First
		if first != last {
			r.Last, err = parseTime(last)
			if err != nil {
				return err
			}
		}
		fn(&r)
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return rows.Err()
}

const reportIPLimit = 1000

// ReportingIPs selects actual addresses, not cluster representatives. A quiet
// primary must neither hide nor vouch for its active cluster-mate. Rank recent
// volume first, then seven-day volume so a paused source remains discoverable.
func (s *Store) ReportingIPs(ctx context.Context, now time.Time, limit int) ([]string, error) {
	if limit <= 0 || limit > reportIPLimit {
		limit = reportIPLimit
	}
	since := now.Add(-ReportPoolMaxAge)
	window, args := globalEventTimeBranches("src_ip,actor_id,source", &since, "", nil)
	rows, err := s.db.QueryContext(ctx, `SELECT src_ip FROM (`+window+`)
WHERE exact_ts<=? AND actor_id<>'' AND src_ip<>'' AND source IN ('journal','cowrie')
GROUP BY src_ip ORDER BY SUM(exact_ts>=?) DESC, COUNT(*) DESC, src_ip LIMIT ?`,
		append(args, formatFixedUTC(now), formatFixedUTC(now.Add(-RecentRateWindow)), limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		ips = append(ips, ip)
	}
	return ips, rows.Err()
}
