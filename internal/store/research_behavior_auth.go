package store

import (
	"context"
	"errors"
	"time"
)

// ResearchAuthBucket is one bounded hourly failed-authentication aggregate by
// source, source address and TARGET CATEGORY. Usernames are reduced to the
// category in SQL and passwords are never selected; the caller aggregates
// locally and must not serialise SrcIP.
//
// The source stays separate on purpose: host sshd (journal) and decoy Cowrie
// traffic have different denominators and configs, so adding them would make a
// wave look broader than either observation.
type ResearchAuthBucket struct {
	Source   string
	Hour     time.Time
	SrcIP    string
	Category string
	Events   int
	BadUsers int
	BadPass  int
	BadKeys  int
}

const researchAuthBucketCap = 20000

var errResearchAuthWindow = errors.New("research auth: invalid window")

// researchAuthCategorySQL is a fixed, small taxonomy over the username column.
// It deliberately returns a coarse category rather than the credential, so the
// review view can describe overlap without exporting usernames. Unknown names
// stay "other"; an empty username is "unknown".
const researchAuthCategorySQL = `CASE
  WHEN username IS NULL OR username='' THEN 'unknown'
  WHEN lower(username) IN ('root','admin','administrator','sysadmin','toor') THEN 'privileged'
  WHEN lower(username) IN ('user','test','guest','ubuntu','pi','support','ftp','ftpuser','anonymous') THEN 'generic'
  WHEN lower(username) IN ('cisco','ubnt','ubiquiti','mikrotik','router','vyos','huawei') THEN 'network_device'
  WHEN lower(username) IN ('postgres','oracle','mysql','sql','mongodb','redis','elasticsearch') THEN 'database'
  WHEN lower(username) IN ('git','jenkins','deploy','backup','ansible','docker','kubernetes','k8s','ci','gitlab') THEN 'service_account'
  WHEN lower(username) LIKE '%miner%' OR lower(username) LIKE '%xmr%' OR lower(username) LIKE '%monero%' THEN 'crypto'
  ELSE 'other'
END`

// ResearchAuthBuckets aggregates raw failed-auth records per hour, source
// address and target category. The counted population is invalid_user +
// failed_password + failed_publickey; these are records, not deduplicated
// "attempts", and accepted logins are absent rather than treated as benign
// evidence.
//
// The caller passes a bounded limit (default 20k grouped rows). A very large
// spray can hit it; the returned true/false second value says whether the cap
// was reached so the UI can disclose incomplete aggregation instead of
// presenting a truncated spread as complete.
func (s *Store) ResearchAuthBuckets(ctx context.Context, since, until time.Time, limit int) ([]ResearchAuthBucket, bool, error) {
	if !since.Before(until) {
		return nil, false, errResearchAuthWindow
	}
	if limit <= 0 || limit > researchAuthBucketCap {
		limit = researchAuthBucketCap
	}
	// actor_id<>'': journal prepareEvent drops configured admin events before
	// stamping, and Cowrie's AssignCowrieActorIDs leaves admin addresses blank.
	// Blank therefore means admin or unstamped evidence, never a normal actor.
	const pred = `source IN ('journal','cowrie')
  AND kind IN ('failed_password','invalid_user','failed_publickey')
  AND src_ip<>'' AND actor_id<>''`
	window, args := globalEventTimeBranches("source,kind,src_ip,username", &since, pred, nil)
	query := `WITH w AS (` + window + `)
SELECT source, substr(exact_ts,1,13)||':00:00Z' AS hour, src_ip,
  ` + researchAuthCategorySQL + ` AS category,
  COUNT(*),
  SUM(CASE WHEN kind='invalid_user' THEN 1 ELSE 0 END),
  SUM(CASE WHEN kind='failed_password' THEN 1 ELSE 0 END),
  SUM(CASE WHEN kind='failed_publickey' THEN 1 ELSE 0 END)
FROM w
WHERE exact_ts<? 
GROUP BY source, hour, src_ip, category
ORDER BY hour ASC, source ASC, src_ip ASC, category ASC
LIMIT ?`
	rows, err := s.db.QueryContext(ctx, query, append(args, formatFixedUTC(until), limit+1)...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := make([]ResearchAuthBucket, 0, 256)
	truncated := false
	for rows.Next() {
		if len(out) == limit {
			truncated = true
			break
		}
		var b ResearchAuthBucket
		var hour string
		if err := rows.Scan(&b.Source, &hour, &b.SrcIP, &b.Category, &b.Events, &b.BadUsers, &b.BadPass, &b.BadKeys); err != nil {
			return nil, false, err
		}
		b.Hour, err = time.Parse(time.RFC3339, hour)
		if err != nil {
			return nil, false, err
		}
		b.Hour = b.Hour.UTC()
		out = append(out, b)
	}
	return out, truncated, rows.Err()
}
