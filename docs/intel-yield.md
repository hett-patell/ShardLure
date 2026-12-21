# Seven-day intel yield

In **Intel → Research → Seven-day intel yield**, run the report for the latest
seven complete UTC days, or select an earlier exclusive end date. Access to
the web report requires configured operator authentication. It does not refresh
itself or start any collection or submission jobs.

The service account can produce the same aggregate JSON from an existing
database (no schema migration, report records, permission changes or provider calls):

```sh
shardlure -config /etc/shardlure/shardlure.yaml intel-yield
shardlure -config /etc/shardlure/shardlure.yaml intel-yield --end-exclusive 2026-12-18
```

The second command reports December 11 through December 17 inclusive in UTC.
Without a date, the end is today's UTC midnight. The report requires schema
30 or newer within the range supported by the binary and never upgrades it.
For a live WAL database,
SQLite still uses its normal shared locks and may need access to its sidecars;
a read-only connection is not a substitute for a verified backup or snapshot.
Run as the owner of the existing sensor database (or use a consistent backup
in a private service-owned directory). Do not copy out only the main
database file while the collector is writing.

## Reading the numbers

- **Access:** Distinct Cowrie session identifiers whose first **retained** connection
  starts in the selected window. A repeated connect does not move an older
  session into this week or its shared-listener comparison. Modes overlap.
  Cowrie admission is access to the decoy, not to the host. Missing recorded activity or an unknown listener is not
  evidence that the client did nothing. Admin OpenSSH isn’t in the Cowrie
  cohort; operator tests driven through Cowrie may still be present.
- **Coverage:** Collector log-read coverage and observed connects by listener
  are different metrics. Neither establishes actual listener uptime or enough
  exposure for an unbiased cross-port comparison.
- **Evidence:** Uploads, shell redirects, shell stdin, downloads and unknown
  origins are separate. Matching an event, its archive job, and its recorded
  archive receipt is a ledger integrity check, **not** a rehash from disk, a
  completed sender intent, or a malware verdict. Protocol observations are
  separate from file events. A receipt can appear later if processing was
  pending when the event arrived.
- **Novelty:** First in remaining archive history, not first ever observed and
  not necessarily new to a provider. Nonempty epoch-zero archives from both
  Cowrie file events and download-directory reconciliation qualify. This
  count is anchored to the earliest retained archive time;
  event outcomes are anchored to event time. Purging older history can change
  these results. The two counts do not form a monotone funnel.
- **Sharing:** Provider ledgers roll up the most recent recorded outcome per
  indicator. They are not an attempt history. Accepted, duplicate and
  unclassified are separate. An initialized ledger with no in-window results
  can show zero; a missing ledger or unavailable analyst verdict is not zero.
  No result is automatically fetched, executed, inferred from an alias, or sent.

Use archived uploads per 1,000 connected sessions to compare capture yield
only when observation coverage is comparable. The numerator is upload events
and the denominator is sessions starting in the window. Those are independent
counts, not the percentage of sessions that uploaded a file. For contribution,
use confirmed new provider acceptances rather than raw archive volume.
