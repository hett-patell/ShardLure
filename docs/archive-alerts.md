# Local archive alerts

On the dashboard, open **Local archive alerts** or use **Refresh alerts**. The panel requires a configured dashboard token and an authenticated operator; it is not available in tokenless mode. It reads the local archive ledger on demand. It does not contact a provider, submit a hash or sample, send email, or subscribe to push alerts.

* **SFTP handle closed · bytes archived** requires a normal SFTP close on the exact Cowrie file event and agreement between that event’s reported SHA-256, the expected and resulting job hashes, and its epoch-zero archive receipt. The result size and path must also match the receipt. A timeout, lost connection, request, or expected hash alone cannot generate this label. SFTP does not declare a total file length here: this is not proof that the sender transmitted every intended byte.
* **First archived hash** means the first retained Cowrie archive record for a SHA-256, in archive insertion order. The check looks beyond the display window and includes epoch-zero records from both file events and Cowrie download-directory reconciliation. It excludes quarantine fetches, later fetch epochs, invalid hashes and empty captures. The hourly and seven-day yield reports use the same records but assign a digest to its earliest archive timestamp, which can differ from insertion order. It describes local bytes, not whether they are malicious. Purging older records can change which retained record is first.

Each row shows archive time, byte count and SHA-256. One archive may have both labels. To keep refreshes bounded, the panel shows up to 20 matching rows among the newest 256 eligible Cowrie archive records. It does not claim that the underlying file still exists or has been rehashed since it was archived. The read-only endpoint is `GET /api/archive-signals` and exposes no source IP, session ID, path or URL.

Upgrading an existing database adds two partial indexes in one transaction on
the first writable artifact access. The old indexes remain, if present, so
older readers still work; upgraded databases may use more index storage.
Read-only weekly reports do not build indexes. For a large history, back up
the database and schedule the index build when it won’t compete with live
ingest. A first request can time out while the indexes are being built.
