# Local archive alerts

On the dashboard, open **Local archive alerts** or use **Refresh alerts**. The panel requires a configured dashboard token and an authenticated operator; it is not available in tokenless mode. It reads the local archive ledger on demand. It does not contact a provider, submit a hash or sample, send email, or subscribe to push alerts.

* **SFTP handle closed · bytes archived** requires a normal SFTP close on the exact Cowrie file event, an archived capture job with the same verified SHA-256 and size, and a retained archive record. A timeout, lost connection, request, or expected hash alone cannot generate this label. SFTP does not declare a total file length here: this is not proof that the sender transmitted every intended byte.
* **First archived hash** means the first retained Cowrie archive record for a SHA-256, in archive insertion order. The check looks beyond the display window. It excludes quarantine fetches, unverified hashes, and empty captures. It describes local bytes, not whether they are malicious. Purging older records can change which retained record is first.

Each row shows archive time, byte count and SHA-256. One archive may have both labels. To keep refreshes bounded, the panel shows up to 20 matching rows among the newest 256 eligible Cowrie archive records. It does not claim that the underlying file still exists or has been rehashed since it was archived. The read-only endpoint is `GET /api/archive-signals` and exposes no source IP, session ID, path or URL.

Upgrading an existing database builds two partial indexes on first artifact
access. On a large history, back up the database and schedule the first start
or artifact access when a one-time index build can run without competing with
live ingest. A first request can time out while the indexes are being built.
