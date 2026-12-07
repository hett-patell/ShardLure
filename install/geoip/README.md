# Keep a local DB-IP City Lite database current

This optional systemd timer manages a local database for `shardlure-live.service` bound to loopback or its Tailscale IPv4 address. It needs Python 3 and curl. It does not enable external per-IP geolocation or change Cowrie.

1. Download a [DB-IP City Lite MMDB](https://db-ip.com/db/download/ip-to-city-lite), decompress it, and verify the SHA1 of the **uncompressed** file against the publisher's page. Install the file outside ShardLure's service-owned data directory:

   ```bash
   sudo install -d -o root -g root -m 0755 /var/lib/shardlure-geoip
   sudo install -o root -g root -m 0644 path/to/downloaded.mmdb /var/lib/shardlure-geoip/geoip-city.mmdb
   ```

   Set `geoip.mmdb` to `/var/lib/shardlure-geoip/geoip-city.mmdb` in `shardlure.yaml`, restart ShardLure, and confirm its dashboard is ready and showing DB-IP attribution. Do not change ownership of ShardLure's data directory.
2. If the dashboard requires a token, save the same token in a root-owned `0600` file at `/etc/shardlure/geoip-ready.token`. Run `sudo systemctl edit shardlure-geoip-update.service` after installing the units in step 3 and before starting the service. Add the `LoadCredential` line below; omit it on a tokenless dashboard. If the dashboard binds a different port, add the `Environment` line with the actual port; otherwise omit it.

   ```ini
   [Service]
   LoadCredential=ready-token:/etc/shardlure/geoip-ready.token
   Environment=SHARDLURE_GEOIP_DASHBOARD_PORT=8080
   ```

   Keep that file in sync if the dashboard token changes. Failed authentication is a failed readiness check, not a reason to swap the database.
3. From the root of the checkout, install the helper and units:

   ```bash
   sudo install -m 0755 install/geoip/shardlure_geoip_update.py /usr/local/sbin/shardlure-geoip-update
   sudo install -m 0644 install/geoip/shardlure-geoip-update.{service,timer} /etc/systemd/system/
   # If needed, add the drop-in from step 2 here.
   sudo systemctl daemon-reload
   sudo systemctl start shardlure-geoip-update.service
   sudo systemctl enable --now shardlure-geoip-update.timer
   systemctl list-timers shardlure-geoip-update.timer
   ```

The persistent timer checks daily at **03:15 UTC**. A same-month or older release is a no-op. The updater validates the publisher's checksum and MMDB metadata, preserves disk headroom for the default 2 GiB capture floor, then restarts only ShardLure if it installs a newer release. If readiness or the mapped-file check fails, it restores the previous MMDB and restarts ShardLure again. See `journalctl -u shardlure-geoip-update.service` for results. The previous database is kept root-only at `/var/lib/shardlure-geoip-update/previous.mmdb`.

To disable checks: `sudo systemctl disable --now shardlure-geoip-update.timer`. The active MMDB is left in place.
