# Keep a local DB-IP City Lite database current

This optional systemd timer is for the standard Linux deployment (`shardlure-live.service`, dashboard port `8080`, bound to loopback or the host's Tailscale IPv4 address). It needs Python 3 and curl. It does not enable external per-IP geolocation or change Cowrie.

1. Download a [DB-IP City Lite MMDB](https://db-ip.com/db/download/ip-to-city-lite), decompress it, and verify the SHA1 of the **uncompressed** file against the publisher's page. Install it as root-owned mode `0644` at `/var/lib/shardlure/geoip-city.mmdb`, under the root-owned standard data directory. Set `geoip.mmdb` to that path in `shardlure.yaml`, start or restart ShardLure, and confirm its dashboard is ready and showing DB-IP attribution.
2. From the root of the checkout, install the helper and units:

   ```bash
   sudo install -m 0755 install/geoip/shardlure_geoip_update.py /usr/local/sbin/shardlure-geoip-update
   sudo install -m 0644 install/geoip/shardlure-geoip-update.{service,timer} /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl start shardlure-geoip-update.service
   sudo systemctl enable --now shardlure-geoip-update.timer
   systemctl list-timers shardlure-geoip-update.timer
   ```

The persistent timer checks daily at **03:15 UTC**. A same-month or older release is a no-op. The updater validates the publisher's checksum and MMDB metadata, preserves disk headroom for the default 2 GiB capture floor, then restarts only ShardLure if it installs a newer release. If readiness or the mapped-file check fails, it restores the previous MMDB and restarts ShardLure again. See `journalctl -u shardlure-geoip-update.service` for results. The previous database is kept root-only at `/var/lib/shardlure-geoip-update/previous.mmdb`.

To disable checks: `sudo systemctl disable --now shardlure-geoip-update.timer`. The active MMDB is left in place.
