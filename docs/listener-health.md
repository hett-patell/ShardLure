# Listener health and isolated sensor rehearsal

This work extends **Intel → Research → Seven-day intel yield** and the
`shardlure intel-yield` JSON. It does not reclassify older sessions, change
listener configuration, connect to a sensor in production, or submit evidence.

## Passive listener health

On Linux, an operator can opt in to observation from the **live** collector:

```yaml
observability:
  listener_health: true
```

The collector reads local information about the configured Cowrie systemd unit
and its managed IPv4 listeners. It does not make test connections or touch
firewall rules. The comparison is with the collector reading **the same**
installed Cowrie JSON log. A custom listener or unrelated log is not a basis
for a positive claim. Web-only mode reads previously collected observations;
it does not start a sampler.

- **Configured** means the sampler observed the port in managed configuration.
- **Kernel bind observed** means a matching local listening socket was observed.
  Another process might own it. A **verified Cowrie bind** additionally requires
  ownership evidence for the correct service invocation.
- **Unbound** is an observed bracket without the configured socket. **Unknown**
  includes partial or missing brackets, a change during the bucket, and bound
  sockets whose Cowrie ownership could not be checked.
- **Verified + log covered** is the intersection of verified bind and log reads
  from the same collector and deployment epoch, within the same five-minute UTC
  bracket. This is sampled evidence, not continuous uptime, public reachability,
  exposure through a firewall, or proof that SSH accepts an authenticated request.

Live recorders publish a five-minute bracket only after observing the next
UTC bucket. The bucket in which the collector starts, its still-open bucket
at shutdown, and a whole bracket lost to a full queue or a failed write remain
unknown, not healthy. Unreadable configuration or a change in the sampled
ports invalidates that bracket. An ambiguous negative probe at a UTC boundary
invalidates both neighboring brackets. A missing log is not a successful read
even if the path appears later. This changes new measurements only; it does
not reclassify historical rows.

The default split between the `shardlure` and `cowrie` service accounts can deny
socket-owner and open-log inspection. In that case the collector can report a
kernel observation without counting it as verified or comparable. **Do not
give the collector root privileges or weaken process isolation to fill the
table.** A safe way to supply the missing proof on split-account systems
would be a narrow local signal produced by Cowrie itself; that is not part of
this change.

The seven-day comparison counts distinct, unambiguously recorded connection starts that fall in
**the same** verified-and-log-covered buckets for all sampled ports. It requires
at least two ports. Sessions with multiple connect records are conservatively
excluded from the shared comparison. A port newly added or later removed can shrink that shared
window. Zero means no start was recorded in a nonempty shared window; with no
overlap the count is unavailable. Historical connection totals remain separate.
The local series is nominally retained for 21 days and never backfilled based
on login events or current configuration. If a backup includes the optional
health series, verify and restore with the binary that created it or a newer
compatible one.

## Opt-in self-test on a disposable Linux machine

Use a locally checked, ShardLure-patched copy of the pinned Cowrie source with
its dependencies already installed, and a newly built ShardLure binary.
Use trusted paths and run as an unprivileged user. The rehearsal refuses an
installed system Cowrie config. It accepts no destination, existing sensor
database, or production credentials.

```sh
python3 scripts/integration/sensor_health.py \
  --shardlure /path/to/shardlure \
  --cowrie-source /path/to/patched-cowrie \
  --cowrie-venv /path/to/cowrie-venv
```

It starts two disposable loopback listeners, checks shell, direct exec and
inert SFTP for each, and verifies archived bytes and digests. A separate owned
loopback socket verifies that the logged forwarding attempts are not relayed.
An SSH channel being accepted by Cowrie is not evidence of real forwarding.
The test removes its disposable state and grants no new permissions. A pass
checks the synthetic capture pipeline only; it does not verify this sampler
under the two production service accounts.
