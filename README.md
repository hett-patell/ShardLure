# ShardLure

[![Release](https://img.shields.io/github/v/release/hett-patell/ShardLure?color=blue)](https://github.com/hett-patell/ShardLure/releases)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/networkshard/shardlure)](https://goreportcard.com/report/github.com/networkshard/shardlure)
[![Stars](https://img.shields.io/github/stars/hett-patell/ShardLure?style=social)](https://github.com/hett-patell/ShardLure/stargazers)

<img width="1672" height="941" alt="image" src="https://github.com/user-attachments/assets/68c62b67-de22-48d8-8360-78c6e28d5640" />
<br></br>

**Attacker identity engine for SSH honeypot telemetry.** Aka: it makes the bots think they hit a real prod box, then puts their entire playbook on blast.

ShardLure clusters SSH bots by **playbook fingerprint** (OpenSSH journal lines) or **HASSH** (Cowrie sessions), not just IP. Same actor on three IPs? Still one actor — one live box has a single fingerprint spanning 784 addresses. Different actor with the same address? Different rows. HASSH clustering needs a completed SSH key exchange, so the dashboard shows you exactly what share of your traffic is fingerprinted rather than implying it's all of it (~93% of Cowrie events on a real honeypot; scans that never finish a handshake fall back to IP identity). The vibe is "username taste profile, not who's-at-the-door." It ships with a VPS installer, Cowrie integration, live ingest, a forensic TUI, and a web dashboard that spins a globe at you.

```text
attacker -> port 22 (Cowrie) -> JSON/journal ingest -> SQLite actors -> dashboard
you      -> port 2222 (SSH)   -> real admin access via keys/Tailscale
```

## Contents

- [Features](#features)
- [Setup Guide](#setup-guide)
- [Upgrading](#upgrading)
- [Local Development](#local-development)
- [Commands](#commands)
- [CI](#ci)
- [Configuration](#configuration)
- [Deployment](#deployment)
- [Persona And Bait](#persona-and-bait)
- [IP Reputation Enrichment](#ip-reputation-enrichment)
- [Threat Intel Sharing (MalwareBazaar)](#threat-intel-sharing-malwarebazaar)
- [OTX Campaign Sharing](#otx-campaign-sharing)
- [URLhaus URL Submission](#urlhaus-url-submission)
- [VirusTotal Payload Lookup](#virustotal-payload-lookup)
- [AbuseIPDB Reporting](#abuseipdb-reporting)
- [Backup And Recovery](#backup-and-recovery)
- [Health And Metrics](#health-and-metrics)
- [Architecture](#architecture)
- [Security Notes](#security-notes)
- [Troubleshooting](#troubleshooting)
- [Uninstall](#uninstall)
- [Roadmap](#roadmap)

Longer operational guides (installation, backup, security, troubleshooting) live in the [ShardLure Wiki](https://github.com/hett-patell/ShardLure/wiki).

## Features

- **Dual ingest:** OpenSSH journal exports and Cowrie JSON logs. No vendor lock-in, no SaaS dashboard reading your shame.
- **Actor clustering:** journal actors by source IP, Cowrie actors by HASSH. Botnets get sorted by their *vibe* (HASSH + username corpus), not just where their NAT slingshot lands.
- **Intent classification:** probe, proxy, deploy, mixed, or unknown. The "deploy" ones are the spicy ones — that's curl-bash-into-tmp energy.
- **Live mode:** tails Cowrie + journal straight into a globe dashboard. Real-time slay.
- **VPS bootstrap:** installs Cowrie, moves real SSH to a private port, writes systemd units, starts everything. One command, no yak shaving.
- **Stealth persona:** Ubuntu-style banner, fake `prod-app-server-01` hostname, regenerated host keys so you don't get fingerprinted as "obvious honeypot #4892."
- **Bait files:** fake `.env`, AWS creds, DB creds, deploy keys, nginx site. Looks legit, is poison.
- **Deploy-safe sync:** tar-over-SSH because `scp` of Go/Python sources mysteriously turns them into UTF-16. We do not gaslight you about this — see Troubleshooting.
- **Incremental Cowrie ingest:** tracks file offset + inode, so a 100MB cowrie.json doesn't get re-scanned every 5 seconds. Your I/O thanks us.
- **Idempotent everything:** re-running ingest dedupes events instead of duping them. Past you can't bully present you.
- **Themes:** **Obsidian** (default dark) and **Kiln** (light). In both, chrome stays neutral and the only saturated colour is heat: how recent or how intense something is. Switch themes in Settings → Appearance. Earlier light themes open in Kiln and earlier dark themes open in Obsidian.
- **3D Cobe globe:** one route, from the latest connection's source into your honeypot along the great circle, lifted over the globe and coloured by how recently it was active. It never spins for show: a new connection replaces the route (it draws itself from the source to your honeypot, the source pings as it leaves and your honeypot as it lands) and the globe turns to show it — no animation and a straight cut if the OS asks for reduced motion. Drag to look around, double-click to return home. Proper listener lifecycle (no leaks on theme switch).
- **Two dashboards, split by job:** the **activity page** (`/`) shows the globe, live feed, events/hour, Cowrie health and **Sensor activity**. The **intel console** (`/intel`) adds geography, brute-force radar, MITRE ATT&CK coverage, session records, payloads, tunnels, and IOC export. Both pages report activity, not compromise severity.
- **Command palette:** the search box in the intel console is a real lookup, not a row filter — type any IP, actor, session id, command, or payload hash and get grouped, actionable results (jump to an actor, enrich an IP, open a session transcript or payload) with arrow-key navigation. It searches the API, so it finds records that aren't on the current tab.
- **Fingerprint coverage, stated honestly:** the activity page's *fingerprinted* figure is the share of Cowrie telemetry carrying a HASSH — event-weighted, because counting actor rows inverts the number (clustering collapses 784 IPs into one row, so successful clustering made coverage *look* worse). journald events are excluded from the denominator: sshd logs cannot carry a fingerprint at all.
- **Honeypot status panel:** Cowrie's real uptime read from systemd (`ActiveEnterTimestamp`), plus seconds-since-last-event and total ingested. Strictly read-only — ShardLure never starts, stops, or reconfigures the Cowrie unit; the two systemd units stay independent with the JSON log as their only contract. On a host without systemd it reports `unknown` rather than inventing a number, and the last-event signal still works (a Cowrie that is "up" but not logging is the real failure mode).
- **Dashboard settings panel:** configure API keys, theme, and enrichment providers from the UI. Keys are masked on read and validated with a per-provider connection test before save. Home coordinates remain in YAML under `dashboard.home_*` and are not edited by Settings.
- **One-click MalwareBazaar upload:** share captured payloads to abuse.ch directly from the payload inspector modal. No CLI required.
- **AbuseIPDB reporting:** report confirmed brute-forcers back to AbuseIPDB from the dashboard (**Report shown**) or CLI (`report abuseipdb`). The vetting gate enforces the probe-score floor, private/admin IP exclusion, and 24h re-report dedup.
- **Seven-provider IP enrichment:** look up any attacker IP against AbuseIPDB, VirusTotal, GreyNoise, Shodan, AlienVault OTX, IPQualityScore, and IPinfo in parallel — normalized verdict + score + tags, cached 24h. Two work with no API key.
- **Runtime keystore:** API keys and appearance settings live in SQLite, editable from the settings panel. DB wins over env vars; env vars win over config file. No restart needed.
- **Tunnel tracking:** captures and aggregates `direct-tcpip` forwarding attempts (attacker proxy pivots) — powers the "Proxy Targets" widget and tunnel IOC export.
- **Persistent geo cache:** IP geolocation results are stored in SQLite and survive restarts. No more "resolving..." on every page load.
- **Local geolocation (recommended):** point `geoip.mmdb` at a MaxMind GeoLite2/GeoIP2 City database and geo resolves **locally** — tier 1, before any HTTP. It fixes three things at once: coverage (the HTTP tier is capped per poll and only resolves IPs currently on screen, so most attacker IPs were never resolved at all), privacy (the free ip-api tier is plain HTTP, so every attacker IP you looked up was visible on the wire), and air-gap (works with outbound geo turned off entirely). A missing or corrupt database is fail-open — it degrades to the HTTP tier and says so in Settings.
- **Optional DB-IP City Lite updates:** the [systemd timer](install/geoip/README.md) checks for a new monthly database without sending attacker IPs to the publisher. ShardLure displays DB-IP attribution when that database is loaded.
- **URLhaus URL submission:** MalwareBazaar gets the payload *files*; [URLhaus](https://urlhaus.abuse.ch/) gets the **URLs they were served from**. Because ShardLure fetches attacker URLs itself, a successful fetch is first-hand proof the URL was live and serving — exactly URLhaus's bar. Blue Team panel shows the vetting gate's decision per candidate, including *why* anything was held back. One abuse.ch Auth-Key covers both services.
- **VirusTotal payload verdicts:** check captured payload hashes against VirusTotal without ever uploading a file — only the sha256 leaves the host. The payload library shows a `virustotal` column: cached verdicts render as an engine ratio, hashes VT has never seen render as **novel** (a genuinely interesting signal for a honeypot), and everything else gets an opt-in `check` button. The list view never spends quota; the free tier allows ~4 lookups/minute, so live lookups are always deliberate.
- **Campaigns and scripts:** sessions that share an SSH key, payload hash or distinctive script can form campaigns. The dashboard shows how many exact values corroborate links across actor clusters. A HASSH identifies client tooling, not an operator. Repeated unassigned scripts appear separately as behavior patterns; those do not change campaign membership or labels.
- **Campaign evidence trail (Red Team):** open a campaign and expand **Campaign evidence trail** to see the exact values that link actor clusters, which clusters share them, and how omitting the weakest shared value affects those links. This does not rerun grouping or identify an operator. HASSH, client strings and download hosts are context, not edges.
- **Reporting queue (Blue Team):** select **Load queue** under **Review and share indicators** to compare local AbuseIPDB, URLhaus and ThreatFox decisions and receipts. Filter by provider, decision, or indicator. “Not rechecked” is not a rejection or an external lookup result. The queue uses a bounded local snapshot; it never submits anything.

### Interpreting sensor telemetry

- **Sensor activity:** The rolling 24h panel counts distinct Cowrie sessions per signal, excluding unclustered observations from known admin traffic. It compares connection volume with the median of up to seven complete UTC days preceding the live window; the panel needs at least three days with observed connections. A missing day is not proof of downtime. Host SSH acceptances are shown separately from Cowrie. The journal parser records successful public-key, password and keyboard-interactive logins; the SSH key audit still uses only public-key evidence. Verify unexpected logins against the host's own access records.
- **Sessions per port:** Compare Cowrie connection counts and traffic shares over the last 24 hours on **Activity**, or use the time chips in **Intel → Overview**. Each session counts once, even if it never logs in. Like Sensor activity, this excludes host SSH and unattributed sessions. Missing or conflicting listener evidence appears as **Unknown**, not port 22. On managed multi-port installs, configured ports can show zero sessions; this is not a reachability check.
- **Payload collection:** Blue Team separates observed upload and download events from archived jobs, pending/untracked events, rejected/failed jobs, and distinct archived hashes. Counts overlap and are not a conversion funnel. The Payload Library shows direction only when a retained archive job links the hash to a Cowrie transfer event; a missing label is not evidence that no transfer occurred. Archive completion is not malware execution or a new disk integrity check.
- **Measurement limits:** [Munteanu et al. (IMC ’25)](https://doi.org/10.1145/3730567.3764475) separate scanning, authentication and post-login actions and show that file activity need not produce a captured hash. [Shamsi et al.](https://arxiv.org/abs/2206.13614) find that common client fingerprints and credentials are weak links without corroboration. [Mikuláš et al. (*Scientific Data*, 2026)](https://doi.org/10.1038/s41597-026-08668-0) provide configuration-stratified Cowrie observations. Treat a single deployment’s changes as local measurements, not internet-wide rates or proof that a client recognized the sensor.

### Intel → Research

- **Seven-day intel yield:** Run a read-only UTC report for access by listener, collector coverage, upload/archive outcomes, first-retained hashes, and local provider receipts. It keeps missing evidence separate from zero. [Report guide and CLI](docs/intel-yield.md).
- **Listener health (optional):** Compare connection counts over shared, sampled Cowrie-bind and log-read intervals. Socket ownership may be unavailable under normal service isolation. See the [listener health guide and disposable self-test](docs/listener-health.md).

- **Collection coverage:** `live` records five-minute coverage buckets for 21 days. Cowrie coverage means ShardLure could read the configured log; journal coverage reflects the follower. Neither proves the listener was reachable. A known collection failure is a gap; an unobserved interval is unknown. Historical imports do not fill coverage gaps.
- **SSH session outcomes:** Separate no observed authentication from login attempts that did not succeed. See explicit exec, shell and SFTP requests after login and open a session to compare upload outcomes with its archive jobs. A missing request or outcome is unknown; an SFTP close does not prove the whole file arrived. These extra observations require the collection instrumentation included in the full Cowrie persona patch workflow.
- **Upload completeness and archive integrity:** Compare explicit SCP and SFTP outcomes by UTC day, upload archive-job states (including discovery errors and missing jobs), and ELF truncation in a bounded sample of recent Cowrie archives. The sample splits distinct hashes by exact retained upload/download event links, or unknown; it is not a transfer success rate. SFTP close, missing observations, unreadable files and unsupported formats are not proof of completeness. No file runs and no service is contacted.
- **Slow SFTP uploads:** With the full Cowrie persona patches, a successful write can extend an upload beyond the usual SSH deadline. After that deadline, at most 30 seconds without write progress are allowed, and the connection still ends at three times `interactive_timeout` after login (15 minutes by default). SSH sessions without upload progress and the transfer size limit are unchanged.
- **Payload activity:** In Intel → Overview, use the time window and activity filter to see the newest 60 matching records, including repeat uploads, failed downloads and separate quarantine attempts. Select **SCP & SFTP outcomes** for reported byte counts and partial writes. The full sensor patches distinguish an SFTP handle close, connection loss, session timeout, write-idle timeout and hard deadline. Older records have no inferred reason. Redirections, standard input and unclassified file events do not count as network downloads. Terminal recordings stay in session details.
- **Behavior changes and authentication waves:** Script changes use completed UTC hours and comparable coverage. The wave view ranks coincident failed-authentication records by source spread and category overlap; Cowrie and host SSH are separate. These are review leads, not attribution, alerts, or reporting rules.
- **Payload verdicts:** Open the payload inspector for cached VirusTotal findings and bounded change history. Analysis and retrieval dates are separate. “Not found in VirusTotal” is not evidence of novelty. With a dashboard token, you can record independently checked aliases and exact-hash report references; ShardLure does not fetch those URLs.
- **SSH key roles:** Set `SHARDLURE_KEY_INVENTORY` to a local JSON file containing only public `SHA256:…` fingerprints and optional labels, for example an array of `{"fingerprint":"SHA256:…","label":"deployment key"}` objects. The token-gated audit compares this current inventory with retained host acceptances and decoy mentions. Accepted logins filtered out at ingest by `admin_ips` are not recovered. An exact match is not a compromise finding.
- **Synthetic decoy files:** Opt in on the pinned Cowrie checkout after the standard persona patches: use `python3 install/persona/optional/decoy-file-evidence.py COWRIE_HOME --check`, then omit `--check` to apply and restart Cowrie. Use `--revert` and restart to disable; revert before upgrading Cowrie. The panel distinguishes emulated reads, observed denied reads and SFTP reads that returned bytes. It does not infer successful access from command text or collect file contents. Other transfer paths remain unknown.
- **Compare owned sensors:** Set distinct pseudonymous `SHARDLURE_RESEARCH_SENSOR_ID` values, matching `SHARDLURE_RESEARCH_EPOCH` and the actual `SHARDLURE_RESEARCH_COWRIE_VERSION`. For ordinary comparisons, match `SHARDLURE_RESEARCH_PROFILE` as well. For a controlled test, tag the control and variant with different profiles in the same epoch, run the same collector build, and opt in to **Compare different profiles in the same experiment**. Change one setting at a time; change the epoch between experiments or when the setup drifts.
- With a dashboard token, export an aggregate snapshot from one sensor and select it on the other. Only shared, fully covered UTC hours are compared. The v2 snapshot counts **distinct sessions per hour** with an observed network download, explicit download failure, local shell redirection, stdin write, upload, or unclassified file record. One session can appear in several categories; these are not counts of transferred files or archived payloads. Unclassified records do not establish behavior overlap.
- **Comparing an older export?** The v1 `cowrieDownloads` total pooled network downloads, failed attempts, local writes and unclassified records. It cannot be split after export. Use v2 on both sensors and re-export the window from retained source data; editing the schema label does not convert it. Optional yield counts still compare only when both hours provide them: first retained archive hashes and confirmed new contribution receipts per 1,000 observed SSH connections. Receipts reflect reporting time and provider decisions; an archive is not a vetting verdict. Snapshots contain no source addresses, session IDs, credentials, commands, hashes, or payloads.

## Setup Guide

A complete walkthrough for standing up ShardLure on a fresh Ubuntu/Debian VPS
(it also supports dnf/yum and pacman hosts). Budget ~10 minutes, most of it
Cowrie's pip install.

### Requirements

- **Python 3.11 or newer** as `python3` on the honeypot host. The pinned Cowrie
  (v3.1.12, `install/cowrie.commit`) declares `requires-python >=3.11` and its
  venv is built from the interpreter running the installer. Ubuntu 22.04 ships
  3.10, so use **Ubuntu 24.04 or newer** (or install `python3.11` with its venv
  module and run the installer with it: `sudo python3.11 scripts/shardlure.py run`).
  Both installers check this first and refuse with "Nothing was changed" rather
  than fail in pip after SSH has moved; `install.sh --no-cowrie` skips the check
  because it installs no Cowrie.

### Cowrie version

Each ShardLure release is built and tested against **one exact Cowrie commit**,
pinned in `install/cowrie.commit`. Run the Cowrie version your ShardLure release
pins, and no other: both installers fetch that commit, and the stealth patches
are exact-text edits to that commit's source. The maintained install and
upgrade paths refuse incompatible Cowrie checkouts rather than half-patching them. A
fresh release install verifies and applies the complete patch bundle from the
release assets before publishing the Cowrie tree. An existing Cowrie tree is
left untouched; a matching version alone does not prove those patches are
installed.

| ShardLure | Cowrie | Pinned commit |
|---|---|---|
| v1.x | not pinned (Cowrie's `main` at install time) | — |
| v2.0.0 – v2.10.1 | v3.0.8 | `65ded95b2d2b6555be8e4eb95315036a4db361f9` |
| v2.11.0 – v2.13.0 | v3.1.1 | `c17c9b73d6af0972334ea1e90b20d974cb24eeca` |
| v3.0.0 – v3.3.0 | v3.1.8 | `183a3b1bc361bb941e1d54874922399baac42af0` |
| Unreleased | v3.1.12 | `484021d30e339b248421a1d68073534256a218c6` |

Cowrie v3.1.12 handles negated shell conditions (`if ! ...`), pipeline
statuses and `${var:-default}` in the emulated shell. Its built-in OTX and
MalwareBazaar uploaders are disabled: sharing stays under ShardLure's
reporting controls. Updating the ShardLure binary alone does not change Cowrie.

Upgrading ShardLure across a row of this table moves Cowrie too. The installers
do not move an existing box: they refuse a running host (and any host installed
before v2.8.0), and a Cowrie checkout at another commit, whose patched tree is
dirty by design. After a [backup](#upgrading), run from a checkout of the new
release:

```bash
sudo python3 scripts/shardlure.py cowrie-upgrade
```

If HEAD already matches the pin, this command only verifies the basic runtime
files (venv Python, twistd, generated version and config) and compares every
patched source file against the release’s pinned SHA-256 manifest. A pristine,
partial or locally modified patch target is **not** reported as up to date.
Failure makes no changes; compare against a clean release and plan a repair
rather than resetting a live checkout. This file check does not start Cowrie
or prove that its dependencies or listeners work.

For a running sensor on a different pin it first checks for established Cowrie connections and
refuses to interrupt an observed session. Schedule an idle maintenance window:
a new connection can still arrive between the check and stop.
It stops `cowrie.service`, moves its tree aside as `cowrie.<old commit>`, and
installs the pinned commit with the persona and patches. It moves regular
logs, downloads and TTY captures by inode, so ingest keeps its place in
`cowrie.json`. It copies the sensor identity (userdb, UUID and SSH host keys)
into the replacement; their originals stay in the private old tree. The upgrade
preserves the verified native listener address and ports, including loopback-only binds. It
refuses unsupported listener overrides rather than changing them silently.
Other hand edits to the old `etc/cowrie.cfg` stay in the old tree; review them
before deleting it.

It also updates a verified `install.sh`-managed unit that still uses
`cowrie start -n --umask=0027` to run `twistd` directly. Custom units and
drop-ins are not rewritten. An unverified unit with that launcher must be
fixed by the operator before upgrading. Admin SSH, the ShardLure service,
config and binary are not changed.

The move needs GitHub and PyPI. The honeypot is down during the build and
file handoff; allow extra time on sensors with large capture directories. The command starts and checks a previously
running Cowrie or a failed legacy launcher; a deliberately stopped service
stays stopped. If the replacement fails to start or listen, the upgrade
stops it, restores the old tree and any changed unit, and brings back the
previous service if it had been running. Captures created or rotated while
the replacement ran return under their actual names and inodes. Nothing is
bulk-replayed. Conflicts, links, nested output, special files and other
unverified entries are **not** merged or overwritten: the retained replacement
is `cowrie.failed-<commit>-<time>-<id>`. Nonstandard output on the original
sensor can also refuse the move; do not discard its files to make a check pass.

A rollback prints the path to a private `<data-dir>.cowrie-recovery-<id>.json`
beside the data directory, outside either checkout. It names the live, old
and failed trees, the three output directories and any bounded list of review
notes. A “cutover prepared” record means the final outcome was not recorded,
not that rollback succeeded. Keep the trees and pre-upgrade backup. Inspect
collisions and any private `.shardlure-hold-*` directories offline without
following links. Compare file hashes and ingest checkpoints before recovering
missing evidence individually; never copy a failed tree over the sensor or
re-import an entire log directory.

### Optional extra SSH ports

Both installers still configure **one** Cowrie SSH port by default. After
installation, run these commands from the release checkout. Use the same
`SHARDLURE_DATA` and `COWRIE_USER` as the original install if customized.

```bash
sudo python3 scripts/shardlure.py cowrie-ports                              # current listeners
sudo python3 scripts/shardlure.py cowrie-ports --extra-ssh 2022,8022        # preview
sudo python3 scripts/shardlure.py cowrie-ports --extra-ssh 2022,8022 --apply
sudo python3 scripts/shardlure.py cowrie-ports --reset --apply              # original port only
```

`--extra-ssh` replaces the **extra** list, never the primary. Choose up to
eight distinct free TCP ports (1024–65535), excluding admin SSH and the
dashboard. All listeners use the original IPv4 bind (`0.0.0.0` or `127.0.0.1`),
host keys, capture limits and log. Custom endpoints, proxy setups and Telnet
are not managed. Do not use port 2222 if that is your admin SSH port.

If a managed multiport change leaves Cowrie stopped or failed, use
`cowrie-ports --reset --apply` to remove ShardLure's extra-listener drop-in
without starting the service. This does not modify other drop-ins or the
firewall.

**Review inbound network rules first.** A wildcard listener may be public
immediately. This command never changes UFW, cloud firewall rules, admin SSH
or the dashboard. Allow only the intended sensor ports separately and close
those rules when retiring the listeners. Use an idle window: `--apply` refuses
established Cowrie connections and restarts only Cowrie. A new connection
during the restart can be interrupted. If Cowrie does not own every expected
listener, the command restores and verifies the previous settings.

The managed `cowrie.service.d/50-shardlure-ssh-ports.conf` drop-in survives
`cowrie-upgrade`. Reset before reinstalling. Uninstall removes the managed
drop-in, not your own overrides. **Sessions per port** uses `dst_port` from
`cowrie.session.connect` in the Cowrie JSON log. On tunnel events `dst_port`
is the requested remote target, **not** the sensor listener.

### Supported data filesystems

The data directory (database, evidence, backups) must live on **ext4, XFS, Btrfs, tmpfs or overlayfs**. ShardLure writes evidence and backups through pinned file descriptors with no-replace renames and directory `fsync`, and it refuses filesystems whose behavior for those operations has not been verified, rather than risk an overwrite or a lost write. On anything else (ZFS, F2FS, network filesystems) capture, backups and readiness report an unsupported-filesystem error, and retention stops at the first evidence file it cannot delete safely. Put the data directory on a supported volume.

### Before you start — the one rule that matters

**Keep your current SSH session open until you've verified the new admin port
works.** The installer moves real SSH off port 22 so Cowrie can squat there.

You don't need to set up keys yourself first — the installer walks you through
it. It is paranoid on your behalf:

- If no SSH key is found on the server, it **pauses and lets you paste your
  public key in**, installs it into the right account with correct
  permissions, and only then moves SSH. (No key, no paste → it aborts *without*
  touching sshd, so you can't lock yourself out.)
- After moving SSH it **pauses at a verify gate**: open a second terminal,
  confirm `ssh -p <admin-port>` works, and only then type `yes` to continue.
- The original sshd config is backed up and **auto-rolled-back** if the new one
  fails `sshd -t`.

Print your laptop's public key when prompted (make one first if needed):

```bash
ssh-keygen -t ed25519          # only if you don't already have a key
cat ~/.ssh/id_ed25519.pub      # paste this when the installer asks
```

### Step 1 — Get the code onto the VPS

```bash
git clone https://github.com/hett-patell/shardlure.git
cd shardlure
```

> **Transferring sources yourself?** Use the tar-pipe deploy (`make deploy` /
> `bash scripts/push-sources.sh arm`), **not** `scp` — some `scp`/editor
> pipelines silently re-encode Go/Python to UTF-16 and the build dies with
> "null bytes". See [Troubleshooting](#nul-bytes-or-utf-16-corruption).

### Step 2 — Run the installer

```bash
sudo python3 scripts/shardlure.py run
```

It walks you through everything, in order:

1. **Intro + confirm** — shows what it's about to change and waits for your OK.
2. **Install dependencies** (git, python venv toolchain, authbind, Go) via your
   distro's package manager.
3. **Prompt for three ports** (validated; defaults shown below).
4. **Detect your admin IPs** — Tailscale IP + your current SSH client IP are
   auto-added to `admin_ips` (so you never classify *yourself* as an attacker);
   you can add more.
5. **Check / install your SSH key** — if the server has no key yet, it pauses
   and lets you paste your public key in, installing it with correct perms.
6. **Move real SSH** to the admin port via a drop-in at
   `/etc/ssh/sshd_config.d/99-shardlure-admin.conf` (key-only, root password
   login disabled). The original config is backed up to
   `/etc/ssh/sshd_config.shardlure-bak`. The new policy is checked with
   `sshd -T` for **your actual client address**, so `Match Address` rules that
   apply to you are honored. The installer reads it from your SSH session;
   running from a local console instead, set
   `SHARDLURE_ADMIN_SSH_FROM=<your client IP>` or it refuses to move SSH.
7. **Verify gate** — pauses for you to confirm `ssh -p <admin-port>` works in a
   second terminal before going further (type `yes` to continue, `abort` to stop).
8. **Create the `cowrie` system user**, clone + build Cowrie into
   `/var/lib/shardlure/cowrie`, apply the stealth persona, regenerate host keys,
   and plant bait files.
9. **Build the `shardlure` binary** to `/usr/local/bin/shardlure`.
10. **Write** `/var/lib/shardlure/shardlure.yaml`.
11. **Open firewall ports** (only if `ufw` is already active).
12. **Install + start** two systemd services: `cowrie.service` and
    `shardlure-live.service`.

| Setting | Default | Purpose |
| --- | --- | --- |
| Honeypot port | `22` | Cowrie listener for attackers |
| Admin SSH port | `2222` | Real SSH, key-only |
| Dashboard port | `8080` | Live dashboard |

### Step 3 — Verify SSH before you log out (do not skip)

From a **second terminal**, confirm the new admin port works:

```bash
ssh -p 2222 user@your-vps        # use whatever admin port you chose
```

Only close your original session once that succeeds. (If something went wrong,
the original sshd was auto-restored — but verify anyway.)

### Step 4 — Check services and open the dashboard

```bash
sudo python3 scripts/shardlure.py status
systemctl status cowrie shardlure-live
journalctl -u shardlure-live -f       # watch live ingest
```

Open the dashboard at `http://<tailscale-ip>:8080`. **Keep `8080` off the public
internet** — port `22` is the bait, your dashboard is not bait, do not get those
confused. Tailscale or an SSH tunnel (`ssh -L 8080:127.0.0.1:8080 ...`) is the
right way to reach it.

Without a token, an allowed private listener is for **viewing only**. To use
Settings writes, credential exports, provider lookups, reporting, or sharing,
provision the operator token outside the dashboard:

```bash
sudo systemctl edit shardlure-live
# In the editor, add:
#   [Service]
#   Environment=SHARDLURE_DASH_TOKEN=your-long-random-token
sudo systemctl restart shardlure-live
```

Use a drop-in (`systemctl edit`) rather than editing the unit file itself. The
installers record the units they write and refuse to touch one that was changed
by hand, so an edited unit blocks every later `finish` or reinstall. Drop-ins are
never modified and keep applying across upgrades.

Then open the dashboard and enter the token in the sign-in form. Prefer HTTPS
or an encrypted Tailscale/SSH tunnel. API clients still use an
`Authorization: Bearer …` or `X-ShardLure-Token` header. Do not put a token in a
bookmark or shareable URL; old sign-in links may have been recorded in access
logs before redirecting.

> **Fail-closed bind:** public, wildcard, and hostname binds require a token
> at startup and while running. The dashboard cannot clear the last token on
> such a listener. Loopback, private, and Tailscale (`100.64.0.0/10`) IP binds
> allow tokenless viewing (with a warning). Keep that view on a restricted
> network; reachability is sufficient to read operational telemetry.
>
> Without a token the dashboard also refuses (`421`) any request whose `Host` is
> not its listen IP, a loopback address, `localhost`, the `dashboard.public_origin`
> hostname, or one of this machine's Tailscale names, which stops DNS-rebinding
> pages from reading it. The Tailscale names are the MagicDNS name that
> `tailscale status --json` reports at startup (and its short form), plus names
> derived from the hostname the way Tailscale derives them (`my_box` becomes
> `my-box`, a duplicate `arm` becomes `arm-1`), alone or as
> `<name>.<tailnet>.ts.net`. Reaching it by another name (a LAN DNS name, or a
> node renamed in the Tailscale console on a machine without a working
> `tailscale` CLI) needs `dashboard.public_origin` or a token.

### Step 5 (optional) — Enable IP reputation enrichment & MalwareBazaar sharing

Add provider API keys as `Environment=` lines in a `shardlure-live` drop-in
(`sudo systemctl edit shardlure-live`, as in Step 4), or save them in the
dashboard's Settings panel (see
[IP Reputation Enrichment](#ip-reputation-enrichment) and
[Threat Intel Sharing](#threat-intel-sharing-malwarebazaar)). Two enrichment
providers (Shodan, GreyNoise) work with no key at all.

### Resume Setup

If setup was interrupted after Cowrie/SSH changes:

```bash
sudo python3 scripts/shardlure.py finish
```

### Persona maintenance

The old `plant-bait`, `apply-stealth.sh`, and `vps-finish.sh` recovery entry
points are disabled: they used privileged writes under a running sensor’s
service-owned directory. New source installs and the supported Cowrie
upgrade build a fresh persona. Use `shardlure.py finish` to resume an
interrupted supported installation.

## Upgrading

Upgrade an existing installation by replacing the binary. Both installers refuse
to run over an active host or one they did not install (anything installed
before v2.8.0), by design: re-running them would rewrite units, accounts and
permissions under live data. A binary upgrade leaves Cowrie, `cowrie.cfg`,
sshd, the firewall, your config and systemd drop-ins exactly as they are.

```bash
TAG=v2.8.0
ARCH=arm64          # amd64, arm64 or armv7 (check: uname -m)
cd "$(mktemp -d)"
curl -fsSLO "https://github.com/hett-patell/ShardLure/releases/download/$TAG/shardlure-linux-$ARCH"
curl -fsSLO "https://github.com/hett-patell/ShardLure/releases/download/$TAG/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS      # must print: shardlure-linux-$ARCH: OK
sudo install -m 0755 "shardlure-linux-$ARCH" /usr/local/bin/shardlure.new

# 1. Back up with the NEW binary (v2.7.x has no backup command). The snapshot
#    never migrates the database, so the running old version is unaffected.
#    Run it as the service account: the database belongs to that account and
#    any other one, root included, is refused ("database ownership mismatch").
SVC=$(systemctl show -p User --value shardlure-live); SVC=${SVC:-root}
CONFIG=$(systemctl show -p Environment --value shardlure-live | tr ' ' '\n' | sed -n 's/^SHARDLURE_CONFIG=//p' | tail -1)
sudo install -d -o "$SVC" -g "$SVC" -m 0700 /var/backups/shardlure
sudo -u "$SVC" /usr/local/bin/shardlure.new -config "${CONFIG:-/var/lib/shardlure/shardlure.yaml}" \
  backup create --output "/var/backups/shardlure/before-$TAG"
sudo -u "$SVC" /usr/local/bin/shardlure.new backup verify --input "/var/backups/shardlure/before-$TAG"

# 2. Swap the binary, keeping the old one for rollback.
sudo cp -p /usr/local/bin/shardlure /usr/local/bin/shardlure.previous
sudo mv /usr/local/bin/shardlure.new /usr/local/bin/shardlure
sudo systemctl restart shardlure-live
shardlure version
```

Building from a checkout instead of downloading a release (Go older than
`go.mod` asks for downloads the right toolchain by itself): run `make build`,
then `sudo install -m 0755 shardlure /usr/local/bin/shardlure.new` and continue
at step 1. `shardlure version` names the commit it was built from.

- **The backup needs room, and keeps capture's.** A bundle holds the database, Cowrie's logs, downloads and TTY logs, and the evidence, so it is about as large as those together (`du -sh` them first), and `backup create` refuses one that would leave less than `capture.min_free_bytes` (2 GiB) free on its filesystem, naming the sizes. On a small disk, put `--output` on another volume or copy the bundle off the host and delete it there.
- **First start migrates the schema** in place (v2.7.x is schema 18, v2.8.0 is 24). Larger databases then convert legacy timestamps in the background, in bounded batches, while collection continues. When the bot-script normaliser changed (v2.9 is normaliser version 5; the second release candidate was 4, so upgrading from it rebuilds once more), the campaigns worker also re-records every script in the background; campaign regrouping waits until the rebuilt scripts settle (at most 30 minutes after it catches up), the dashboard explains the wait, and campaign names and IDs are carried over. `ingest cowrie --replace` starts the same wait, so a replaced log keeps its campaign names and IDs too.
- **Intake catch-up and dashboard cache warm-up gate readiness.** The first journal seed can read up to 30 days; later starts resume the saved SSH unit cursor. Historic TTY links are repaired after serving and checkpointed, not rescanned on every restart. `journalctl -u shardlure-live` shows the timings for each startup stage. `/readyz` answers loopback callers only: `curl http://127.0.0.1:8080/readyz`, or for a Tailscale-only bind `curl --interface 127.0.0.1 http://<tailscale-ip>:8080/readyz`.
- **Database permissions are enforced.** v2.8.0 refuses a database that is not owned by the account the service runs as, or whose directory is group- or world-writable (`unsafe database path` in the journal). Installer-built hosts already comply. For a hand-built layout, fix the ownership and mode (for example `chmod 0755 /var/lib/shardlure`, `chmod 0600 shardlure.db`) and restart.
- **Rolling back means restoring the backup.** The schema migrates on the first start, so don't point `shardlure.previous` at the upgraded database. Restore the pre-upgrade bundle into a new directory with `backup restore` (see [Backup And Recovery](#backup-and-recovery)), then point the old binary's config at it. `shardlure.previous` is kept for exactly that.
- **Rolling back from the more-payloads release (schema 27):** restore the pre-upgrade bundle; don't run an older binary on the migrated database. Schema 27 lets one URL hold several samples, and older builds read every one of them as the URL's only row.
- **Rolling back from v2.9 to an older build:** older binaries (v2.8 at schema 24, the v2.9 campaigns rc1 at schema 25) cannot create backups of the v26 database; restore the pre-upgrade bundle instead.
- **Upgrading again after a rollback:** an older build writes bot-script lines in its own encoding and leaves the stored normaliser version alone, so the next upgrade would keep them and fingerprint the same script two ways. Run `shardlure scripts --rebuild` as the service account, then restart every `shardlure live` and `web` process on that database. Campaign names and IDs are kept.
- **Cap Cowrie's downloads on existing installs (v2.10).** Cowrie reads `download_limit_size` only from the `[honeypot]` section of `cowrie.cfg`; earlier ShardLure persona configs put it under `[output_jsonlog]`, where it is ignored, so attackers' downloads were unbounded. A binary upgrade never touches `cowrie.cfg`, so add `download_limit_size = 52428800` under `[honeypot]` and `sudo systemctl restart cowrie`. Fresh installs get it automatically. Separately, ShardLure now pauses new captures when the evidence filesystem drops below `capture.min_free_bytes` (2 GiB by default) and resumes on its own; a pause shows as `shardlure_capture_paused 1` and a Settings warning, never as a failed `/readyz`.
- **A token-less dashboard answers only names it knows.** Without `SHARDLURE_DASH_TOKEN`, a request by a `Host` the dashboard does not recognise gets `421` (this blocks DNS rebinding). The accepted names, and what to set if you use another one, are listed under [Step 4](#step-4--check-services-and-open-the-dashboard).

## Local Development

```bash
git clone https://github.com/hett-patell/shardlure.git
cd shardlure
go mod tidy
make build

./shardlure ingest journal testdata/sample.journal --replace
./shardlure ingest cowrie /var/lib/shardlure/cowrie/var/log/cowrie/cowrie.json --replace
./shardlure actors
./shardlure actor show 188.84.0.25
./shardlure dashboard
./shardlure web :8080 --tailscale
./shardlure live :8080 --cowrie=/path/cowrie.json --tailscale
```

Tests:

```bash
make test                     # go test ./...
go test ./internal/store/ -run TestName    # single package / single test
make fuzz                     # fuzz the 4 attacker-input parsers (FUZZTIME=5m to extend)
```

`make fuzz` exercises the parsers that consume attacker-controlled bytes: the sshd journal line parser, the Cowrie jsonlog reader, the Cowrie TTY binary decoder (a packed `<iLiiLL` C struct — the sharpest edge, since its own length arithmetic could over-read), and the script normaliser behind campaigns (it reads attacker-typed shell syntax word by word). CI does **not** fuzz, but `go test ./...` runs each target's seed corpus, so known-bad inputs stay covered. Note that Go writes *failing* fuzz inputs to `testdata/fuzz/` as binary files — don't commit those (`check-utf8.sh` rejects them); pin the finding as a readable unit test instead.

### Verifying the dashboard numbers

```bash
# on the honeypot host, where both the DB and the API are reachable
curl -s localhost:8080/api/dashboard -o /tmp/d.json
curl -s localhost:8080/api/intel     -o /tmp/i.json
curl -s localhost:8080/api/intel/session-ports -o /tmp/ports.json
sudo python3 scripts/verify-widgets.py
```

`verify-widgets.py` independently recomputes the Overview checks from `events`
and `actors`. It prints a per-check pass/fail table (including the
heatmap cells and sparkline buckets). It does not verify the Red or Blue team
widgets or external provider verdicts. Live ingest means the API snapshot
and the SQL query cannot be simultaneous, so monotonic counters allow a small
drift and the delta is always printed — drift can never be mistaken for
agreement.

It exists because the sharpest class of bug here is invisible to `go vet`,
`staticcheck`, the race detector and the test suite: **correct code computing the
wrong quantity**. All four were clean while the old gauge sat frozen at 52 for
months and the Brute-Force Radar listed eight attackers that had been silent for
weeks. The only thing that catches that is recomputing the number a different
way, so if you change a widget's data source, run this.

For the team tabs, compare windowed counts with retained event and artifact
records, and sharing counts with the status in the corresponding local ledger.
**View activity** in the Red team library opens the per-event timeline.
Quarantine shows the latest attempt or queue time per URL version; it is
not additional attacker traffic. When quarantine fetching is enabled, an
explicit failed download can supply Cowrie's normalized HTTP(S) URL even
when the original command had no scheme. The same fetch restrictions apply.
The payload library groups non-TTY artifact records by hash before applying
its page limit. Cowrie TTY transcripts remain in session details; they are
not payloads. An artifact record is not proof of a distinct successful
download.
Pending uploads covers the current library page only. ThreatFox and
MalwareBazaar history keeps already-listed results for deduplication, but those
results are not new submissions. ATT&CK matches, report suggestions, and
provider verdicts are signals, not independently confirmed outcomes.
ThreatFox history distinguishes SHA-256 file hashes from network indicators.
AbuseIPDB **Report shown** reports only the confirmed rows, with live per-IP
outcomes while the server continues to vet, deduplicate, and pace requests.

The binary can also launch the VPS wrapper:

```bash
sudo ./shardlure run
```

## Commands

### Go CLI

| Command | Description |
| --- | --- |
| `ingest journal <file> [--replace]` | Parse journal auth lines and build actors |
| `ingest cowrie <file> [--replace]` | Parse Cowrie JSON logs and build actors |
| `actors [--limit=N]` | List actors by last seen (default 25; `1..1000`, or `0` for every actor). `CONF` is an evidence **tier** (`LOW`/`MEDIUM`/`HIGH`/`CONFIRMED`), not a percentage — it is a coarse label chosen by source and signals, so showing it as `55%` would imply a calibrated probability it does not have. `probe` (0-100) is the computed score. |
| `actor show <id\|ip>` | Show one actor profile |
| `campaigns [--limit=N]` | List campaigns: sessions linked by a shared SSH key, payload or distinctive script, with actor, IP and session counts (default 50, `1..1000`) |
| `campaign show <id\|name>` | Show one campaign: members with the evidence behind each link, context (HASSH, clients, payload hosts), notes and the newest 5 edits. Lists longer than the 500-entry cap say `showing N of M`. An ambiguous name is an error; use the ID |
| `scripts [--limit=N]` | List settled bot command-script families with session, actor and IP counts and whether they link sessions (default 50, `1..1000`) |
| `scripts --rebuild` | Ask for a script-fingerprint rebuild (after rolling back to an older build and upgrading again), then restart **every** `shardlure live` and `web` process using the database: whichever holds the campaign worker lease runs the rebuild. Campaign names and IDs are kept |
| `dashboard`, `dash`, `tui` | Open the forensic TUI |
| `web [:8080] [--tailscale]` | Serve the web dashboard |
| `live [:8080] [--cowrie=PATH] [--interval=5s] [--no-journal] [--tailscale]` | Run live ingest and dashboard |
| `run` | Start the VPS wrapper |
| `status` | Print event and actor counts |
| `ioc` | Export a small IOC slice |
| `share bazaar [--dry-run] [--limit N] [--sha SHA] [--since DURATION] [--anonymous] [--status]` | Upload captured payloads to MalwareBazaar (abuse.ch) |
| `share urlhaus [--dry-run] [--limit N] [--active-days N] [--anonymous] [--status] [--lookup-endpoint URL]` | Submit the malware-distribution URLs those payloads came from to URLhaus (abuse.ch) |
| `share threatfox [--dry-run] [--limit N] [--active-days N] [--status]` | Submit malware-delivery IOCs for Malpedia-labelled payloads to ThreatFox (abuse.ch) |
| `report abuseipdb [--dry-run] [--limit N] [--min-probe N] [--rewindow N] [--status]` | Report confirmed brute-forcers to AbuseIPDB |
| `-config CONFIG backup create --output NEW_BUNDLE [--include-file FILE] [--timeout 30m]` | Write a verified, owner-only backup bundle of the database, config and evidence. See [Backup And Recovery](#backup-and-recovery). |
| `backup verify --input BUNDLE [--timeout 30m]` | Check every file in a bundle against its manifest, without opening the live database |
| `backup restore --input BUNDLE --to NEW_DATA_DIR [--dry-run] [--timeout 30m]` | Restore into a directory that must not exist yet; never activates services |
| `version` | Print version |

### Installer

| Command | Description |
| --- | --- |
| `run`, `setup` | Full VPS bootstrap |
| `finish` | Resume after partial setup |
| `plant-bait`, `bait` | Retired; exits without modifying the running sensor |
| `start`, `stop`, `status` | Manage services |
| `uninstall [--purge]` | Reverse the install: restore SSH, remove services + binary. `--purge` also deletes the data dir and `cowrie` user. See [Uninstall](#uninstall). |

## CI

GitHub Actions runs on push and pull request:

- `scripts/check-utf8.sh` — fails on any tracked text file with a UTF-16 BOM or NUL bytes (see Troubleshooting for why this exists)
- `python3 -m unittest scripts/test_release_contracts.py` and `scripts/test_shardlure.py`
- `python3 -m unittest scripts/test_installer_safety.py scripts/test_ssh_transition.py` — installer filesystem and SSH transactions
- `scripts/check-cowrie-patches.sh` — anti-fingerprint patches still apply to the pinned Cowrie
- `gofmt -l` on all tracked Go files (formatting is enforced)
- `go mod verify`
- `go vet ./...`
- `go test -coverprofile=coverage.out ./...`
- `go build -o shardlure ./cmd/shardlure` + `shardlure version` smoke
- `scripts/ci-web-smoke.sh` — boots the web server and checks it serves
- a cross-build job for the release targets
- `scripts/install.sh` end to end on a disposable GitHub-hosted Ubuntu guest (see [Development and Contributing](https://github.com/hett-patell/ShardLure/wiki/Development-and-Contributing)); a tag cannot publish unless it passes

### Releasing

Releases are cut by pushing an annotated tag from an up-to-date `main`:

```bash
git switch main && git pull --ff-only origin main
git tag -a v2.0.0 -m 'ShardLure v2.0.0'
git push origin refs/tags/v2.0.0
```

CI does the rest: it builds and smoke-tests every target, runs the installer integration on a disposable Ubuntu guest, generates `SHA256SUMS`, uploads all assets to a draft release and publishes only after every upload succeeds. A failed build, test or upload leaves nothing published.

## Configuration

The installer writes `/var/lib/shardlure/shardlure.yaml`. You can also copy `shardlure.yaml.example`:

```yaml
data_dir: /var/lib/shardlure

admin_ips:
  - 100.x.x.x   # Tailscale IP or trusted admin workstation

ssh:
  admin_port: 2222
  honeypot_port: 22

dashboard:
  port: 8080
  # Change these to your VPS/operator location for the globe origin.
  home_lat: 19.0760
  home_lon: 72.8777
  home_city: Mumbai
  home_country: India
  home_cc: IN

journal:
  unit: ssh

cowrie:
  home: /var/lib/shardlure/cowrie
  json_log: /var/lib/shardlure/cowrie/var/log/cowrie/cowrie.json
  unit: cowrie          # systemd unit, read-only, for the honeypot uptime readout

capture:
  enabled: true
  evidence_dir: /var/lib/shardlure/evidence
  quarantine_fetch: true
  max_bytes: 52428800
  timeout_sec: 45
  # Pause capture writes (URL fetches, Cowrie download/tty copies) while the
  # evidence filesystem has less free space than this. Default 2147483648
  # (2 GiB); 0 disables the guard; negative is rejected. Paused work is not
  # claimed, so no retry attempt is spent, and it resumes on its own once
  # space returns. Separate from observability.min_free_bytes (readiness only).
  min_free_bytes: 2147483648
  # Re-fetch URLs that already served a payload: hourly for the first day,
  # every 6 h until day 7, daily after 6 straight failures, never after day
  # 10. A different binary is kept as a new sample. Default true; needs
  # enabled and quarantine_fetch.
  refetch: true
  # Read fetched text scripts (droppers, at most 1 MiB; never executed) and
  # queue the URLs inside them for quarantine fetch: at most 32 per script,
  # two levels deep, 32 a day per host. Default true; needs enabled and
  # quarantine_fetch.
  harvest_scripts: true

# How long events, enrichment cache entries, artifacts and TTY transcripts are
# kept before pruning. 0 disables purging (not recommended in production).
retention_days: 90

geoip:
  # Local GeoLite2/GeoIP2 City database. STRONGLY recommended: it is tier 1
  # (tried before any HTTP), resolves every attacker IP, and sends nothing to
  # a third party. With this set you can turn the two flags below OFF for
  # zero geo egress. Overridable with SHARDLURE_GEO_MMDB.
  # mmdb: /var/lib/shardlure/GeoLite2-City.mmdb
  enabled: false         # optional external lookup tier; opt in if wanted
  insecure_http: false   # disallow plaintext requests

intel:
  bazaar:
    api_key: ""
    tags: ["shardlure", "honeypot"]
    max_bytes: 33554432
    freshness_days: 10
  urlhaus:
    # abuse.ch issues ONE Auth-Key per account covering MalwareBazaar AND
    # URLhaus, so leaving this empty reuses intel.bazaar.api_key above.
    api_key: ""
    tags: ["shardlure", "honeypot"]
    active_days: 3       # only submit URLs confirmed serving within N days (1..3)
    anonymous: false     # hide your abuse.ch handle on the public record
  abuseipdb:
    report_enabled: false
    categories: [18, 22]
    min_probe_score: 60
    rewindow_hours: 24
    comment: ""           # appended to the generated report; carries no host/session id
```

Use `-config /path/shardlure.yaml` or `SHARDLURE_CONFIG` to override the path. API keys can also be set from the dashboard settings panel (stored in SQLite, takes precedence over env/config).

Do not commit your real config. `admin_ips` may reveal private network details such as Tailscale IPs.

**More payloads per attack.** A single fetch of the URL an attacker typed misses most of what they distribute, so `shardlure live` fetches more on its own, always through the same SSRF-hardened fetcher and size cap, and never executes anything. `capture.harvest_scripts` reads shell scripts that were already captured (as text, up to 1 MiB) and queues the URLs inside them, which is where droppers name their per-architecture binaries: up to 32 URLs per script, two levels deep, at most 32 new URLs a day per host. `capture.refetch` fetches a URL that served a payload again on a schedule (hourly for the first day, every 6 hours until day 7, daily once it has failed 6 times in a row, never at or after day 10, MalwareBazaar's age limit), so a server that swaps its binary yields every build: a different hash becomes a new sample, the same hash only records that the URL is still live and never makes an old sample look new. Only URLs without a query string whose first download looked like a payload (an ELF or PE binary, an archive, or a `#!` script) are re-fetched, a re-fetch that returns anything else counts as a failure and is not kept, and a URL stops after 4 new samples. Only one fetch per host runs at a time. Files attackers upload over scp/SFTP are archived with their session, like downloads. What is shared is stricter, never looser: a sample found only through a URL written inside a script reaches MalwareBazaar only if the classifier names its family or a malware behaviour (the attacker never fetched it, so where it came from proves nothing), and such URLs are never submitted to URLhaus or ThreatFox. Everything else passes the same MalwareBazaar, URLhaus and ThreatFox checks as before.

## Deployment

<img width="1918" height="964" alt="image" src="https://github.com/user-attachments/assets/1ef218d2-9fe6-44e0-8423-cac956ce6146" />

Use tar pipe deployment instead of direct `scp` for source files:

```bash
make deploy
# or
bash scripts/push-sources.sh arm
```

On the VPS:

```bash
cd ~/ShardLure/shardlure
bash scripts/fix-go-sources.sh
```

Run the exact `sudo install ...` command printed by `scripts/fix-go-sources.sh`;
it includes the randomized build path created for that run. Then finish setup:

```bash
sudo python3 scripts/shardlure.py finish
```

### Manual Journal Export

```bash
sudo journalctl -u ssh -S "30 days ago" -o short-iso --no-pager \
  | grep -E 'Invalid user|Failed password|Failed publickey|Accepted ' \
  > ~/journal-ssh-30d.log

shardlure ingest journal ~/journal-ssh-30d.log --replace
```

## Persona And Bait

`install/persona/` includes a simple production-server disguise and decoy files.

| Virtual path | Bait |
| --- | --- |
| `/opt/app/.env` | Fake DB, Redis, JWT, Stripe, and AWS values |
| `/opt/app/config/database.yml` | Fake Postgres credentials |
| `/home/ubuntu/.aws/credentials` | Fake AWS deploy profile |
| `/home/deploy/.ssh/id_rsa` | Fake deploy key |
| `/var/backups/nightly/db_credentials.txt` | Fake backup credentials |

All credentials are intentionally fake. Regenerate bait values per deployment so multiple honeypots are not fingerprinted by identical decoys.

### Decoy receipts and archive alerts

ShardLure can show opt-in Thinkst HTTP, DNS, MCP, and private credit-card
alert receipts, plus a separate mock inference decoy. Neither receiver serves
the dashboard, calls a real model, or counts receipts as SSH events. See the
[decoy setup and limitations](docs/canarytokens.md) and
[local archive alerts](docs/archive-alerts.md).

## IP Reputation Enrichment

The intel console's enrichment panel looks up any attacker IP against multiple
threat-intel providers in parallel, normalizes each into a verdict
(malicious / suspicious / benign / unknown) + score + tags, and caches results
for 24h in SQLite so you don't burn free-tier rate limits. Every provider is
opt-in via an environment variable; missing keys render as "not configured"
rather than failing the panel. Two providers are keyless and work out of the
box.

| Provider | Env var | Key? | Signal |
| --- | --- | --- | --- |
| AbuseIPDB | `SHARDLURE_ABUSEIPDB_KEY` | yes | Abuse-confidence score + report history |
| VirusTotal | `SHARDLURE_VT_KEY` | yes | Multi-engine detections |
| GreyNoise (community) | `SHARDLURE_GREYNOISE_KEY` | no (optional) | Internet-noise classification |
| Shodan InternetDB | — | no | Open ports, CPEs, known CVEs, host tags |
| AlienVault OTX | `SHARDLURE_OTX_KEY` | yes | Community pulse reputation + campaign tags |
| IPQualityScore | `SHARDLURE_IPQS_KEY` | yes | Fraud score + proxy / VPN / TOR / bot flags |
| IPinfo | `SHARDLURE_IPINFO_KEY` | yes | ASN / org / geo + privacy (hosting/proxy/vpn/tor) flags |

Set whichever keys you have (in your shell or the systemd unit) before running
`web` or `live`. Results are fail-open: a provider that errors or lacks a key
never blocks the others.

## Threat Intel Sharing (MalwareBazaar)

`shardlure share bazaar` submits captured payloads to [abuse.ch MalwareBazaar](https://bazaar.abuse.ch/). Each upload is automatically classified (ELF arch, static-vs-dynamic linkage, scripting language, and a short list of well-known family fingerprints — RedTail, Mirai, Komari, Traffmonetizer, XMRig, c3pool) and tagged. abuse.ch's server-side analysis (YARA, ClamAV, telfhash) then bolts on the heavy-duty signatures.

Before sending a sample, the CLI and dashboard share the same local gate.
The gate reads the selected evidence from the archive, verifies its actual size
and SHA-256, and classifies and uploads the exact verified bytes. The snapshot
limit is 32 MiB; configuration may tighten it. A recognized format, a completed
transfer, or a retained hash is not enough: sharing requires a supported family
or behavior signal. Cowrie uploads without an independent corroborating
download or quarantine fetch stay in the archive and are not offered for
submission. The dashboard also rate-limits submissions server-side.

**Setup**

1. Sign up at <https://auth.abuse.ch/> and copy your Auth-Key.
2. Edit `shardlure.yaml`:

    ```yaml
    intel:
      bazaar:
        api_key: "your-auth-key-here"
        tags: ["shardlure", "honeypot"]
        max_bytes: 33554432       # 32 MiB
        freshness_days: 10        # 0 = default 10; valid range is 0..10
    ```

3. Dry-run first to inspect what would ship:

    ```bash
    shardlure share bazaar --dry-run --limit 10
    ```

4. When the output looks right, drop `--dry-run`:

    ```bash
    shardlure share bazaar --limit 10
    ```

Re-running is safe: every sha256 we successfully submit (including `file_already_known` responses) is recorded in `bazaar_uploads` and skipped on the next run.

### Scheduled sharing (all three abuse.ch services)

`share` is an on-demand command: nothing runs it for you. The installer ships a
6-hourly timer that runs all three passes — MalwareBazaar, URLhaus and ThreatFox
— as one oneshot service per provider behind a shared target, so a provider that
fails cannot starve the other two. It is **installed but not enabled**: posting to
abuse.ch is egress under your account, so turning it on is a decision, not an
installer default.

```bash
sudo systemctl enable --now shardlure-share.timer   # opt in
systemctl list-timers shardlure-share.timer         # next run
journalctl -u shardlure-share-bazaar -n 20          # what the last pass did
```

Pass `--share-timer` to `install.sh` to enable it during installation, or set
`SHARE_TIMER=1`. A reinstall keeps an already-enabled timer enabled.

The cadence is not cosmetic: MalwareBazaar's 10-day freshness rule is measured
from first observation, so a capture that waits for an operator can age out of
policy — and a long gap lets more than one run's `--limit` (10 MalwareBazaar /
25 URLhaus / 25 ThreatFox) accumulate unshared. Every pass reuses the same vetting
gate as the CLI, so the timer cannot ship anything the manual command would not.

You can also share payloads from the web dashboard: open the payload inspector modal on any captured artifact and click **Share to MalwareBazaar**. Set `SHARDLURE_BAZAAR_KEY` in your environment or systemd unit for this to work. The Red Team tab's MalwareBazaar panel shows upload history and every unshared candidate in the freshness window with the vetting gate's decision, including *why* a sample was held back (SSH key, unconfirmed, …); its **pending** count is the number of samples the gate would actually accept, and its Upload / Upload all eligible buttons act only on those (the server re-checks each one).

**Flags**

| Flag | Default | Meaning |
| --- | --- | --- |
| `--dry-run` | false | print classification + destination without POSTing |
| `--limit N` | 10 | cap per-run uploads (0 = unbounded; a negative value is refused) |
| `--sha SHA` | – | select only this sample; dedup and `Vet` still apply |
| `--since DUR` | `freshness_days` (10d by default) | local candidate-selection window only |
| `--endpoint URL` | dashboard setting, then config | MalwareBazaar endpoint override |
| `--anonymous` | false | submit without attribution to your account |
| `--status` | – | list past uploads from `bazaar_uploads` instead of uploading |

Neither `--since` nor `--sha` bypasses `Vet`; they only choose which local artifacts enter the sharing pipeline.

**Why MalwareBazaar?** It's the de-facto sharing hub for honeypot-captured Linux malware. Their submission policy (confirmed malware only, no PUPs/adware, no file infectors, samples must not be older than 10 days) is enforced by the vetting gate described above before any upload, and again server-side by abuse.ch. Repeated violations get accounts banned — see `internal/intel/bazaar/vet.go` for the policy gate and `internal/intel/bazaar/client.go` for the fatal-status handling that halts the run on `user_blacklisted`. `--since`, the size cap, tags and endpoint default from the dashboard Settings panel (MalwareBazaar section) when set there, otherwise from `intel.bazaar.*` in the config — the same values the dashboard upload button uses. Each sample is judged from its freshest fetched row that has a file on disk, as the dashboard does.

## OTX Campaign Sharing

Set the **AlienVault OTX** API key under **Intel → Settings** (or set `SHARDLURE_OTX_KEY`), then open **Intel → Red Team → Campaigns**. Choose a campaign and click **Preview OTX Pulse**. Edit the title, description, and tags, then select **Review Pulse**. Check the final text and the read-only URLs, SHA-256 hashes, and UTC capture times before approving public publication.

ShardLure only includes URL-to-file matches backed by both a recorded campaign download and independently archived bytes whose hash still matches. URLs are marked inactive: these are historical observations, not a live blocklist. ShardLure does not copy raw logs, commands, credentials, source IPs, samples, or private campaign notes into the draft. Don't paste private details into the public text.

Publishing is manual. ShardLure saves the public Pulse link; edit an already published Pulse on OTX. If OTX might have received the submission but didn't confirm it, use **Check OTX** to look for the Pulse without resending it. The pending attempt stays recorded even if ShardLure restarts.

## URLhaus URL Submission

MalwareBazaar receives the payload **files**; [URLhaus](https://urlhaus.abuse.ch/) receives the **URLs those payloads were served from**. Since ShardLure's capture runner fetches attacker-supplied URLs itself (`origin=quarantine_fetch`), a successful fetch is first-hand proof that the URL was live and serving a payload — exactly what URLhaus wants.

```bash
shardlure share urlhaus --dry-run     # see what would go out
shardlure share urlhaus --limit 25    # submit
shardlure share urlhaus --status      # submission log
```

abuse.ch issues **one Auth-Key per account** for both services. Setting the MalwareBazaar key — in the Settings panel, `intel.bazaar.api_key`, or `SHARDLURE_BAZAAR_KEY` — arms URLhaus at the same time; the Settings status strip shows both as armed off that single key. `intel.urlhaus.api_key` / `SHARDLURE_URLHAUS_KEY` exist only to point the two at different accounts. The CLI and the dashboard resolve the key through the same DB > env > config path, so they can never disagree about whether sharing is configured.

**The vetting gate** (`internal/intel/urlhaus/vet.go`) enforces URLhaus's submission policy locally, before any network call. Hard rejects always win:

| Rule | Why |
| --- | --- |
| must be a real `http(s)://` URL | rejects the capture runner's internal dedup pseudo-keys (`cowrie-download:`, `cowrie-event:`, `cowrie-tty:`), which are keys, not addresses |
| `origin=quarantine_fetch` only | we must have fetched it ourselves; cowrie-side origins carry no verified URL |
| `status=fetched` + real payload hash + ≥ 64 bytes | proves the URL actually served a file (a failed fetch proves the opposite) |
| public IP / hostname only | policy explicitly forbids RFC1597/RFC6890 addresses for automated submitters; also keeps your own tailnet out of a public dataset |
| no URL shorteners / redirectors | they host no payload |
| no SSH keys, no unclassifiable blobs | "payload" means a file that harms once executed |
| fetched within `active_days` (default 3) | URLhaus does not want dead URLs |

Re-running is safe: submitted URLs are recorded in `urlhaus_submissions` and skipped next run. That ledger is **never purged** (unlike caches) — dropping a row would mean re-submitting the same URL upstream.

Before a URL is submitted, ShardLure also asks URLhaus's **read-only query API** whether it already lists it. Other reporters are often faster, and a batch containing duplicates is refused by the submission endpoint in a shape the client cannot parse — the whole batch fails. A URL found already listed is recorded as `already_listed` and skipped: it never reaches the submission endpoint, costs no `--limit` slot, and is not counted as a submission of yours (the panel still shows it in the log so the reason is visible). A lookup failure skips that URL rather than submitting something unchecked. The lookup endpoint is separate from the submission endpoint and can be overridden with `--lookup-endpoint`; the Settings/live `urlhaus.endpoint` knob applies to submission only. `--dry-run` promises not to contact URLhaus, so it cannot see already-listed URLs and may preview slightly more than a real run submits.

### Dashboard panel (Blue Team)

The **Blue Team** tab carries a *URLhaus URL sharing* panel — the defensive counterpart to the Red tab's MalwareBazaar panel (bazaar ships the payload files, URLhaus ships the URLs). It shows submitted / eligible / candidate counts and a per-candidate table that renders **the vetting gate's actual decision**, including the reason anything was held back:

| url | kind | size | confirmed | gate | action |
| --- | --- | --- | --- | --- | --- |
| `http://185.7.214.3/bins/x86.sh` | Shell script | 210B | 04:44 | eligible | ▲ submit |
| `http://10.0.0.7/internal.sh` | Shell script | 210B | 03:44 | private or special-purpose IP address | — |
| `http://bit.ly/abc123` | Shell script | 210B | 02:44 | URL shortener / redirector, not a payload host | — |

Rejected rows are dimmed and have no button, so the policy is legible instead of silently dropping rows. **Submit All** and the per-row buttons both confirm with an explicit count first — this is a live, public, irreversible submission.

The button is not a policy bypass: the server re-runs `urlhaus.Vet` on every request, so a hand-crafted `?url=` for something ineligible is refused, and a stale row in a long-open tab can't push through a URL that has since gone stale. A batch mutex stops a double-click from racing the dedup ledger. Endpoints: `GET /api/intel/urlhaus` (read-only state) and `POST /api/intel/urlhaus/submit` (optionally `?url=` for one row).

The non-secret knobs (endpoint, tags, active window, anonymous) live in **Settings → URLhaus sharing** and apply live. There is deliberately **no URLhaus key field** there — one abuse.ch key covers both services, and a second field would let them drift apart.

## VirusTotal Payload Lookup

Captured payload hashes can be checked against VirusTotal without ever uploading a file — only the sha256 leaves the host, so nothing about the honeypot or session is disclosed.

- `GET /api/intel/payload/vt?sha=<sha256>` — **on-demand** single lookup (spends quota)
- `GET /api/intel/payload/vt?sha=<sha256>&cache=1` — cache-only, never calls out
- `GET /api/intel/payloads/vt/cached?shas=a,b,c` — bulk cache-only decorator for list views

VirusTotal's free tier allows roughly **4 requests/minute**, which drives the design: lookups are on-demand (an analyst opening a payload), never a background sweep, and verdicts are cached in `payload_intel` for **30 days** (7 days for "not found"). That long TTL is safe because a file hash is immutable — unlike an IP reputation. Concurrent lookups of the same hash collapse into one API call, and rate-limit/error responses are **never** cached, so a transient 429 can't poison the cache. On a live-fetch failure a stale cached verdict is returned rather than blanking a verdict the analyst already had.

A `404` from VirusTotal is surfaced as a first-class result (`found: false`), not an error — for a honeypot, "nobody has ever seen this sample" is a genuinely interesting finding. Uses the same `SHARDLURE_VT_KEY` as IP enrichment (one VT account covers both).

## AbuseIPDB Reporting

`shardlure report abuseipdb` reports confirmed brute-force actors back to the AbuseIPDB community feed. This is the give-back half of enrichment — you consume the threat-intel feed via `/check`, and contribute back via `/report`.

Every candidate passes a **vetting gate** (`internal/intel/abuseipdb/vet.go`) before anything is sent:

- Actor must have a ProbeScore above the configured floor (default 60).
- Private, reserved, and admin IPs are never reported.
- A 24h re-report window prevents spamming the API (AbuseIPDB permits 15min, but 24h keeps us well within fair use).
- The generated comment carries session stats (event count, username count, MITRE TTPs) but NOTHING identifying the honeypot host.

The same gate runs for the CLI and the dashboard’s **Report shown** button.
The dashboard sends only the confirmed IPs, displays per-IP progress, and
prevents concurrent batches. Provider pacing and re-report limits still apply.

**Setup**

1. Ensure `SHARDLURE_ABUSEIPDB_KEY` is set (same key as enrichment).
2. Opt in via `shardlure.yaml`:

    ```yaml
    intel:
      abuseipdb:
        report_enabled: true
        categories: [18, 22]       # 18=Brute-Force, 22=SSH
        min_probe_score: 60
        rewindow_hours: 24
    ```

3. Dry-run first:

    ```bash
    shardlure report abuseipdb --dry-run --limit 10
    ```

4. When the output looks right, drop `--dry-run`:

    ```bash
    shardlure report abuseipdb --limit 25
    ```

**Flags**

| Flag | Default | Meaning |
| --- | --- | --- |
| `--dry-run` | false | print what would be reported without contacting AbuseIPDB |
| `--limit N` | 25 | cap per-run reports (0 = unbounded; a negative value is refused) |
| `--min-probe N` | 60 | minimum actor ProbeScore to report (0-100) |
| `--rewindow N` | 24 | hours before a reported IP may be reported again |
| `--status` | – | list past reports from `abuseipdb_reports` instead of reporting |

## Backup And Recovery

`shardlure backup` takes and restores consistent snapshots while collection keeps running.

Run these as the account the service runs as. That is `shardlure` on hosts installed by v2.8.0 and root on hosts upgraded from v2.7.x. The database belongs to that account, and any other one, root included, is refused with `database ownership mismatch`.

```bash
SVC=$(systemctl show -p User --value shardlure-live); SVC=${SVC:-root}
sudo install -d -o "$SVC" -g "$SVC" -m 0700 /var/backups/shardlure

# Snapshot the live collection (reads the same config the service uses).
sudo -u "$SVC" shardlure -config /var/lib/shardlure/shardlure.yaml \
  backup create --output /var/backups/shardlure/2026-09-25

# Check a bundle before relying on it.
sudo -u "$SVC" shardlure backup verify --input /var/backups/shardlure/2026-09-25

# Restore into a NEW directory the service account owns. Nothing running is touched.
sudo install -d -o "$SVC" -g "$SVC" -m 0700 /var/lib/shardlure-restore
sudo -u "$SVC" shardlure backup restore --input /var/backups/shardlure/2026-09-25 --to /var/lib/shardlure-restore/data
```

The destination's parent directories must be owned by root or the service account. For example, a `/srv` owned by `ubuntu` is refused.

- **What a bundle holds.** A SQLite snapshot taken through the database's own backup API (safe on a live WAL database), the configuration exactly as the service parsed it, referenced evidence files, Cowrie's JSON logs, downloads and TTY logs, and a `manifest.json` with every file's hash and size. `--include-file` adds extra administrative files. `create` refuses a bundle that would leave less than `capture.min_free_bytes` free on the output filesystem.
- **Ownership and limits.** Bundle directories are `0700` and files `0600`. The manifest is format v1, capped at 64 MiB and 1,000,000 entries. Every operation times out after 30 minutes unless `--timeout` says otherwise.
- **Failure is visible.** A bundle is staged under a private `.incomplete` name and only published once every write and `fsync` succeeded. If `backup create` fails before publishing, it removes its own staging directory on Linux, and nothing else. If that cleanup fails, or on other platforms, the staging directory is kept and the command prints its path. If publication fails late, the output keeps its incomplete marker and the command does not report success. A refused source file, such as a symlinked config or `--include-file`, is named in the error with the reason.
- **Restore never overwrites.** The destination must not exist. Restore re-checks every hash, remaps stored evidence paths into the new directory, resets Cowrie file cursors so a later replay deduplicates instead of duplicating history, and writes `shardlure.recovery.yaml` (capture and retention disabled) plus `recovery-report.json` describing every transformation. Your original config, settings, annotations and submission ledgers are preserved unchanged.
- **Activation is manual.** Restore does not start, stop or reconfigure any service. Review the report, point a service at the recovered config, and enable capture and retention yourself when you are satisfied.
- **Nothing is deleted.** No backup command removes old bundles, source evidence or published incomplete output. The only thing removed is a failed run's own unpublished staging directory.

## Health And Metrics

The web server exposes three operational endpoints:

| Endpoint | Meaning |
| --- | --- |
| `/healthz` | The process is serving and its required workers are alive |
| `/readyz` | Startup finished, samples are fresh and storage has room; `503` while starting, draining or degraded |
| `/metrics` | Prometheus text: worker state, queue depths, checkpoints, disk space and outbound request/record counts, with fixed label sets only |

- **Access.** These endpoints follow the `/debug/*` rule. With `SHARDLURE_DASH_TOKEN` set they need the token as a header; without one they answer only loopback connections. A `?token=` query is refused. A trusted reverse proxy (below) cannot reach them without a token.
- **Sampling.** Health is sampled every 5 seconds with a 1-second budget. Readiness fails if the newest sample is older than 15 seconds. Expensive gauges refresh at most once a minute and report their age rather than a silent zero.
- **Disk threshold.** `observability.min_free_bytes` (default 268435456, 256 MiB) marks the data volume not ready below that free space. `0` disables only this check.
- **Capture pause.** `shardlure_capture_paused` is `1` while capture writes are paused because the evidence filesystem is below `capture.min_free_bytes` (default 2 GiB). A pause is not a failure and does not affect `/readyz`; the dashboard's Settings tab shows a warning flag and the journal logs one line per pause/resume. Only `shardlure live` captures, so `web` always reports `0`.
- **Payload funnel metric:** `shardlure_payload_funnel{window="24h"|"7d",stage=...}` counts Cowrie sessions, hashes that meet the MalwareBazaar pre-filter, and submission outcomes. It refreshes every five minutes; `shardlure_payload_funnel_available` is `0` before the first refresh, after a failed one, or when the last good sample is more than 15 minutes old. The same sample backs `/api/intel/funnel` and the Blue Team **Payload collection** panel, which also show archive outcomes split by transfer direction.

### Behind a reverse proxy

By default ShardLure trusts nothing about the client beyond the TCP peer, and `X-Forwarded-*` headers never grant trust. To terminate HTTPS at a proxy, set both keys in the `dashboard` section:

```yaml
dashboard:
  public_origin: https://shardlure.example.internal
  trusted_proxies:
    - 127.0.0.1        # the proxy's literal address, or a CIDR prefix
```

Both keys are required together. `public_origin` must be an `http(s)://host[:port]` origin with no path. `trusted_proxies` accepts up to 256 literal addresses or prefixes, and rejects `/0` catch-alls. Only requests whose direct peer is on that list, and whose `Host` matches the public origin, are treated as proxied; session cookies then carry `Secure`. **A proxy also requires `SHARDLURE_DASH_TOKEN`:** token-less mode means "the caller is on this host", and a proxy connects from this host on behalf of remote clients, so every page, API and debug request it forwards without a token is refused with 403.

## Architecture

```text
+-------------+     +--------------+     +-------------+
|  Cowrie :22 | --> | cowrie.json  | --> |             |
+-------------+     +--------------+     |   SQLite    |
                                         |   actors    | --> web :8080
+-------------+     +--------------+     |   events    |     TUI
| journal ssh | --> |  tail/seed   | --> |             |
+-------------+     +--------------+     +-------------+
```

- **Journal actors:** `journal:<src_ip>`, clustered by username playbook (their attempted-username distribution is their personality).
- **Cowrie actors:** `cowrie:<hassh>`, clustered by HASSH fingerprint (TLS-but-for-SSH client identity hash).
- **Admin IPs:** explicitly excluded from clustering so you don't accidentally classify yourself as a "fast_dictionary_spray" actor.

## Security Notes

- **Loopback default:** The dashboard binds to `127.0.0.1:8080` by default. Wildcard, public, and hostname binds require an explicit `SHARDLURE_DASH_TOKEN` at startup and during operation.
- **Cookie auth:** Browser sign-in uses a same-origin form and a distinct `HttpOnly`, `SameSite=Strict` session cookie. Browser sessions end when ShardLure restarts or the token changes. Links and browser storage do not carry the operator token. Legacy `?token=` sign-in redirects to a clean URL, but the first request may already be in browser or proxy records; rotate tokens previously shared in URLs.
- **Security headers:** Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a restrictive `Content-Security-Policy` — `connect-src` is limited to `'self'`; `script-src` allows local and inline scripts (every script, including the WebGL globe engine, is vendored and embedded in the binary, so no CDN sits in the supply chain of an authenticated page and the dashboard works air-gapped), `frame-ancestors none`, and `font-src` uses `'self'` and `style-src` allows local and inline styles: the dashboard typography is vendored under `/fonts/` (latin subsets, SIL OFL), so a page load makes no request to any third-party host and renders identically on an air-gapped box.
- **Open-mode restrictions:** Wordlist previews, TXT downloads and coverage counts require a configured dashboard token even on loopback. All settings changes, credential rotation, live provider lookups and submissions also require a token. The coverage disclosure distinguishes explicitly blank Cowrie passwords, unrecorded passwords and unreadable states; TXT remains a legacy nonempty format and may be ambiguous. Debug endpoints stay loopback-only in tokenless mode; other dashboard telemetry still needs a restricted network.
- **Token rotation:** Rotating the dashboard token via Settings automatically updates the session cookie so the operator's session survives.
- Verify `ssh -p 2222 user@host` in a second terminal **before** closing your original session. "I'll fix it in the morning" SSH stories never end well.
- Keep the dashboard on Tailscale or another private network. Exposing the dashboard to the internet is what we call self-doxxing.
- Set `SHARDLURE_DASH_TOKEN` for dashboard defense in depth (constant-time compared, sent as `Authorization: Bearer …` or `X-ShardLure-Token`).
- **Geolocation, in order of preference:** (1) set `geoip.mmdb` to a local GeoLite2/GeoIP2 database — zero egress, full coverage, and you can then leave the HTTP tier off entirely; (2) `SHARDLURE_IPAPI_KEY` for HTTPS lookups via ip-api Pro; (3) plaintext `http://ip-api.com`, which needs both `SHARDLURE_GEO_HTTP=1` and `SHARDLURE_GEO_INSECURE_HTTP=1` and **discloses every attacker IP you look up to the network path in cleartext**. External geolocation is opt-in in all cases.
- Cowrie SSH host keys are regenerated during install so you don't share a fingerprint with every other lazy honeypot on Shodan.
- Keep bait credentials fake. Yes really. Do not get clever and put "almost real" creds in there.
- The SQLite database is chmod'd to `0600` automatically — it can contain attacker-supplied passwords, which sometimes overlap with their *actually reused* real ones. Treat the file like a loaded gun.

## Troubleshooting

### NUL Bytes Or UTF-16 Corruption

Symptoms (your editor/transfer pipeline silently re-encoded your source files):

- `SyntaxError: null bytes`
- `cannot execute binary file`
- `unexpected NUL in input`

This is not a you-problem, it's a tooling-problem. Fix:

```bash
bash scripts/push-sources.sh arm
```

Avoid direct `scp` for Go/Python sources in this project. We are not in our `scp` era.

### Cowrie PTY Or Shell Fails

Ensure `cowrie.cfg` points at the real Cowrie data path:

```ini
data_path = /var/lib/shardlure/cowrie/src/cowrie/data
state_path = /var/lib/shardlure/cowrie/var/lib/cowrie

[shell]
filesystem = /var/lib/shardlure/cowrie/src/cowrie/data/fs.pickle
```

### `fsctl ls` Does Not Work

`fsctl` does not implement `ls`. Verify bait through the honeypot shell or inspect `honeyfs`:

```bash
ls /var/lib/shardlure/cowrie/honeyfs/opt/app/
```
<img width="1536" height="1024" alt="image" src="https://github.com/user-attachments/assets/e62fe09e-e9fb-4d4e-891e-342298640e08" />

## Uninstall

Tearing ShardLure down means undoing everything the installer did: restoring
real SSH to port 22, removing the two systemd services and the binary, and
(optionally) deleting Cowrie, the captured-intel database, and the `cowrie`
user. There are two ways to do it — the built-in command (recommended) and a
fully manual walkthrough if you'd rather see every step.

> **The same golden rule as install:** SSH gets reconfigured. Keep a working
> session open and verify connectivity on the restored port **before** you log
> out. The uninstaller restores SSH *first*, before touching anything else,
> precisely so a half-finished teardown can't strand you.

### Option A — the `uninstall` command (recommended)

```bash
# Stops + removes services and the binary, restores the original sshd_config,
# removes the authbind/ufw rules — but KEEPS your data (DB, evidence, config):
sudo python3 scripts/shardlure.py uninstall

# Same, but ALSO delete /var/lib/shardlure (Cowrie clone, captured payloads,
# the SQLite intel DB) and remove the 'cowrie' system user:
sudo python3 scripts/shardlure.py uninstall --purge
```

What it does, in order (SSH first, on purpose):

1. **Restore SSH** — copy `/etc/ssh/sshd_config.shardlure-bak` back over
   `/etc/ssh/sshd_config`, delete the `99-shardlure-admin.conf` drop-in, run
   `sshd -t`, and only then reload. If the validated config fails the test it
   **aborts the reload** rather than risk your running sshd.
2. **Remove services** — stop, disable, and delete `cowrie.service` and
   `shardlure-live.service`; `daemon-reload`.
3. **Remove the binary** — `/usr/local/bin/shardlure` — and the persona
   regeneration scripts `cowrie.service` ran before every start
   (`/usr/local/lib/shardlure/persona`, plus its `shardlure` parent if that
   leaves it empty). Only files the installer wrote are deleted; anything else
   found there is kept and logged. If you installed with `SHARDLURE_PERSONA_LIB`,
   set the same value for uninstall.
4. **Remove the authbind byport file** (only created when the honeypot port is
   < 1024).
5. **Firewall** — delete the honeypot and dashboard `ufw allow` rules. The
   **admin SSH rule is left in place on purpose** so you can't lock yourself out.
6. **Data** — kept by default; deleted only with `--purge` (along with the
   `cowrie` user).

> **Custom ports?** The firewall/authbind cleanup needs to know which ports you
> used. If you didn't install on the defaults (22/2222/8080), pass them via
> environment variables so the right rules are removed (SSH restore + service +
> binary removal are port-independent and always correct regardless):
>
> ```bash
> sudo SHARDLURE_HONEYPOT_PORT=22 SHARDLURE_ADMIN_PORT=2222 SHARDLURE_DASH_PORT=8080 \
>   python3 scripts/shardlure.py uninstall --purge
> ```

After it finishes, **verify SSH from a second terminal** on the restored port
(by default 22 once Cowrie is gone) before closing your session.

### Option B — manual teardown

Do this if the script isn't available or you want to inspect each step. Run as
root.

```bash
# 1. Restore real SSH FIRST (so you can't get locked out).
sudo cp /etc/ssh/sshd_config.shardlure-bak /etc/ssh/sshd_config   # if the backup exists
sudo rm -f /etc/ssh/sshd_config.d/99-shardlure-admin.conf
sudo sshd -t && sudo systemctl reload ssh                          # only reload if -t passes
#   No backup? Re-enable the original Port line by hand in /etc/ssh/sshd_config,
#   then `sudo sshd -t && sudo systemctl reload ssh`. VERIFY in a 2nd terminal.

# 2. Stop, disable, and remove the systemd services.
sudo systemctl stop shardlure-live.service cowrie.service
sudo systemctl disable shardlure-live.service cowrie.service
sudo rm -f /etc/systemd/system/shardlure-live.service /etc/systemd/system/cowrie.service
sudo systemctl daemon-reload
sudo systemctl reset-failed

# 3. Remove the binary.
sudo rm -f /usr/local/bin/shardlure

# 4. Remove the authbind byport file (only if your honeypot port was < 1024).
sudo rm -f /etc/authbind/byport/22       # use your honeypot port

# 5. Revert firewall rules (skip the admin SSH port!).
sudo ufw delete allow 22/tcp             # honeypot port
sudo ufw delete allow 8080/tcp           # dashboard port
#   Leave the admin SSH port (e.g. 2222) allowed until you've confirmed SSH on 22.

# 6. Delete Cowrie, captured intel, and the cowrie user (DESTRUCTIVE — skip to keep data).
sudo rm -rf /var/lib/shardlure
sudo userdel -r cowrie
```

> `apt`/`dnf`/`pacman` packages installed as dependencies (git, python venv,
> authbind, Go, build tools) are **not** removed by either method — they're
> shared system packages and removing them could break unrelated things. Remove
> them yourself only if you're sure nothing else needs them.

### What's left behind (and is safe to keep)

- Installed OS packages (see above).
- Any extra `ufw` rules you added by hand.
- Without `--purge`: `/var/lib/shardlure` and the `cowrie` user — your captured
  intel survives so you can archive it. Treat the SQLite DB like a loaded gun
  (it holds attacker-supplied passwords) and `shred`/securely delete it when done.

## Roadmap

- [x] Cowrie JSON ingest (HASSH, commands, payloads)
- [x] Stealth persona and bait file planting
- [x] Live journal tail and Cowrie append ingest
- [x] Configurable dashboard home point via YAML (`dashboard.home_*`)
- [x] Incremental Cowrie ingest (offset + inode tracking, no more O(file) per tick)
- [x] Idempotent journal append (dedup against existing events)
- [x] Graceful shutdown on SIGINT/SIGTERM (so Ctrl-C is no longer a war crime)
- [x] DB chmod 0600 + sshd-config auto-rollback on failed reload
- [x] MalwareBazaar payload sharing (CLI + one-click dashboard upload)
- [x] Obsidian and Kiln redesign — one header on both pages, heat-coded recency, Atkinson Hyperlegible type
- [x] Dashboard widgets: sensor activity, geography, credentials, brute-force radar, live timeline
- [x] Rolling sensor activity with a local historical baseline and separate host SSH acceptances
- [x] Widget verification harness (`scripts/verify-widgets.py`) — every dashboard number recomputed from SQL
- [x] Persistent geo cache (SQLite-backed, survives restarts)
- [x] MalwareBazaar dashboard widget (stats + upload history + family classification)
- [x] Incremental cowrie actor rebuild (per-tick cost is O(touched), not O(all history))
- [x] Seven IP-reputation providers (AbuseIPDB, VirusTotal, GreyNoise, Shodan, OTX, IPQualityScore, IPinfo)
- [x] Dashboard auth token forwarded on every request + cross-page navigation
- [x] One-command uninstall (`uninstall [--purge]`) with SSH-restore-first safety
- [x] Full-window analytics — MITRE/TTP/IOC/graph/deobf cover the whole selected window (not a recent sample), with capped widgets disclosing "N of M"
- [x] Multi-theme support (Obsidian and Kiln) with live switching
- [x] 3D Cobe globe with WebGL arcs, drag rotation, and proper listener lifecycle
- [x] Dashboard settings panel (API keys and theme — masked + connection-tested; home remains YAML)
- [x] Runtime keystore (DB > env > config precedence, no restart needed)
- [x] AbuseIPDB outbound reporting (CLI + dashboard Report shown, vetting gate, 24h dedup)
- [x] Tunnel/proxy target tracking (`direct-tcpip` aggregation + red-team widget)
- [x] Connection-driven globe (turns to each new source, labels it, draws its route)
- [x] Ambient globe dashboard (analyst widgets consolidated in `/intel`)
- [x] Intel command palette (actors / IPs / sessions / commands / payloads)
- [x] GeoLite2 MMDB enrichment (local tier-1 geo: full coverage, zero egress, works air-gapped)
- [x] URLhaus URL submission (share the malware-distribution URLs, not just the payloads)
- [x] VirusTotal payload-hash lookup (on-demand, long-TTL cached — free tier is ~4 req/min)
- [ ] Real-time WebSocket feed (current dashboard polls every 5s, which is fine but mid)

## FAQ (Frequently Asked Vibes)

**Q: Does this make my server safer?**
A: Marginally. It moves real SSH to a private port (good) and runs a fake one (interesting). The main value is *intel*: you learn what botnets are doing to boxes that look like yours.

**Q: Will I get cool maps?**
A: Yes. There is a globe. It turns to face whoever just knocked and traces their route to your box in ember, like you're in a 2007 hacker movie. The intel console has a threat meter, brute-force radar, and attack geography panel.

**Q: Is this production-ready?**
A: It's "single-VPS, one-operator, runs-on-my-laptop" ready. If you want a fleet, you'll want to front the SQLite with something less single-writer. PRs welcome.

**Q: Why Go + Python?**
A: Cowrie is Python. The ingest, classifier, and dashboard are Go because parsing a million journal lines in Python on a 1-vCPU droplet is suffering. The Python is *only* the installer.

**Q: The bait files. Are they convincing?**
A: They're convincing to bots. A human auditing them for 30 seconds would clock the fake Stripe keys. That's fine — bots are the customer here.

## License

GPL-3.0 - see [LICENSE](LICENSE).

---

## The Shard ecosystem

| Repo | What it does |
|---|---|
| [ShardLure](https://github.com/hett-patell/ShardLure) | SSH honeypot + threat-intel dashboard |
| [ShardC2](https://github.com/hett-patell/ShardC2) | Red-team C2 framework in Go |
| [ShardFlow](https://github.com/hett-patell/ShardFlow) | Layer-2 LAN workbench (ARP, drop, throttle) |
| [ShardShell](https://github.com/hett-patell/ShardShell) | PHP post-exploitation shell |
| [ShardPass](https://github.com/hett-patell/ShardPass) | Minimal TOTP authenticator (Chrome MV3) |
| [ShardPet](https://github.com/hett-patell/ShardPet) | Pixel-Pokémon browser extension |
| [ShardTune](https://github.com/hett-patell/ShardTune) | Spotify controller + listening analytics (Chrome/Brave) |
