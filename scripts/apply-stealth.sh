#!/usr/bin/env bash
# Apply ShardLure stealth persona to Cowrie — run on VPS or pipe: ssh arm 'bash -s' < scripts/apply-stealth.sh
set -euo pipefail

COWRIE_HOME="${COWRIE_HOME:-/var/lib/shardlure/cowrie}"
SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo ".")"
PERSONA="${PERSONA_DIR:-${SCRIPT_DIR}/../install/persona}"
if [[ ! -d "$PERSONA" && -d "${HOME}/ShardLure/shardlure/install/persona" ]]; then
  PERSONA="${HOME}/ShardLure/shardlure/install/persona"
fi

echo "[stealth] cowrie=$COWRIE_HOME persona=$PERSONA"

# Preflight the source patches (read-only) before touching the persona: on a
# Cowrie checkout at another pin the orchestrator refuses, and once the steps
# below had run, the next restart served the new persona over unpatched
# Cowrie (final review M-3). Move the checkout to install/cowrie.commit first.
if [[ -f "$PERSONA/apply-patches.py" ]] && ! sudo python3 "$PERSONA/apply-patches.py" "$COWRIE_HOME" --check; then
  echo "[stealth] ERROR: Cowrie at $COWRIE_HOME does not take this patch set (pin: $(cat "$PERSONA/../cowrie.commit" 2>/dev/null || echo unknown)); nothing changed" >&2
  exit 1
fi

# --- honeyfs persona (looks like a boring prod Ubuntu box) ---
if [[ -d "$PERSONA/honeyfs" ]]; then
  echo "[stealth] syncing honeyfs persona"
  sudo rsync -a "$PERSONA/honeyfs/" "$COWRIE_HOME/honeyfs/"
else
  echo "[stealth] inline honeyfs (persona dir missing)"
  sudo mkdir -p "$COWRIE_HOME/honeyfs/etc" "$COWRIE_HOME/honeyfs/proc"
  echo 'prod-app-server-01' | sudo tee "$COWRIE_HOME/honeyfs/etc/hostname" >/dev/null
  echo 'Ubuntu 22.04.4 LTS' | sudo tee "$COWRIE_HOME/honeyfs/etc/issue.net" >/dev/null
fi

# --- txtcmds: realistic command output stubs (anti-fingerprinting) ---
if [[ -d "$PERSONA/txtcmds" ]]; then
  echo "[stealth] syncing txtcmds persona (anti-fingerprint stubs)"
  TXTCMDS_DST="$COWRIE_HOME/share/cowrie/txtcmds"
  sudo mkdir -p "$TXTCMDS_DST"
  sudo rsync -a "$PERSONA/txtcmds/" "$TXTCMDS_DST/"
  # rsync only adds: retire the stubs the persona no longer ships (the
  # static bin/uname shadowed Cowrie's uname for /bin/./uname; same list as
  # shardlure.py RETIRED_TXTCMDS).
  sudo rm -f "$TXTCMDS_DST/bin/uname"
else
  echo "[stealth] no txtcmds dir in persona — skipping"
fi

SHARDLURE_PY="${SCRIPT_DIR}/shardlure.py"
[[ -f "$SHARDLURE_PY" ]] || SHARDLURE_PY="${PERSONA}/../../scripts/shardlure.py"

# The rsyncs above keep the checkout's owner: hand honeyfs and share back to
# the cowrie account before the persona steps, which run as that account.
early_owned=()
for d in "$COWRIE_HOME/honeyfs" "$COWRIE_HOME/share"; do [[ -d "$d" ]] && early_owned+=("$d"); done
if (( ${#early_owned[@]} )); then sudo chown -R cowrie:cowrie "${early_owned[@]}"; fi

# --- per-start persona regeneration (cowrie.service ExecStartPre) ---
# The unit re-runs gen-time-persona and persona-fs as the cowrie account before
# every start, from a root-owned copy outside the Cowrie tree
# (${SHARDLURE_PERSONA_LIB:-/usr/local/lib/shardlure/persona}; the account
# cannot read the checkout). shardlure.py installs it (PERSONA_REGEN_FILES,
# PERSONA_REGEN_LIB): root writes only into a directory no other account can
# change, never through the Cowrie tree, and removes the copy older versions
# kept in $COWRIE_HOME/shardlure-persona without following anything there.
# Without it a restart leaves the motd's "Last login" naming a session last
# no longer shows. Inert under a unit rendered before Task 8 until the unit is.
# The two steps below run from the same copy.
if [[ -f "$SHARDLURE_PY" ]]; then
  echo "[stealth] deploying per-start persona regeneration"
  sudo python3 "$SHARDLURE_PY" persona-regen-install "$COWRIE_HOME" \
    || echo "[stealth] WARN: persona regeneration not installed; a restart will not refresh the time persona"
else
  echo "[stealth] WARN: scripts/shardlure.py not found; a restart will not refresh the time persona"
fi

# --- time persona: regenerate time-sensitive files against the live clock ---
# Frozen uptime/last/who + /proc/uptime are a honeypot tell vs Cowrie's live
# `date`. Runs AFTER the txtcmds rsync so it overwrites the just-synced stubs.
# shardlure.py runs the generator as the cowrie account over the tree that
# account owns (never root writing through it; Task 8 review m-3).
if [[ -f "$SHARDLURE_PY" ]]; then
  echo "[stealth] refreshing time-sensitive persona against live clock"
  sudo python3 "$SHARDLURE_PY" time-persona "$COWRIE_HOME" \
    || echo "[stealth] WARN: time-persona generator failed; time files may be stale (fingerprintable)"
fi

# --- persona filesystem nodes (fs.pickle) ---
# The same edits plant_bait_files makes on a fresh install, after the time
# persona so the regenerated motd's node is sized from the final file: the 22.04 tool
# nodes `command -v`/`type` resolve against, phil's home dropped, the persona
# users' homes, node sizes from honeyfs. Without them the patched resolver
# reports sudo/crontab/ping absent (Task 7 review I-1). Idempotent. Like the
# time persona it runs as the cowrie account over that account's tree.
if [[ -f "$SHARDLURE_PY" ]]; then
  echo "[stealth] applying persona filesystem nodes"
  sudo python3 "$SHARDLURE_PY" persona-fs "$COWRIE_HOME" \
    || echo "[stealth] WARN: persona filesystem nodes not applied (fingerprintable)"
else
  echo "[stealth] WARN: scripts/shardlure.py not found; persona filesystem nodes not applied"
fi

# --- userdb: realistic weak creds, no *:* honeypot catch-alls ---
if [[ -f "$PERSONA/userdb.txt" ]]; then
  sudo cp "$PERSONA/userdb.txt" "$COWRIE_HOME/etc/userdb.txt"
else
  sudo tee "$COWRIE_HOME/etc/userdb.txt" >/dev/null <<'EOF'
root:x:root
root:x:123456
ubuntu:x:ubuntu
admin:x:admin
deploy:x:deploy
oracle:x:oracle
EOF
fi
sudo chown cowrie:cowrie "$COWRIE_HOME/etc/userdb.txt"

# --- cowrie.cfg: consistent banner, kernel, hostname; hide sensor name ---
sudo python3 <<PY
from pathlib import Path

cowrie_home = Path("${COWRIE_HOME}")
cfg_path = cowrie_home / "etc/cowrie.cfg"
persona_cfg = Path("${PERSONA}") / "cowrie-stealth.cfg"

stealth = persona_cfg.read_text() if persona_cfg.exists() else """
[honeypot]
hostname = prod-app-server-01
sensor_name = prod-app-server-01
internet_facing_ip = 10.0.0.14
download_limit_size = 52428800
download_idle_timeout = 60
session_cpu_limit = 10
interactive_timeout = 300
ttylog_limit_size = 10485760
ttylog_min_free = 2147483648
boot_offset = 3640620

[shell]
arch = linux-x64-lsb
kernel_name = Linux
kernel_version = 5.15.0-94-generic
kernel_build_string = #104-Ubuntu SMP Tue Jan 9 15:25:40 UTC 2024
hardware_platform = x86_64
operating_system = GNU/Linux
ssh_version = OpenSSH_8.9p1 Ubuntu-3ubuntu0.6, OpenSSL 3.0.2 15 Mar 2022
# == cowrie-stealth.cfg (measured on arm; see its comment): a larger cap stalls
# every session for up to the 10 s parse timeout, then answers a syntax error.
max_input_size = 16384

[ssh]
version = SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6

[output_malwarebazaar]
enabled = false

[output_otx]
enabled = false
"""

def parse_ini(text):
    sections = {}
    cur = None
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = s.lower()
            sections.setdefault(cur, {})
            continue
        if cur and "=" in s:
            k, v = s.split("=", 1)
            sections[cur][k.strip()] = v.strip()
    return sections

def merge(base_text, overlay_text):
    base = parse_ini(base_text)
    over = parse_ini(overlay_text)
    for sec, kv in over.items():
        base.setdefault(sec, {}).update(kv)
    # A persona refresh must not move the original port or widen a private bind.
    base.setdefault("[ssh]", {}).setdefault("listen_endpoints", "tcp:22:interface=0.0.0.0")
    base.setdefault("[honeypot]", {})
    for k in ("log_path", "data_path", "download_path"):
        if k not in base["[honeypot]"]:
            default = {
                "log_path": str(cowrie_home / "var/log/cowrie"),
                "data_path": str(cowrie_home / "var/lib/cowrie"),
                "download_path": str(cowrie_home / "var/lib/cowrie/downloads"),
            }[k]
            base["[honeypot]"][k] = default
    base.setdefault("[output_jsonlog]", {})
    base["[output_jsonlog]"].setdefault("enabled", "true")
    base["[output_jsonlog]"].setdefault("logfile", str(cowrie_home / "var/log/cowrie/cowrie.json"))
    lines = []
    for sec, kv in base.items():
        lines.append(sec)
        for k, v in kv.items():
            lines.append(f"{k} = {v}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"

existing = cfg_path.read_text() if cfg_path.exists() else ""
cfg_path.write_text(merge(existing, stealth))
print("wrote", cfg_path)
PY

# --- fresh SSH host keys (default Cowrie keys are in threat-intel feeds) ---
echo "[stealth] regenerating SSH host keys"
KEYDIR="$COWRIE_HOME/var/lib/cowrie"
sudo mkdir -p "$KEYDIR"
sudo rm -f "$KEYDIR"/ssh_host_*key "$KEYDIR"/ssh_host_*key.pub
sudo ssh-keygen -t ed25519 -f "$KEYDIR/ssh_host_ed25519_key" -N "" -q
sudo ssh-keygen -t ecdsa -f "$KEYDIR/ssh_host_ecdsa_key" -N "" -q
sudo ssh-keygen -t rsa -b 4096 -f "$KEYDIR/ssh_host_rsa_key" -N "" -q
sudo chown cowrie:cowrie "$KEYDIR"/ssh_host_*key "$KEYDIR"/ssh_host_*key.pub 2>/dev/null || true
sudo chmod 600 "$KEYDIR"/ssh_host_*key

# share too (the txtcmds rsync keeps the checkout's owner): cowrie.service
# rewrites the time txtcmds as the cowrie account.
owned=("$COWRIE_HOME/honeyfs" "$COWRIE_HOME/etc" "$COWRIE_HOME/var")
[[ -d "$COWRIE_HOME/share" ]] && owned+=("$COWRIE_HOME/share")
sudo chown -R cowrie:cowrie "${owned[@]}"

# --- Cowrie source patches (anti-fingerprint shell fixes) ---
ORCHESTRATOR="$PERSONA/apply-patches.py"
if [[ ! -f "$ORCHESTRATOR" ]]; then
  echo "[stealth] ERROR: Cowrie patch orchestrator missing: $ORCHESTRATOR" >&2
  exit 1
fi
echo "[stealth] preflighting and applying Cowrie source patches"
sudo python3 "$ORCHESTRATOR" "$COWRIE_HOME"

echo "[stealth] restart cowrie"
sudo systemctl restart cowrie
sleep 2
systemctl is-active cowrie
echo "[stealth] done — prod-app-server-01 persona active"
echo "  test: ssh -p 22 root@127.0.0.1  (password: root)"
echo "  dashboard should stay on tailscale only (block public 8080 in Oracle NSG)"
