#!/usr/bin/env bash
set -euo pipefail

# ShardLure installer — detects host arch, downloads the right binary
# from GitHub releases, and sets up systemd services.
#
# Usage:
#   sudo bash scripts/install.sh --tag <matching-release> [options]  # from a trusted release checkout
#
# Options:
#   --tag v1            Release tag (default: latest, detected via GitHub API)
#   --no-cowrie         Skip cowrie honeypot installation
#   --cowrie-branch REF Optional Cowrie ref. It must resolve to the commit
#                       covered by the selected release's patch bundle.
#   --honeypot-port 22  SSH port for the honeypot listener (default: 2222, admin SSH stays on 22)
#   --dash-port 8080    Dashboard port (default: 8080)
#   --data-dir /var/lib/shardlure  Data directory (default: /var/lib/shardlure)
#   --token TOKEN       Dashboard auth token (SHARDLURE_DASH_TOKEN env var)
#   --share-timer       Also enable the 6-hourly abuse.ch share timer
#                       (MalwareBazaar + URLhaus + ThreatFox). Off by default:
#                       sharing is egress to a third party, so it is opt-in.

REPO="hett-patell/ShardLure"
TAG="${TAG:-}"
COWRIE="${COWRIE:-1}"
COWRIE_BRANCH="${COWRIE_BRANCH:-}"
HONEYPOT_PORT="${HONEYPOT_PORT:-2222}"
ADMIN_PORT="${ADMIN_PORT:-22}"
DASH_PORT="${DASH_PORT:-8080}"
DATA_DIR="${DATA_DIR:-/var/lib/shardlure}"
DASH_TOKEN="${DASH_TOKEN:-}"
SHARE_TIMER="${SHARE_TIMER:-0}"

ABIN="shardlure-linux-amd64"
declare -A ARCH_MAP
ARCH_MAP[x86_64]=$ABIN
ARCH_MAP[amd64]=$ABIN
ARCH_MAP[aarch64]=shardlure-linux-arm64
ARCH_MAP[arm64]=shardlure-linux-arm64
ARCH_MAP[armv7l]=shardlure-linux-armv7
ARCH_MAP[armhf]=shardlure-linux-armv7

log() { printf '\033[1;36m[shardlure-install]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[shardlure-install]\033[0m %s\n' "$*" >&2; exit 1; }

initialize_data_paths() {
  local data_dir_physical
  data_dir_physical="$(installer_safety begin)" || err "could not initialize safe data paths"
  DATA_DIR="$data_dir_physical"
  COWRIE_HOME="$DATA_DIR/cowrie"
  COWRIE_LOG="$COWRIE_HOME/var/log/cowrie/cowrie.json"
}

installer_safety() {
  local helper="${INSTALL_SAFETY_HELPER:-${BASH_SOURCE[0]%/*}/installer_safety.py}"
  local binary_dir="${DEST:-/usr/local/bin/shardlure}"
  binary_dir="${binary_dir%/*}"
  [[ -f "$helper" && ! -L "$helper" ]] || err "verified installer safety helper unavailable"
  python3 "$helper" "$@" --data-dir "$DATA_DIR" \
    --systemd-dir "${SHARDLURE_SYSTEMD_DIR:-/etc/systemd/system}" \
    --bin-dir "$binary_dir" --cowrie "$COWRIE"
}

yaml_scalar() {
  local value="$1"
  [[ ! "$value" =~ [[:cntrl:]] ]] || err "unsupported control character in YAML value"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  printf '"%s"' "$value"
}

release_curl() {
  # Do not allow local curl config or redirects to downgrade release transport.
  curl --disable --fail --silent --show-error --location --proto '=https' --proto-redir '=https' "$@"
}

stage_release_cowrie_bundle() {
  local bundle="$COWRIE_BUNDLE_DIR/cowrie-safety.tar.gz" expected actual
  expected=$(awk '$2=="cowrie-safety.tar.gz" {print $1}' "$DL_SUMS")
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || err "release lacks the Cowrie safety bundle checksum; use a matching release"
  release_curl \
    "https://github.com/$REPO/releases/download/$TAG/cowrie-safety.tar.gz" -o "$bundle" \
    || err "release lacks the Cowrie safety bundle; use a matching release"
  actual=$(sha256sum "$bundle" | awk '{print $1}')
  [[ "$expected" == "$actual" ]] || err "Cowrie safety bundle checksum mismatch; no installation changes made"
  (umask 077; tar -xzf "$bundle" --no-same-owner --no-same-permissions -C "$COWRIE_BUNDLE_DIR") \
    || err "could not extract the verified Cowrie safety bundle"
  DL_COWRIE_PIN="$COWRIE_BUNDLE_DIR/install/cowrie.commit"
  [[ -f "$DL_COWRIE_PIN" && -f "$COWRIE_BUNDLE_DIR/install/persona/apply-patches.py" ]] \
    || err "verified Cowrie safety bundle is incomplete"
}

read_release_cowrie_pin() {
  local pin_lines pin_bytes pin
  pin_lines=$(wc -l < "$DL_COWRIE_PIN")
  pin_bytes=$(wc -c < "$DL_COWRIE_PIN")
  pin="$(<"$DL_COWRIE_PIN")"
  if [[ "$pin_lines" -ne 1 || "$pin_bytes" -ne 41 || ! "$pin" =~ ^[0-9a-f]{40}$ ]]; then
    err "invalid Cowrie pin in the release bundle: expected exactly one lowercase 40-hex SHA"
  fi
  printf '%s\n' "$pin"
}

resolve_cowrie_commit() {
  local ref_output
  local direct_commit="" direct_ref=""
  local peeled_commit="" peeled_ref=""
  local override_commit="" release_commit

  COWRIE_REPO="${COWRIE_REPO:-https://github.com/cowrie/cowrie.git}"
  if [[ -z "$COWRIE_BRANCH" ]]; then
    COWRIE_COMMIT=$(read_release_cowrie_pin) || return
    return
  fi

  # A literal SHA is already immutable. Branch/tag overrides are accepted
  # only when the remote resolves them unambiguously once; annotated tags use
  # their single peeled commit rather than the tag object.
  if [[ "$COWRIE_BRANCH" =~ ^[0-9a-f]{40}$ ]]; then
    override_commit="$COWRIE_BRANCH"
  else
    if ! ref_output=$(git ls-remote "$COWRIE_REPO" "$COWRIE_BRANCH" "${COWRIE_BRANCH}^{}" 2>/dev/null); then
      err "Cowrie override '$COWRIE_BRANCH' could not be resolved from $COWRIE_REPO"
    fi
    if [[ -z "$ref_output" ]]; then
      err "Cowrie override '$COWRIE_BRANCH' must resolve to exactly one commit"
    fi

    while IFS=$'\t' read -r candidate_commit candidate_ref; do
      if [[ ! "$candidate_commit" =~ ^[0-9a-f]{40}$ || -z "$candidate_ref" ]]; then
        err "Cowrie override '$COWRIE_BRANCH' returned an invalid remote ref"
      fi
      if [[ "$candidate_ref" == *'^{}' ]]; then
        if [[ -n "$peeled_commit" ]]; then
          err "Cowrie override '$COWRIE_BRANCH' must resolve to exactly one commit"
        fi
        peeled_commit="$candidate_commit"
        peeled_ref="$candidate_ref"
      else
        if [[ -n "$direct_commit" ]]; then
          err "Cowrie override '$COWRIE_BRANCH' must resolve to exactly one commit"
        fi
        direct_commit="$candidate_commit"
        direct_ref="$candidate_ref"
      fi
    done <<< "$ref_output"

    if [[ -n "$peeled_commit" ]]; then
      if [[ -z "$direct_ref" || "$peeled_ref" != "${direct_ref}^{}" ]]; then
        err "Cowrie override '$COWRIE_BRANCH' must resolve to exactly one commit"
      fi
      override_commit="$peeled_commit"
    elif [[ -n "$direct_commit" ]]; then
      override_commit="$direct_commit"
    else
      err "Cowrie override '$COWRIE_BRANCH' must resolve to exactly one commit"
    fi
  fi
  release_commit=$(read_release_cowrie_pin) || return
  [[ "$override_commit" == "$release_commit" ]] \
    || err "Cowrie override does not match the release patch bundle; choose a release with that pin"
  COWRIE_OVERRIDE_COMMIT="$override_commit"
  COWRIE_COMMIT="$COWRIE_OVERRIDE_COMMIT"
}

validate_existing_cowrie_checkout() {
  local COWRIE_EXISTING_COMMIT
  local cowrie_safe_directory
  if [[ -L "$COWRIE_HOME" ]]; then
    err "Cowrie target must not be a symlink: $COWRIE_HOME"
  fi
  if ! cowrie_safe_directory=$(cd -P -- "$COWRIE_HOME" && pwd -P); then
    err "could not read Cowrie HEAD at $COWRIE_HOME; refusing to alter the existing checkout"
  fi
  if ! COWRIE_EXISTING_COMMIT=$(git -c safe.directory="$cowrie_safe_directory" -C "$cowrie_safe_directory" rev-parse --verify HEAD 2>/dev/null); then
    err "could not read Cowrie HEAD at $COWRIE_HOME; refusing to alter the existing checkout"
  fi
  if [[ "$COWRIE_EXISTING_COMMIT" != "$COWRIE_COMMIT" ]]; then
    err "existing Cowrie commit $COWRIE_EXISTING_COMMIT does not match required commit $COWRIE_COMMIT; refusing to fetch, reset, or delete it"
  fi
  COWRIE_HOME="$cowrie_safe_directory"
  log "cowrie already matches required commit $COWRIE_COMMIT; preserving existing checkout and dirty files; installer-managed cowrie.cfg may still be updated"
}

checkout_fresh_cowrie() {
  local patch_checkout="${1:-}"
  local cowrie_parent
  local cowrie_parent_physical
  local cowrie_parent_identity
  local cowrie_parent_current
  local cowrie_parent_current_identity
  local cowrie_final_name
  local cowrie_final_path
  local cowrie_staging
  local cowrie_staging_identity
  local cowrie_staging_current_identity
  local cowrie_published_identity
  local COWRIE_CHECKED_OUT_COMMIT

  cowrie_parent=$(dirname -- "$COWRIE_HOME")
  if [[ ! -d "$cowrie_parent" ]]; then
    err "cowrie target parent does not exist: $cowrie_parent"
  fi
  if ! cowrie_parent_physical=$(cd -P -- "$cowrie_parent" && pwd -P); then
    err "could not resolve Cowrie target parent: $cowrie_parent"
  fi
  if ! cowrie_parent_identity=$(stat -c '%d:%i' -- "$cowrie_parent_physical"); then
    err "could not identify Cowrie target parent: $cowrie_parent"
  fi
  cowrie_final_name=$(basename -- "$COWRIE_HOME")
  cowrie_final_path="$cowrie_parent_physical/$cowrie_final_name"
  if [[ -e "$cowrie_final_path" || -L "$cowrie_final_path" ]]; then
    err "cowrie target exists or is a symlink: $COWRIE_HOME. Move it aside or use --no-cowrie."
  fi
  if ! cowrie_staging=$(mktemp -d -- "$cowrie_parent_physical/.cowrie-install.XXXXXXXXXX"); then
    err "could not create a private Cowrie staging checkout beneath $cowrie_parent"
  fi
  if ! cowrie_staging_identity=$(stat -c '%d:%i' -- "$cowrie_staging"); then
    err "could not identify Cowrie staging checkout at $cowrie_staging; refusing to delete it"
  fi

  log "installing cowrie at immutable commit $COWRIE_COMMIT…"
  if ! git -C "$cowrie_staging" init -q \
    || ! git -C "$cowrie_staging" remote add origin "$COWRIE_REPO" \
    || ! git -C "$cowrie_staging" fetch --depth 1 origin "$COWRIE_COMMIT" \
    || ! git -C "$cowrie_staging" checkout --detach "$COWRIE_COMMIT"; then
    err "could not fetch and check out pinned Cowrie commit $COWRIE_COMMIT; staging checkout left at $cowrie_staging"
  fi
  if ! COWRIE_CHECKED_OUT_COMMIT=$(git -C "$cowrie_staging" rev-parse --verify HEAD); then
    err "could not verify pinned Cowrie commit $COWRIE_COMMIT; staging checkout left at $cowrie_staging"
  fi
  if [[ "$COWRIE_CHECKED_OUT_COMMIT" != "$COWRIE_COMMIT" ]]; then
    err "Cowrie object $COWRIE_COMMIT did not resolve to that exact commit; staging checkout left at $cowrie_staging"
  fi

  if [[ -L "$cowrie_staging" || ! -d "$cowrie_staging" ]] \
    || ! cowrie_staging_current_identity=$(stat -c '%d:%i' -- "$cowrie_staging") \
    || [[ "$cowrie_staging_current_identity" != "$cowrie_staging_identity" ]]; then
    err "Cowrie staging checkout changed unexpectedly at $cowrie_staging; refusing to publish or delete it"
  fi
  if ! cowrie_parent_current=$(cd -P -- "$cowrie_parent" && pwd -P) \
    || [[ "$cowrie_parent_current" != "$cowrie_parent_physical" ]] \
    || ! cowrie_parent_current_identity=$(stat -c '%d:%i' -- "$cowrie_parent_current") \
    || [[ "$cowrie_parent_current_identity" != "$cowrie_parent_identity" ]]; then
    err "Cowrie target parent changed during installation; refusing to publish or delete staging checkout $cowrie_staging"
  fi
  # A failed or incomplete patch must never be published as an existing installation.
  if [[ -n "$patch_checkout" ]]; then
    "$patch_checkout" "$cowrie_staging"
  fi
  if ! mv -T --no-clobber -- "$cowrie_staging" "$cowrie_final_path"; then
    if [[ -e "$cowrie_final_path" || -L "$cowrie_final_path" ]]; then
      err "cowrie target appeared during installation: $COWRIE_HOME; refusing to overwrite it; verified staging checkout left at $cowrie_staging"
    fi
    err "could not atomically publish Cowrie checkout at $COWRIE_HOME; verified staging checkout left at $cowrie_staging"
  fi
  if [[ -e "$cowrie_staging" || -L "$cowrie_staging" ]]; then
    if [[ -e "$cowrie_final_path" || -L "$cowrie_final_path" ]]; then
      err "cowrie target appeared during installation: $COWRIE_HOME; refusing to overwrite it; verified staging checkout left at $cowrie_staging"
    fi
    err "atomic Cowrie publish left staging checkout at $cowrie_staging; refusing to alter either path"
  fi
  if ! cowrie_published_identity=$(stat -c '%d:%i' -- "$cowrie_final_path") \
    || [[ "$cowrie_published_identity" != "$cowrie_staging_identity" ]]; then
    err "published Cowrie checkout identity could not be verified at $COWRIE_HOME; refusing to alter it"
  fi
  if ! cowrie_parent_current=$(cd -P -- "$cowrie_parent" && pwd -P) \
    || [[ "$cowrie_parent_current" != "$cowrie_parent_physical" ]] \
    || ! cowrie_parent_current_identity=$(stat -c '%d:%i' -- "$cowrie_parent_current") \
    || [[ "$cowrie_parent_current_identity" != "$cowrie_parent_identity" ]]; then
    err "Cowrie target parent changed after publication; verified checkout remains at $cowrie_final_path; refusing further installation"
  fi
  COWRIE_HOME="$cowrie_final_path"
}

validate_service_path() {
  local service_path="$1" service_ancestor="$1"
  [[ "$service_path" == /* ]] || err "service path must be absolute: $service_path"
  while [[ "$service_ancestor" != / ]]; do
    [[ ! -L "$service_ancestor" ]] || err "symlink in service path: $service_path"
    service_ancestor=$(dirname -- "$service_ancestor")
  done
  if [[ -e "$service_path" ]]; then
    local unsafe_entry
    unsafe_entry=$(find "$service_path" -xdev \( -type l -o \( -type f -links +1 \) -o \( ! -type f ! -type d \) \) -print -quit) || err "cannot validate service path: $service_path"
    [[ -z "$unsafe_entry" ]] || err "symlink, hardlink or special file in service data: $unsafe_entry"
  fi
}

prepare_service_account() {
  installer_safety prepare
}

apply_cowrie_release_patches() {
  # Apply the exact same patch manifest as the source installer, but only
  # to this installation's fresh checkout, never to a service-owned tree.
  python3 -I "$COWRIE_BUNDLE_DIR/install/persona/apply-patches.py" "$1" \
    || err "verified Cowrie patch set failed; refusing to start an incompletely patched sensor"
}

validate_existing_accounts() {
  local account_name account_record account_uid account_gid account_home account_shell account_group
  local -a account_names=(shardlure)
  if [[ "$COWRIE" -eq 1 ]]; then account_names+=(cowrie); fi
  for account_name in "${account_names[@]}"; do
    account_record="$(getent passwd "$account_name")" || continue
    IFS=: read -r account_name _ account_uid account_gid _ account_home account_shell <<<"$account_record"
    [[ "$account_uid" != 0 && "$account_gid" != 0 ]] || err "service account conflicts with this installation"
    account_group="$(getent group "$account_gid")" || err "service account has no primary group"
    [[ "${account_group%%:*}" == "$account_name" ]] || err "service account conflicts with this installation"
    if [[ "$account_name" == shardlure ]]; then
      [[ "$account_home" == "$DATA_DIR" ]] || err "service account conflicts with this installation"
      case "$account_shell" in /usr/sbin/nologin|/sbin/nologin|/bin/false) ;; *) err "service account conflicts with this installation";; esac
    else
      [[ "$account_home" == "$DATA_DIR/cowrie" || "$account_home" == /home/cowrie ]] || err "service account conflicts with this installation"
      case "$account_shell" in /usr/sbin/nologin|/sbin/nologin|/bin/false|/bin/bash|/bin/sh) ;; *) err "service account conflicts with this installation";; esac
    fi
  done
}

systemd_value() {
  local value="$1"
  [[ ! "$value" =~ [[:cntrl:]] ]] || err "unsupported control character in service value"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//%/%%}"
  printf '"%s"' "$value"
}

# WorkingDirectory= takes the raw rest of the line (only %-specifiers are
# expanded); it does not unquote like Exec*/Environment=. See systemd_path in
# shardlure.py: quoting it made systemd refuse cowrie.service.
systemd_path() {
  local value="$1"
  [[ ! "$value" =~ [[:cntrl:]] ]] || err "unsupported control character in service value"
  [[ "$value" == /* && "$value" != *[[:space:]] ]] || err "unsupported path for a raw systemd path setting"
  printf '%s' "${value//%/%%}"
}

systemd_exec_arg() {
  local encoded
  encoded="$(systemd_value "$1")" || return
  printf '%s' "${encoded//\$/\$\$}"
}

systemd_environment() {
  [[ "$1" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || err "invalid service environment name"
  systemd_value "$1=$2"
}

preflight_installation() {
  [[ "$DATA_DIR" == /* ]] || err "service data directory must be absolute"
  systemd_value "$DATA_DIR" >/dev/null
  systemd_value "$DASH_TOKEN" >/dev/null
  [[ "$COWRIE" == 0 || "$COWRIE" == 1 ]] || err "COWRIE must be 0 or 1"
  local port
  for port in "$HONEYPOT_PORT" "$ADMIN_PORT" "$DASH_PORT"; do
    [[ "$port" =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) || err "ports must be integers from 1 to 65535"
  done
  command -v python3 >/dev/null || err "python3 is required for safe ownership preflight (no third-party packages needed)"
  require_cowrie_python
  validate_existing_accounts
}

# The pinned Cowrie (v3.1.12) declares requires-python >=3.11 (v3.1 dropped
# 3.10, which Ubuntu 22.04 ships), and its venv is built from python3. Refuse
# here, before any package, account or checkout is touched, rather than fail
# in pip halfway through. --no-cowrie needs no such interpreter.
require_cowrie_python() {
  [[ "$COWRIE" == 1 ]] || return 0
  local version status=0
  version="$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3]); sys.exit(sys.version_info < (3, 11))')" || status=$?
  [[ "$status" == 0 ]] || err "the pinned Cowrie (v3.1.12) needs Python 3.11 or newer, but python3 is ${version:-unknown}; Ubuntu 22.04 ships 3.10. Use Ubuntu 24.04 or newer, make python3 a 3.11+ interpreter with its venv module, or pass --no-cowrie. Nothing was changed."
}

# Per-start persona regeneration: the same two ExecStartPre= lines as
# shardlure.py persona_regen_prestart (a test pins the text). They run as the
# unit's User=cowrie (no +/! prefix), from the root-owned copy installed
# outside the Cowrie tree (PERSONA_REGEN_LIB, default
# /usr/local/lib/shardlure/persona, SHARDLURE_PERSONA_LIB overrides it in both
# installers); this installer deploys no persona, so if these helpers
# are absent each line exits 0 without doing anything.
# The `-` prefix keeps a failed regeneration from keeping Cowrie down; see
# PERSONA_REGEN_LIB in shardlure.py for the reasoning.
render_persona_regen_prestart() {
  local regen_sh='test -f "$$2" || exit 0; timeout 30 "$$@" && exit 0; rc=$$?; echo "persona regeneration: $$2 exited $$rc; Cowrie starts with its existing persona files" >&2; exit $$rc'
  local py regen home
  py="$(systemd_exec_arg "$COWRIE_HOME/venv/bin/python")" || return
  regen="${SHARDLURE_PERSONA_LIB:-/usr/local/lib/shardlure/persona}"
  home="$(systemd_exec_arg "$COWRIE_HOME")" || return
  printf "ExecStartPre=-/bin/sh -c '%s' persona-regen %s %s %s\n" \
    "$regen_sh" "$py" "$(systemd_exec_arg "$regen/gen-time-persona.py")" "$home"
  printf "ExecStartPre=-/bin/sh -c '%s' persona-regen %s %s persona-fs %s\n" \
    "$regen_sh" "$py" "$(systemd_exec_arg "$regen/shardlure.py")" "$home"
}

# cowrie.service runs twistd directly, in the foreground: the same command and
# environment as shardlure.py's unit (a test compares the two). Cowrie's own
# `cowrie start` launcher cannot carry these flags: it hands only positional
# arguments to twistd, so the `start -n --umask=0027` this used to write died
# with "unrecognized arguments" and Cowrie never started on an install.sh box.
# authbind lets the cowrie account bind a honeypot port below 1024.
render_cowrie_exec() {
  local py twistd pythonpath path
  py="$(systemd_exec_arg "$COWRIE_HOME/venv/bin/python")" || return
  twistd="$(systemd_exec_arg "$COWRIE_HOME/venv/bin/twistd")" || return
  pythonpath="$(systemd_environment PYTHONPATH "$COWRIE_HOME/src")" || return
  path="$(systemd_environment PATH "$COWRIE_HOME/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")" || return
  printf 'Environment=%s\nEnvironment=%s\n' "$pythonpath" "$path"
  printf 'ExecStart=/usr/bin/authbind --deep %s %s --umask 0027 --nodaemon --pidfile= -l - cowrie\n' "$py" "$twistd"
}

render_cowrie_service() {
  local prestart
  prestart="$(render_persona_regen_prestart)" || return
  cat <<SVC
[Unit]
Description=Cowrie SSH honeypot (ShardLure)
After=network.target
[Service]
Type=simple
User=cowrie
Group=cowrie
WorkingDirectory=$(systemd_path "$COWRIE_HOME")
# TZ=UTC is load-bearing: cowrie's jsonlog output stamps 'timestamp' with a
# 'Z' (Zulu) suffix only when TZ=UTC at process start; without it a non-UTC
# host logs LOCAL time mislabeled as UTC and skews all ShardLure analytics.
Environment=TZ=UTC
UMask=0027
$prestart
$COWRIE_EXEC
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
SVC
}

render_live_service() {
  local service_value
  for service_value in "$DATA_DIR" "$DEST" "${COWRIE_HOME:-}" "${COWRIE_LOG:-}" "$DASH_TOKEN"; do
    systemd_value "$service_value" >/dev/null || return
  done
  local service_groups=systemd-journal service_cowrie_args="" service_cowrie_units=""
  local service_tailscale_units="" service_tailscale_prestart=""
	local service_listen="127.0.0.1:$DASH_PORT"
	if [[ -n "${TSIP:-}" ]]; then
		service_listen=":$DASH_PORT --tailscale"
    local service_tailscale_bin service_tailscale_arg
    service_tailscale_bin="$(command -v tailscale)" || err "Tailscale executable disappeared before service generation"
    [[ "$service_tailscale_bin" == /* ]] || service_tailscale_bin="$PWD/$service_tailscale_bin"
    service_tailscale_arg="$(systemd_exec_arg "$service_tailscale_bin")"
    # tailscaled can be active before its interface receives an IPv4 address
    # after boot. The binary intentionally refuses a wildcard fallback, so wait
    # here rather than entering a restart loop while the tailnet converges.
    service_tailscale_units=$'Wants=network-online.target tailscaled.service\nAfter=network-online.target tailscaled.service'
    service_tailscale_prestart="ExecStartPre=/bin/sh -ec 'for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30; do address=\$\$(\"\$\$1\" ip -4) && test -n \"\$\$address\" && exit 0; sleep 1; done; exit 1' sh $service_tailscale_arg"
	fi
  if [[ "$COWRIE" -eq 1 ]]; then
    service_groups+=" cowrie"
    service_cowrie_args="$(systemd_exec_arg "--cowrie=$COWRIE_LOG")"
    service_cowrie_units="Wants=cowrie.service"
  fi
  cat <<SVC
[Unit]
Description=ShardLure live telemetry ingest + web dashboard
After=network.target
$service_tailscale_units
$service_cowrie_units
[Service]
Type=simple
User=shardlure
Group=shardlure
SupplementaryGroups=$service_groups
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=$(systemd_value "$DATA_DIR")
MemoryMax=1G
TasksMax=256
TimeoutStopSec=45
Environment=$(systemd_environment SHARDLURE_CONFIG "$DATA_DIR/shardlure.yaml")
Environment=$(systemd_environment SHARDLURE_DASH_TOKEN "$DASH_TOKEN")
$service_tailscale_prestart
ExecStart=$(systemd_exec_arg "$DEST") live $service_listen $service_cowrie_args
Restart=always
RestartSec=5
SVC
  if [[ "$COWRIE" -eq 1 ]]; then
    printf 'ReadOnlyPaths=%s\nReadWritePaths=%s %s\n' "$(systemd_value "$COWRIE_HOME")" "$(systemd_value "$COWRIE_HOME/var/lib/cowrie/downloads")" "$(systemd_value "$COWRIE_HOME/var/lib/cowrie/tty")"
  fi
  printf '[Install]\nWantedBy=multi-user.target\n'
}

# The share passes are what make the honeypot a contribution rather than a
# collector: without a cadence, captured samples sit until an operator runs
# `shardlure share ...` and MalwareBazaar's hard 10-day freshness rule quietly
# expires the oldest ones. The units below encode the same three passes the CLI
# runs, one oneshot service per abuse.ch service, kicked by one 6-hourly timer
# through a target so a failing provider cannot starve the other two.
#
# They are PUBLISHED always but ENABLED only with --share-timer (or if a
# previous install already enabled the timer): submitting to abuse.ch is
# egress under the operator's account, so it must be a deliberate opt-in, not
# an installer default.
render_share_service() {
  local provider="$1" limit="$2" service_value
  for service_value in "$provider" "$limit" "$DATA_DIR" "$DEST"; do
    systemd_value "$service_value" >/dev/null || return
  done
  systemd_path "$DATA_DIR/shardlure.db" >/dev/null || return
  cat <<SVC
[Unit]
Description=ShardLure share pass (abuse.ch $provider)
After=shardlure-live.service
ConditionPathExists=$(systemd_path "$DATA_DIR/shardlure.db")

[Service]
Type=oneshot
User=shardlure
Group=shardlure
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=$(systemd_value "$DATA_DIR")
Environment=$(systemd_environment SHARDLURE_CONFIG "$DATA_DIR/shardlure.yaml")
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=15min
ExecStart=$(systemd_exec_arg "$DEST") share $provider --limit $limit
SVC
}

render_share_target() {
  cat <<'TARGET'
[Unit]
Description=ShardLure abuse.ch share passes (MalwareBazaar + URLhaus + ThreatFox)
Wants=shardlure-share-bazaar.service shardlure-share-urlhaus.service shardlure-share-threatfox.service
TARGET
}

render_share_timer() {
  cat <<'TIMER'
[Unit]
Description=ShardLure abuse.ch share passes every 6h

[Timer]
OnCalendar=*-*-* 00/6:20:00
RandomizedDelaySec=10min
Persistent=true
Unit=shardlure-share.target

[Install]
WantedBy=timers.target
TIMER
}

install_cowrie_package() {
  # The approved pin is a Python package. Installing its dependencies alone
  # can create twistd without installing Cowrie or generating the version
  # module imported by the service's PYTHONPATH=<checkout>/src overlay.
  [[ -f "$COWRIE_HOME/pyproject.toml" ]] || err "Cowrie package metadata is missing"
  "$COWRIE_HOME/venv/bin/python" -m pip install -q -e "$COWRIE_HOME" \
    || err "could not install the pinned Cowrie package; no services were started"
  [[ -s "$COWRIE_HOME/src/cowrie/_version.py" ]] \
    || err "Cowrie build did not generate src/cowrie/_version.py; no services were started"
}

require_cowrie_runtime_files() {
  # A checkout preserved after a failed build can have twistd but no Cowrie
  # module or sensor config. Do not run any of its Python code as root to check.
  [[ -x "$COWRIE_HOME/venv/bin/python" && -x "$COWRIE_HOME/venv/bin/twistd" &&
     -f "$COWRIE_HOME/src/cowrie/_version.py" && -s "$COWRIE_HOME/src/cowrie/_version.py" &&
     -f "$COWRIE_HOME/etc/cowrie.cfg" ]] \
    || err "Cowrie checkout or venv is incomplete; refusing to publish its service. Inspect the checkout before retrying."
}

require_active_units() {
  local unit
  for unit in "$@"; do
    systemctl is-active --quiet "$unit" || err "$unit failed to activate; recovery metadata retained"
  done
}

# Tests source the pure checkout functions above. Return before argument
# parsing, root checks, downloads, package installation, or filesystem writes.
if [[ "${SHARDLURE_INSTALL_SOURCE_ONLY:-0}" == "1" ]]; then
  return 0 2>/dev/null || exit 0
fi

# -- parse CLI overrides --------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)          TAG="$2"; shift 2 ;;
    --no-cowrie)    COWRIE=0; shift ;;
    --cowrie-branch) COWRIE_BRANCH="$2"; shift 2 ;;
    --honeypot-port) HONEYPOT_PORT="$2"; shift 2 ;;
    --dash-port)    DASH_PORT="$2"; shift 2 ;;
    --data-dir)     DATA_DIR="$2"; shift 2 ;;
    --token)        DASH_TOKEN="$2"; shift 2 ;;
    --share-timer)  SHARE_TIMER=1; shift ;;
    *)              err "unknown option: $1" ;;
  esac
done

if [[ $(id -u) -ne 0 ]]; then
  err "must run as root (use sudo or pipe to sudo bash)"
fi

preflight_installation

# -- architecture detection ------------------------------------------------
ARCH=$(uname -m)
BIN_NAME="${ARCH_MAP[$ARCH]:-}"
if [[ -z "$BIN_NAME" ]]; then
  err "unsupported architecture: $ARCH (supported: x86_64, amd64, aarch64, arm64, armv7l, armhf)"
fi
log "detected architecture: $ARCH → $BIN_NAME"

# -- tag resolution --------------------------------------------------------
if [[ -z "$TAG" ]]; then
  log "resolving latest release tag…"
  TAG=$(release_curl "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null \
    | grep -Po '"tag_name": *"\K[^"]+' || true)
  if [[ -z "$TAG" ]]; then
    err "could not resolve latest tag from GitHub API (network issue or no releases). Pass --tag explicitly."
  fi
fi
log "release: $TAG"

# -- download binary -------------------------------------------------------
URL="https://github.com/$REPO/releases/download/$TAG/$BIN_NAME"
DEST="/usr/local/bin/shardlure"
# Unpredictable mktemp paths: this script typically runs as root, and writing
# to fixed names in world-writable /tmp would let a local user pre-plant a
# symlink and have root clobber (or execute) an arbitrary file.
DL_BIN="$(mktemp /tmp/shardlure-dl.XXXXXX)"
DL_SUMS="$(mktemp /tmp/shardlure-sums.XXXXXX)"
DL_ERR="$(mktemp /tmp/shardlure-curlerr.XXXXXX)"
COWRIE_BUNDLE_DIR=""
if [[ "$COWRIE" == 1 ]]; then
  COWRIE_BUNDLE_DIR="$(mktemp -d /tmp/shardlure-cowrie-bundle.XXXXXX)"
fi
DL_SAFETY="$(mktemp /tmp/shardlure-safety.XXXXXX)"
DL_CONFIG="$(mktemp /tmp/shardlure-config.XXXXXX)"
UNIT_STAGE="$(mktemp -d /tmp/shardlure-units.XXXXXX)"
DL_LIVE_UNIT="$UNIT_STAGE/shardlure-live.service"
DL_COWRIE_UNIT="$UNIT_STAGE/cowrie.service"
DL_SHARE_TARGET="$UNIT_STAGE/shardlure-share.target"
DL_SHARE_TIMER="$UNIT_STAGE/shardlure-share.timer"
INSTALL_MAINTENANCE=0
cleanup_install() {
  local result=$?
  if [[ "$INSTALL_MAINTENANCE" == 1 ]]; then
    installer_safety unseal --owner-pid "$$" || result=1
  fi
  rm -f -- "$DL_BIN" "$DL_SUMS" "$DL_ERR" "$DL_SAFETY" "$DL_CONFIG" "$DL_LIVE_UNIT" "$DL_COWRIE_UNIT" "$DL_SHARE_TARGET" "$DL_SHARE_TIMER" "$UNIT_STAGE"/shardlure-share-*.service
  rmdir -- "$UNIT_STAGE" || result=1
  if [[ -n "$COWRIE_BUNDLE_DIR" ]]; then rm -rf -- "$COWRIE_BUNDLE_DIR" || result=1; fi
  return "$result"
}
trap cleanup_install EXIT
log "downloading $URL …"
# `if !` form: under set -e a bare failing curl would abort before our
# friendly error message could print.
if ! release_curl "$URL" -o "$DL_BIN" 2>"$DL_ERR" || [[ ! -s "$DL_BIN" ]]; then
  err "download failed (URL: $URL). $(cat "$DL_ERR" 2>/dev/null || true)"
fi

# Verify executable inputs before any installation mutation.
CHKSUM_URL="https://github.com/$REPO/releases/download/$TAG/SHA256SUMS"
release_curl "$CHKSUM_URL" -o "$DL_SUMS" \
  || err "SHA256SUMS is required; no installation changes made"
# Exact asset name, with one valid SHA256 entry; duplicate rows are rejected.
expected=$(awk -v b="$BIN_NAME" '$2==b {print $1}' "$DL_SUMS")
actual=$(sha256sum "$DL_BIN" | awk '{print $1}')
if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
  err "expected one checksum entry for $BIN_NAME in SHA256SUMS"
elif [[ "$expected" != "$actual" ]]; then
  err "checksum mismatch for $BIN_NAME. Expected: $expected, got: $actual. Do not proceed — the binary may be tampered."
else
  log "checksum verified: $BIN_NAME ($actual)"
fi

release_curl "https://github.com/$REPO/releases/download/$TAG/installer_safety.py" -o "$DL_SAFETY" || err "release lacks the safety helper; use the installer matching that release"
expected=$(awk '$2=="installer_safety.py" {print $1}' "$DL_SUMS")
actual=$(sha256sum "$DL_SAFETY" | awk '{print $1}')
[[ "$expected" =~ ^[0-9a-f]{64}$ && "$expected" == "$actual" ]] || err "installer safety helper checksum mismatch"
if [[ "$COWRIE" == 1 ]]; then
  stage_release_cowrie_bundle
  read_release_cowrie_pin >/dev/null
fi
INSTALL_SAFETY_HELPER="$DL_SAFETY"
installer_safety preflight

# -- config ----------------------------------------------------------------
initialize_data_paths
installer_safety seal --owner-pid "$$"
INSTALL_MAINTENANCE=1
installer_safety publish --path "$DEST" --source "$DL_BIN" --mode 755
log "installed verified binary $DEST"

# Detect tailscale IP for admin_ips
ADMIN_IPS=""
if command -v tailscale &>/dev/null; then
  TSIP=$(tailscale ip -4 2>/dev/null | head -1 || true)
  if [[ -n "$TSIP" ]]; then
    ADMIN_IPS="$TSIP"
    log "detected tailscale IP: $TSIP"
  fi
fi
if [[ -z "$ADMIN_IPS" ]]; then
  ADMIN_IPS="127.0.0.1"
fi

cat > "$DL_CONFIG" <<YAML
data_dir: $(yaml_scalar "$DATA_DIR")
admin_ips:
  - $ADMIN_IPS
ssh:
  admin_port: $ADMIN_PORT
  honeypot_port: $HONEYPOT_PORT
dashboard:
  port: $DASH_PORT
  home_lat: 19.0760
  home_lon: 72.8777
  home_city: Mumbai
  home_country: India
  home_cc: IN
journal:
  unit: ssh
cowrie:
  home: $(yaml_scalar "$DATA_DIR/cowrie")
  json_log: $(yaml_scalar "$DATA_DIR/cowrie/var/log/cowrie/cowrie.json")
capture:
  enabled: true
  evidence_dir: $(yaml_scalar "$DATA_DIR/evidence")
  quarantine_fetch: true
  max_bytes: 52428800
  timeout_sec: 45
geoip:
  enabled: false
  insecure_http: false
YAML
installer_safety config --source "$DL_CONFIG"
log "configuration preserved or created at $DATA_DIR/shardlure.yaml"

# -- systemd services ------------------------------------------------------
# The cowrie.service unit is written AFTER cowrie itself is installed, once
# its venv's twistd exists. The live unit and account permissions are
# finalized after Cowrie setup.


# -- cowrie installation ---------------------------------------------------
FRESH_COWRIE=0
if [[ "$COWRIE" -eq 1 ]]; then
  # Resolve the required immutable commit before inspecting an existing
  # checkout. This prevents an existing .git directory from bypassing either
  # the release pin or an explicit operator override.
  #
  # git is also needed to validate an existing cowrie-owned checkout. Install
  # the normal Cowrie dependencies first so fresh explicit refs can be resolved
  # on hosts where git was not already present.
  if command -v apt-get &>/dev/null; then
    apt-get update -qq
    apt-get install -y -qq python3-venv python3-dev build-essential libssl-dev libffi-dev authbind git 2>/dev/null
  elif command -v dnf &>/dev/null; then
    dnf install -y python3 python3-devel gcc openssl-devel libffi-devel authbind git 2>/dev/null
  fi

  resolve_cowrie_commit

  if [[ -d "$COWRIE_HOME/.git" ]]; then
    validate_existing_cowrie_checkout
    log "existing Cowrie source/config preserved; release patches were not applied or verified on this service-owned checkout"
  else
    checkout_fresh_cowrie apply_cowrie_release_patches
    FRESH_COWRIE=1

    if ! id cowrie &>/dev/null; then
      useradd --system --user-group --no-create-home --shell /usr/sbin/nologin --home-dir "$COWRIE_HOME" cowrie
      installer_safety remember-account --name cowrie --created
    fi
    python3 -m venv "$COWRIE_HOME/venv"
    "$COWRIE_HOME/venv/bin/python" -m pip install -q --upgrade pip setuptools wheel

    install_cowrie_package

    # Authbind — allow cowrie user to bind to low ports
    installer_safety authbind --port "$HONEYPOT_PORT"
    log "cowrie installed at $COWRIE_HOME"
  fi

  # -- cowrie.cfg override --------------------------------------------------
  # Without this, cowrie falls back to cowrie.cfg.dist defaults: port 2222
  # regardless of --honeypot-port, and a jsonlog path we'd only tail
  # correctly by coincidence. cowrie.cfg is read as an override on top of
  # cowrie.cfg.dist, so a minimal managed file is enough. Only write it when
  # absent or when we own it (marker), so hand-edits survive re-runs.
  COWRIE_CFG="$COWRIE_HOME/etc/cowrie.cfg"
  CFG_MARKER="# managed by shardlure install.sh"
  # Cowrie reads cowrie.cfg with configparser.ExtendedInterpolation: a bare
  # `$` is a syntax error there, so literal path values are written as `$$`.
  COWRIE_CFG_HOME="${COWRIE_HOME//\$/\$\$}"
  if [[ "$FRESH_COWRIE" == 1 ]]; then
    cat > "$COWRIE_CFG" <<CFG
$CFG_MARKER
# Hand-edit freely, but remove the marker line above so re-running the
# installer does not overwrite your changes.

[honeypot]
download_limit_size = 52428800
download_idle_timeout = 60
session_cpu_limit = 10
interactive_timeout = 300
# == install/persona/cowrie-stealth.cfg: a session's TTY log stops at 10 MiB
# (Cowrie then disconnects it), and below 2 GiB free none is written.
ttylog_limit_size = 10485760
ttylog_min_free = 2147483648

[shell]
# == install/persona/cowrie-stealth.cfg (measured on arm; see its comment):
# Cowrie's own default, pinned so a pin bump cannot move it unnoticed.
max_input_size = 16384

[ssh]
listen_endpoints = tcp:$HONEYPOT_PORT:interface=0.0.0.0

[output_jsonlog]
enabled = true
logfile = $COWRIE_CFG_HOME/var/log/cowrie/cowrie.json

# Cowrie's own uploader would share captures past ShardLure's bazaar.Vet.
[output_malwarebazaar]
enabled = false

# OTX sharing is manual, through ShardLure's dashboard.
[output_otx]
enabled = false
CFG
    log "cowrie.cfg written (ssh port $HONEYPOT_PORT, jsonlog enabled)"
  else
    log "cowrie.cfg exists and is not managed by this installer — leaving it alone."
    log "  ensure it contains: [ssh] listen_endpoints = tcp:$HONEYPOT_PORT:interface=0.0.0.0"
    log "  and [output_jsonlog] logfile = $COWRIE_HOME/var/log/cowrie/cowrie.json"
    log "  and [honeypot] download_limit_size = 52428800 (bounds attacker downloads)"
    log "  and [honeypot] download_idle_timeout = 60, session_cpu_limit = 10, interactive_timeout = 300"
    log "  and enabled = false in both [output_malwarebazaar] and [output_otx] (no automatic sharing)"
    log "  and [honeypot] ttylog_limit_size = 10485760, ttylog_min_free = 2147483648 (bounds TTY logs)"
  fi
  if [[ "$FRESH_COWRIE" == 1 ]]; then
    installer_safety cowrie-permissions
  fi
fi

# -- write cowrie.service now that Cowrie and its venv exist ---------------
if [[ "$COWRIE" -eq 1 ]]; then
  require_cowrie_runtime_files
  COWRIE_EXEC="$(render_cowrie_exec)" || err "could not render the cowrie.service command"
  render_cowrie_service > "$DL_COWRIE_UNIT"
  log "cowrie systemd unit written"
fi

# -- start services --------------------------------------------------------
prepare_service_account
render_live_service > "$DL_LIVE_UNIT"
render_share_target > "$DL_SHARE_TARGET"
render_share_timer > "$DL_SHARE_TIMER"
for share_provider in bazaar urlhaus threatfox; do
  case "$share_provider" in
    bazaar) share_limit=10 ;;
    *)      share_limit=25 ;;
  esac
  render_share_service "$share_provider" "$share_limit" > "$UNIT_STAGE/shardlure-share-$share_provider.service"
done
unit_files=("$DL_LIVE_UNIT" "$DL_SHARE_TARGET" "$DL_SHARE_TIMER" "$UNIT_STAGE"/shardlure-share-*.service)
if [[ "$COWRIE" == 1 ]]; then unit_files+=("$DL_COWRIE_UNIT"); fi
systemd-analyze verify "${unit_files[@]}" || err "generated unit validation failed; units were not published"
installer_safety publish --path "${SHARDLURE_SYSTEMD_DIR:-/etc/systemd/system}/shardlure-live.service" --source "$DL_LIVE_UNIT" --mode 600
if [[ "$COWRIE" == 1 ]]; then
  installer_safety publish --path "${SHARDLURE_SYSTEMD_DIR:-/etc/systemd/system}/cowrie.service" --source "$DL_COWRIE_UNIT" --mode 600
fi
# Share units are published whether or not the timer is enabled: publishing
# changes nothing by itself, and it leaves `systemctl enable --now
# shardlure-share.timer` as the one-command opt-in for an existing install.
installer_safety publish --path "${SHARDLURE_SYSTEMD_DIR:-/etc/systemd/system}/shardlure-share.target" --source "$DL_SHARE_TARGET" --mode 600
installer_safety publish --path "${SHARDLURE_SYSTEMD_DIR:-/etc/systemd/system}/shardlure-share.timer" --source "$DL_SHARE_TIMER" --mode 600
for share_provider in bazaar urlhaus threatfox; do
  installer_safety publish --path "${SHARDLURE_SYSTEMD_DIR:-/etc/systemd/system}/shardlure-share-$share_provider.service" --source "$UNIT_STAGE/shardlure-share-$share_provider.service" --mode 600
done
log "unprivileged systemd unit written (private dashboard binding)"
systemctl daemon-reload
installer_safety verify-units
UNITS=("shardlure-live.service")
[[ "$COWRIE" -eq 1 ]] && UNITS+=("cowrie.service")
systemctl enable "${UNITS[@]}"
if [[ "$SHARE_TIMER" == 1 ]] || systemctl is-enabled --quiet shardlure-share.timer 2>/dev/null; then
  systemctl enable shardlure-share.timer
  systemctl restart shardlure-share.timer
  log "abuse.ch share timer enabled (every 6h: MalwareBazaar, URLhaus, ThreatFox)"
else
  log "abuse.ch share units installed but idle; enable with: systemctl enable --now shardlure-share.timer"
fi
if [[ "$COWRIE" -eq 1 ]]; then
  if systemctl is-active --quiet cowrie.service; then
    systemctl restart cowrie.service
  else
    systemctl start cowrie.service
  fi
fi
if systemctl is-active --quiet shardlure-live.service; then
  log "restarting shardlure-live.service…"
  systemctl restart shardlure-live.service
else
  log "starting shardlure-live.service…"
  systemctl start shardlure-live.service
fi

sleep 2
echo
require_active_units "${UNITS[@]}"
echo
log "dashboard: http://${TSIP:-127.0.0.1}:$DASH_PORT (use an SSH tunnel for loopback)"
if [[ -n "$DASH_TOKEN" ]]; then
  log "auth token: (set, ${#DASH_TOKEN} chars)"
fi
installer_safety finish
INSTALL_MAINTENANCE=0
log "done."
