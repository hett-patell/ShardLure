#!/usr/bin/env python3
"""Preflight and apply ShardLure's Cowrie source patches in fixed order."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


PATCHES = (
    # Cowrie v3.1.12 handles !, command, first-match which, piped passwd,
    # merged-/usr aliases and cat -n. Keep the upstream shell in charge of
    # function dispatch, pipeline status and argument expansion.
    # Add type and check execute permission for command/type/which.
    "command-type-builtins.py",
    # v3.1.1 folds "too large" and "binary" into one refusal; only an
    # attacker's own binary, run directly, is answered with a silent exit 0.
    "exec-emulation.py",
    # Cowrie now shares the filesystem across channels and honors the SCP
    # target. Keep completed SFTP file references and reject invalid targets.
    "connection-shared-fs.py",
    "scp-sink-target.py",
    # GNU ls -l dates: v3.1.1 prints the --time-style=long-iso form, a tell on
    # any `ls -l`, including a dropper listing the file it just uploaded.
    "ls-date-format.py",
    # ls -lh rounded to one decimal at every scale (135.0K); GNU rounds up
    # and drops the decimal from 10 on (135K). Disjoint from ls-date-format.
    "ls-human-size.py",
    # GNU pattern dialects and output flags, under Cowrie's regex budget
    # and a separate bound on the full scan including pattern translation.
    "grep-options.py",
    # lspci is a registered command that shadows txtcmds/usr/bin/lspci with a
    # desktop AMD/GeForce board; the profiler's GPU field reads it (and
    # `busybox lspci`, which BusyBox 1.20.2 has no applet for).
    "lspci-persona.py",
    # v3.1.8's free reads the fake /proc/meminfo (v3.1.1 read the host's:
    # arm's 24 GB behind an 8 GB persona) but computes procps 4.0.2's used
    # (total - available): `free -m` said 1739 where 22.04's procps 3.3.17,
    # ported here, says 1527.
    "free-meminfo.py",
    # uname folded -m -p -i into one flag; GNU prints three fields, so a real
    # `uname -a` ends "x86_64 x86_64 x86_64 GNU/Linux" (~720 sessions/30d).
    "uname-a.py",
    # Persona time (Phase B Task 5): last printed the caller's own exec
    # session and none of the box's history; it now prints the persona's wtmp,
    # sessions anchored to now, reboot and wtmp begins at boot_time().
    "last-persona.py",
    # uptime and w: procps format, the fake /proc/loadavg, and w's rows from
    # last-persona's admin_session (so it must come after last-persona).
    "uptime-loadavg.py",
    # who printed the caller where w and last name the persona's ubuntu
    # session; it reads last-persona's helpers too (after last-persona).
    "who-persona.py",
    # Omit optional packages absent from the emulated filesystem.
    "absent-tools.py",
    # crontab -l printed "no crontab for root" on stdout with exit 0; cron
    # writes it to stderr and exits 1 (it ended up inside droppers' crontabs).
    "crontab-list.py",
    # awk parsed only /regex/ patterns: `df -h | awk 'FNR == 2 {print $2;}'`
    # printed nothing. Comparison patterns and FNR, compared as mawk does.
    "awk-patterns.py",
    # `command -v python3` passes the bots' gate, then `python3 -c` hit "No
    # such file or directory". python3 answers as 22.04's: fake success,
    # never execution (the patch's docstring and test_python3_fake.py).
    "python3-emulation.py",
    # Bound nesting and repeated parsing on the shared reactor in addition
    # to upstream's parse timeout and per-session CPU accounting.
    "shell-parse-bounds.py",
    # The live daemon uses a separate account with read access via this group.
    # scripts/install.sh fetches this one file standalone, so it must stay in
    # PATCHES and apply on the pin (test_release_contracts and
    # check-cowrie-patches.sh's install_sh_patches enforce both).
    "sftp-capture-permissions.py",
    # Accepted SSH modes and upload outcomes; SCP/SFTP anchors do not overlap
    # the sink-target, shared-filesystem, or capture-permissions edits.
    "collection-observations.py",
    # The fixed SSH deadline cut active SFTP uploads on ARM (#25). Observe
    # successful writes after collection-observations, without changing quotas;
    # carry the transport's close reason through the handle to file_upload.
    "sftp-upload-deadline.py",
)


def main() -> int:
    args = sys.argv[1:]
    if (
        len(args) not in (1, 2)
        or not args[0]
        or args[0] == "--check"
        or (len(args) == 2 and args[1] != "--check")
    ):
        print(f"usage: {Path(sys.argv[0]).name} COWRIE_HOME [--check]", file=sys.stderr)
        return 2

    cowrie_home = args[0]
    check_only = len(args) == 2
    patches_dir = Path(__file__).resolve().parent / "patches"

    first_failure = 0
    for name in PATCHES:
        patch = patches_dir / name
        proc = subprocess.run(
            [sys.executable, str(patch), cowrie_home, "--check"],
            check=False,
        )
        if proc.returncode != 0 and first_failure == 0:
            first_failure = proc.returncode
    if first_failure != 0:
        print("[cowrie-patches] preflight failed; no patches were applied", file=sys.stderr)
        return first_failure

    if check_only:
        print("[cowrie-patches] all patch preflights passed")
        return 0

    for name in PATCHES:
        patch = patches_dir / name
        proc = subprocess.run(
            [sys.executable, str(patch), cowrie_home],
            check=False,
        )
        if proc.returncode != 0:
            return proc.returncode
    print("[cowrie-patches] all patches applied")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
