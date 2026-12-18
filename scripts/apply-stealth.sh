#!/usr/bin/env bash
# Retained as a fail-closed compatibility entry point.
printf '%s\n' \
  'In-place persona reapplication is disabled because Cowrie owns its live tree. No changes made.' \
  'Back up the installation and use the documented cowrie-upgrade workflow for a new pinned version.' >&2
exit 1
