#!/usr/bin/env bash
# Retained as a fail-closed compatibility entry point.
printf '%s\n' \
  'The legacy VPS recovery script is disabled. No changes made.' \
  'Use sudo python3 scripts/shardlure.py finish from a trusted release checkout to resume verified setup.' >&2
exit 1
