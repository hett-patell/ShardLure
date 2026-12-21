#!/usr/bin/env python3
"""Reject a trailing slash on a non-directory scp sink target.

Cowrie v3.1.12 selects the destination itself, but resolve_path strips a
trailing slash. Do not create or replace a regular file for such a target.
"""
import sys
from pathlib import Path


OLD = """\
                    if self.target_file:
                        fname = self.target_file
                    elif self.out_dir:
                        fname = posixpath.join(self.out_dir, scpname)
                    else:
                        fname = scpname

                    outfile = self.fs.resolve_path(fname, self.cwd)

                    try:
                        self.fs.mkfile(
"""

NEW = """\
                    if self.target_file:
                        fname = self.target_file
                    elif self.out_dir:
                        fname = posixpath.join(self.out_dir, scpname)
                    else:
                        fname = scpname

                    outfile = self.fs.resolve_path(fname, self.cwd)
                    if self.target_file.endswith("/"):
                        reason = "Not a directory" if self.fs.exists(outfile) else "Is a directory"
                        self.errorWrite(f"scp: {fname}: {reason}\\n")
                        return b""

                    try:
                        self.fs.mkfile(
"""


def main() -> int:
    args = sys.argv[1:]
    if (len(args) not in (1, 2) or not args[0] or args[0] == "--check"
            or (len(args) == 2 and args[1] != "--check")):
        print(f"usage: {Path(sys.argv[0]).name} COWRIE_HOME [--check]", file=sys.stderr)
        return 2
    path = Path(args[0]) / "src/cowrie/commands/scp.py"
    content = path.read_text(encoding="utf-8")
    counts = content.count(OLD), content.count(NEW)
    if counts == (0, 1):
        print(f"  [skip] {path}: already patched")
        return 0
    if counts != (1, 0):
        print(
            f"  [FAIL] {path}: target is neither pristine nor fully patched "
            f"(old/new counts {counts})",
            file=sys.stderr,
        )
        return 1
    if len(args) == 2:
        print(f"  [check] {path}: compatible")
        return 0
    path.write_text(content.replace(OLD, NEW, 1), encoding="utf-8")
    print(f"  [ok] {path}: patched (scp trailing slash on non-directory refused)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
