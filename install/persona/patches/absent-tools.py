#!/usr/bin/env python3
"""Keep the emulated command registry consistent with the installed files.

Cowrie v3.1.12 resolves merged-/usr aliases itself. The remaining part of the
old registry patch is to omit optional programs absent from the base image.
"""
import sys
from pathlib import Path

OLD = '''            commands.update(module.commands)
        except ImportError:
            _log.failure("Failed to import command {cmd}", cmd=c)

    def __init__(self, avatar):
'''
NEW = '''            commands.update(module.commands)
        except ImportError:
            _log.failure("Failed to import command {cmd}", cmd=c)

    for _name in ("gcc", "php", "python", "yum"):
        for _prefix in ("", "/bin/", "/usr/bin/"):
            commands.pop(_prefix + _name, None)
    del _name, _prefix

    def __init__(self, avatar):
'''


def main() -> int:
    args = sys.argv[1:]
    if (len(args) not in (1, 2) or not args[0] or args[0] == "--check"
            or (len(args) == 2 and args[1] != "--check")):
        print(f"usage: {Path(sys.argv[0]).name} COWRIE_HOME [--check]", file=sys.stderr)
        return 2
    path = Path(args[0]) / "src/cowrie/shell/protocol.py"
    text = path.read_text(encoding="utf-8")
    counts = text.count(OLD), text.count(NEW)
    if counts == (0, 1):
        print(f"  [skip] {path}: already patched")
        return 0
    if counts != (1, 0):
        print(f"  [FAIL] {path}: command registry changed ({counts})", file=sys.stderr)
        return 1
    if len(args) == 2:
        print(f"  [check] {path}: compatible")
        return 0
    path.write_text(text.replace(OLD, NEW, 1), encoding="utf-8")
    print(f"  [ok] {path}: omitted absent tools")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
