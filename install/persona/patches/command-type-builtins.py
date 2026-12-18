#!/usr/bin/env python3
"""Extend Cowrie's command builtin with type and permission-aware path lookup.

v3.1.12 implements command, including function lookup and dispatch. Keep its
execution path and share lookup with type rather than registering a second
command. Both builtins and which must reject non-executable regular files.
"""
import sys
from pathlib import Path

OLD = '''

commands["command"] = Command_command
'''
NEW = r'''

class Command_type(Command_command):
    """Describe one resolution, or every matching path with -a."""

    consumes_stdin = False

    def start(self) -> None:
        flags = set()
        args = iter(self.args)
        names = []
        for arg in args:
            if arg == "--":
                break
            if not arg.startswith("-") or arg == "-":
                names.append(arg)
                break
            for flag in arg[1:]:
                if flag not in "afptP":
                    self.errorWrite(
                        f"{self.shell.error_prefix()}type: -{flag}: invalid option\n"
                        "type: usage: type [-afptP] name [name ...]\n"
                    )
                    self.exit(2)
                    return
                flags.add(flag)
        names.extend(args)
        status = 0
        for name in names:
            found = False
            for kind, text in self.resolutions(name, flags):
                found = True
                if "t" in flags:
                    self.write(f"{kind}\n")
                elif "p" in flags or "P" in flags:
                    if kind == "file":
                        self.write(f"{text}\n")
                elif kind == "file":
                    self.write(f"{name} is {text}\n")
                elif kind == "function":
                    self.write(f"{name} is a function\n")
                else:
                    self.write(f"{name} is a shell {kind}\n")
                if "a" not in flags:
                    break
            if not found:
                if not flags.intersection("tpP"):
                    self.errorWrite(f"{self.shell.error_prefix()}type: {name}: not found\n")
                status = 1
        self.exit(status)


commands["type"] = Command_type
commands["command"] = Command_command
'''

OLD_LOOKUP = '''    def lookup(self, name: str) -> tuple[str, str] | None:
        """What NAME resolves to, as (kind, path), or None when unknown."""
        if name in KEYWORDS:
            return "keyword", name
        if name in self.shell.functions:
            return "function", name
        if name in BASH_BUILTINS:
            return "builtin", name
        path = self.find_file(name)
        return ("file", path) if path else None

    def find_file(self, name: str) -> str | None:
        """The path NAME is run from, or None when there is no such command."""
        if "/" in name:
            return (
                name if self.fs.isfile(self.fs.resolve_path(name, self.cwd)) else None
            )
        for directory in self.environ.get("PATH", "").split(":"):
            if directory and self.fs.isfile(self.fs.resolve_path(name, directory)):
                return f"{directory.rstrip('/')}/{name}"
        # A command without a file on PATH is reported where it is registered.
        if name in self.protocol.commands:
            for registered in sorted(self.protocol.commands):
                if registered.endswith(f"/{name}"):
                    return str(registered)
        return None
'''
NEW_LOOKUP = '''    default_path = False

    def search_path(self) -> list[str]:
        path = "/bin:/usr/bin" if self.default_path else self.environ.get("PATH", "")
        return path.split(":")

    def lookup(self, name: str) -> tuple[str, str] | None:
        return next(self.resolutions(name, ()), None)

    def resolutions(self, name: str, flags):
        if "/" not in name and "P" not in flags:
            if name in KEYWORDS:
                yield "keyword", name
            if "f" not in flags and name in self.shell.functions:
                yield "function", name
            if name in BASH_BUILTINS:
                yield "builtin", name
        paths = (name,) if "/" in name else (
            f"{directory.rstrip('/')}/{name}" if directory else name
            for directory in self.search_path()
        )
        for path in paths:
            resolved = self.fs.resolve_path(path, self.cwd)
            if self.fs.isfile(resolved) and self.fs.is_executable(
                resolved, self.user["uid"], self.user["gid"]
            ):
                yield "file", path
'''

OLD_OPTION = '''                elif flag != "p":
'''
NEW_OPTION = '''                elif flag == "p":
                    self.default_path = True
                else:
'''
OLD_RUN = '''            cmd, self.environ.get("PATH", "").split(":"), self.cwd
'''
NEW_RUN = '''            cmd, self.search_path(), self.cwd
'''
OLD_WHICH = '''                self.exit_code = 1

    def locate(self, name: str, all_matches: bool) -> bool:
'''
NEW_WHICH = '''                self.exit_code = 1

    def executable(self, path: str) -> bool:
        return self.fs.isfile(path) and self.fs.is_executable(
            path, self.user["uid"], self.user["gid"]
        )

    def locate(self, name: str, all_matches: bool) -> bool:
'''

TARGETS = {
    "command.py": ((OLD, NEW), (OLD_LOOKUP, NEW_LOOKUP), (OLD_OPTION, NEW_OPTION), (OLD_RUN, NEW_RUN)),
    "which.py": (
        (OLD_WHICH, NEW_WHICH),
        ("if not self.fs.isfile(self.fs.resolve_path(name, self.cwd)):",
         "if not self.executable(self.fs.resolve_path(name, self.cwd)):"),
        ("if self.fs.isfile(resolved):", "if self.executable(resolved):"),
    ),
}


def main() -> int:
    args = sys.argv[1:]
    if (len(args) not in (1, 2) or not args[0] or args[0] == "--check"
            or (len(args) == 2 and args[1] != "--check")):
        print(f"usage: {Path(sys.argv[0]).name} COWRIE_HOME [--check]", file=sys.stderr)
        return 2
    root = Path(args[0]) / "src/cowrie/commands"
    sources = {name: (root / name).read_text(encoding="utf-8") for name in TARGETS}
    counts = [(sources[name].count(old), sources[name].count(new))
              for name, blocks in TARGETS.items() for old, new in blocks]
    if all(pair == (0, 1) for pair in counts):
        print("  [skip] command/type/which already patched")
        return 0
    if not all(pair == (1, 0) for pair in counts):
        print(f"  [FAIL] command/type/which incompatible or incomplete: {counts}", file=sys.stderr)
        return 1
    if len(args) == 2:
        print("  [check] command/type/which compatible")
        return 0
    for name, blocks in TARGETS.items():
        text = sources[name]
        for old, new in blocks:
            text = text.replace(old, new, 1)
        (root / name).write_text(text, encoding="utf-8")
    print("  [ok] command/type/which patched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
