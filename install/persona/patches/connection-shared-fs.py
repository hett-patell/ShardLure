#!/usr/bin/env python3
"""Keep SFTP uploads and /proc/uptime readable on other SSH channels.

Cowrie v3.1.12 shares the filesystem and entry quota, protects captures
from redirection and stores redirections at logout. Require those upstream
pieces rather than reinstalling the old per-channel workarounds. Only the
SFTP temp-file reference and the channel-bound uptime reader remain.
"""
import sys
from pathlib import Path


# These blocks are prerequisites, not edits. In particular, the close and
# uptime anchors alone would also match a tree without connection sharing.
REQUIRED = (
    ("src/cowrie/shell/server.py", """\
        if self.fs is not None:
            return
        self.fs = fs.HoneyPotFilesystem(self.arch, home)
"""),
    ("src/cowrie/shell/session.py", """\
        if self.avatar.temporary and not self.server.fs.exists(self.avatar.home):
            self.server.fs.mkdir(
"""),
    ("src/cowrie/shell/pipe.py", """\
        return not self.protocol.fs.writes_in_place(p[fs.A_REALFILE])
"""),
    ("src/cowrie/shell/fs.py", """\
            realfile in self.backing_files and realfile not in self.shared_backing_files
"""),
    ("src/cowrie/shell/avatar.py", """\
        self.server.logout(conn.transport.events if conn is not None else None)
"""),
)

# Keep the last line of sftp-capture-permissions.py's OLD and NEW intact:
# that patch also ships standalone.
OLD = """\
        self.update_realfile(self.getfile(self.filenames[fd]), shasumfile)
        self.events.dispatch(
"""

NEW = """\
        self.update_realfile(self.getfile(self.filenames[fd]), shasumfile)
        # ShardLure (install/persona/patches/connection-shared-fs.py): open()
        # pointed the node at the temp file just renamed or removed, and
        # update_realfile() never replaces a set path; name the capture so a
        # later channel can read the upload. Leave replacement nodes alone.
        node = self.getfile(self.filenames[fd])
        if node is not None and node[A_REALFILE] == self.tempfiles[fd]:
            node[A_REALFILE] = shasumfile
        self.events.dispatch(
"""

# shell/protocol.py, HoneyPotBaseProtocol.connectionMade: /proc/uptime must not
# be bound to whichever channel opened last.
OLD_UPTIME = """\
        self.fs.generated_files["/proc/uptime"] = self.proc_uptime
"""

NEW_UPTIME = """\
        # A later channel can close while this one is still reading the
        # shared filesystem. Do not bind its uptime reader to a channel.
        if "/proc/uptime" not in self.fs.generated_files:
            self.fs.generated_files["/proc/uptime"] = functools.partial(
                self.proc_uptime, self.boot_time(), self.fs
            )
"""

OLD_READER = '''\
    def proc_uptime(self) -> bytes:
        """/proc/uptime: seconds since boot, and idle seconds summed over the
        CPUs listed in /proc/cpuinfo, as a lightly loaded machine reports."""
        uptime = self.uptime()
        cpus = procfs.cpu_count(self.fs)
'''

NEW_READER = '''\
    @staticmethod
    def proc_uptime(boot_time: float, filesystem) -> bytes:
        """/proc/uptime: seconds since boot, and idle seconds summed over the
        CPUs listed in /proc/cpuinfo, as a lightly loaded machine reports."""
        uptime = time.time() - boot_time
        cpus = procfs.cpu_count(filesystem)
'''

# (file, OLD, NEW); a file may carry several blocks, applied in order.
TARGETS = (
    ("src/cowrie/shell/fs.py", OLD, NEW),
    ("src/cowrie/shell/protocol.py", OLD_UPTIME, NEW_UPTIME),
    ("src/cowrie/shell/protocol.py", OLD_READER, NEW_READER),
)


def main() -> int:
    args = sys.argv[1:]
    if (len(args) not in (1, 2) or not args[0] or args[0] == "--check"
            or (len(args) == 2 and args[1] != "--check")):
        print(f"usage: {Path(sys.argv[0]).name} COWRIE_HOME [--check]", file=sys.stderr)
        return 2
    home = Path(args[0])
    paths = list(dict.fromkeys(home / rel for rel, _, _ in TARGETS))
    contents = {path: path.read_text(encoding="utf-8") for path in paths}
    for rel, block in REQUIRED:
        path = home / rel
        source = contents[path] if path in contents else path.read_text(encoding="utf-8")
        if source.count(block) != 1:
            print(f"  [FAIL] {path}: missing or drifted shared filesystem support",
                  file=sys.stderr)
            return 1
    counts = [(contents[home / rel].count(old), contents[home / rel].count(new))
              for rel, old, new in TARGETS]
    names = ", ".join(str(path) for path in paths)
    if all(c == (0, 1) for c in counts):
        print(f"  [skip] {names}: already patched")
        return 0
    if not all(c == (1, 0) for c in counts):
        print(
            f"  [FAIL] {names}: targets are neither pristine nor fully patched "
            f"(old/new counts {counts})",
            file=sys.stderr,
        )
        return 1
    if len(args) == 2:
        print(f"  [check] {names}: compatible")
        return 0
    for rel, old, new in TARGETS:
        contents[home / rel] = contents[home / rel].replace(old, new, 1)
    for path in paths:
        path.write_text(contents[path], encoding="utf-8")
    print(f"  [ok] {names}: patched (shared SFTP captures and uptime)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
