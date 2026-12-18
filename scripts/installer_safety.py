"""Shared, stdlib-only Linux installer filesystem primitives.

Never follow an operator-supplied symlink. Directory descriptors bind each
operation to the objects validated by that operation; names are rechecked at
publication. Importing this module performs no filesystem or system changes.
"""
from __future__ import annotations

import contextlib
import argparse
import ctypes
import fnmatch
import fcntl
import hashlib
import json
import itertools
import os
import pwd
import grp
import re
import shutil
import stat
import subprocess
import sys
import uuid
from pathlib import Path


# Units the installer may publish besides the binary and the live service. The
# share pass is opt-in (--share-timer) but always installed, so its five unit
# files are part of the administrative surface the safety helper knows by name
# rather than by pattern.
SHARE_UNITS = (
    "shardlure-share-bazaar.service",
    "shardlure-share-urlhaus.service",
    "shardlure-share-threatfox.service",
    "shardlure-share.target",
    "shardlure-share.timer",
)


COWRIE_PORTS_DROPIN = Path("cowrie.service.d/50-shardlure-ssh-ports.conf")


class SafetyError(ValueError):
    pass


def checked_absolute(path: Path) -> Path:
    path = Path(path)
    str(path).encode("utf-8", "strict")
    if (not path.is_absolute() or ".." in path.parts or
            any(ord(c) < 32 or ord(c) == 127 for c in str(path))):
        raise SafetyError("absolute, control-character-free paths are required")
    return path


def same_object(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_dev, a.st_ino, stat.S_IFMT(a.st_mode)) == (b.st_dev, b.st_ino, stat.S_IFMT(b.st_mode))


def process_identity(pid: int) -> dict | None:
    try:
        proc = Path(f"/proc/{pid}")
        if proc.stat().st_uid != os.geteuid():
            return None
        tail = (proc / "stat").read_text().rpartition(") ")[2].split()
        return {"pid": pid, "start": tail[19], "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    except (OSError, IndexError):
        return None


def mount_id(fd: int) -> int:
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        for line in stream.read(4096).splitlines():
            if line.startswith("mnt_id:"):
                return int(line.partition(":")[2])
    raise SafetyError("Linux mount identity unavailable")


@contextlib.contextmanager
def directory(path: Path, *, owners: set[int] | None = None, create: bool = False, mode: int = 0o700):
    path = checked_absolute(path)
    allowed = {0, os.geteuid()} if owners is None else {0, os.geteuid(), *owners}
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, mode, dir_fd=fd)
                child = os.open(part, flags, dir_fd=fd)
                os.fchmod(child, mode)  # mkdir's mode is subject to the umask
                os.fsync(child)
                os.fsync(fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid not in allowed:
                raise SafetyError("unrecognized directory owner")
            if owners is None and info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
                raise SafetyError("directory is replaceable by an untrusted account")
        yield fd
    finally:
        os.close(fd)


def verify_directory(path: Path, fd: int, *, owners: set[int] | None = None) -> None:
    with directory(path, owners=owners) as current:
        if not same_object(os.fstat(fd), os.fstat(current)):
            raise SafetyError("directory identity changed")


def _read_regular_at(parent: int, name: str, limit: int, owners: set[int] | None) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if owners is not None and before.st_uid not in {0, os.geteuid(), *owners}:
            raise SafetyError("unrecognized file owner")
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit:
            raise SafetyError("expected a bounded, unaliased regular file")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (len(data) > limit or not same_object(before, named) or
                (before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise SafetyError("file changed during inspection")
    return data


def read_regular(path: Path, limit: int = 65536, *, owners: set[int] | None = None) -> bytes:
    path = checked_absolute(path)
    with directory(path.parent, owners=owners) as parent:
        data = _read_regular_at(parent, path.name, limit, owners)
        verify_directory(path.parent, parent, owners=owners)
        return data


def atomic_create(path: Path, data: bytes, mode: int = 0o600, *, replace: os.stat_result | None = None, owner: tuple[int, int] | None = None) -> None:
    """Publish only synced bytes, without overwriting any existing pathname."""
    path = checked_absolute(path)
    with directory(path.parent) as parent:
        name = ".shardlure-write-" + uuid.uuid4().hex
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=parent)
        created = os.fstat(fd)
        published = False
        try:
            with os.fdopen(fd, "wb") as stream:
                if owner is not None:
                    os.fchown(stream.fileno(), *owner)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            verify_directory(path.parent, parent)
            if replace is None:
                os.link(name, path.name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
            else:
                current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                if not same_object(replace, current) or not stat.S_ISREG(current.st_mode) or current.st_nlink != 1:
                    raise SafetyError("refusing to replace a changed file")
                os.replace(name, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            published = True
            if replace is None:
                os.unlink(name, dir_fd=parent)
            os.fsync(parent)
            verify_directory(path.parent, parent)
        except BaseException:
            if published and replace is None:
                current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                if same_object(created, current):
                    os.unlink(path.name, dir_fd=parent)
            raise
        finally:
            try:
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if same_object(created, current):
                    os.unlink(name, dir_fd=parent)
            except FileNotFoundError:
                pass


def install_root_files(dest: Path, files: dict[str, bytes], *, dir_mode: int = 0o755, file_mode: int = 0o644) -> None:
    """Publish `files` (name -> bytes) into `dest`, a directory nobody but
    root (the caller) can change: every component from / down is owned by
    root or the caller and writable by nobody else (sticky dirs excepted), or
    this refuses. Missing components are created `dir_mode`; `dest` itself is
    set to it. Each file is written to a fresh O_EXCL|O_NOFOLLOW name and
    renamed over its final name relative to the pinned directory descriptor,
    so neither a planted symlink nor a hard link at that name is ever written
    through: rename replaces the entry, never its target."""
    for name in files:
        if not name or name in (".", "..") or "/" in name or "\0" in name:
            raise SafetyError(f"unsupported file name: {name!r}")
    with directory(dest, create=True, mode=dir_mode) as fd:
        os.fchmod(fd, dir_mode)
        for name, data in files.items():
            tmp = ".shardlure-write-" + uuid.uuid4().hex
            tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
            try:
                with os.fdopen(tfd, "wb") as stream:
                    os.fchmod(stream.fileno(), file_mode)
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
            except BaseException:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp, dir_fd=fd)
                raise
        os.fsync(fd)
        verify_directory(dest, fd)


def dedicated_data_path(path: Path) -> Path:
    path = checked_absolute(path)
    broad = {Path(p) for p in ("/", "/home", "/root", "/var", "/var/lib", "/var/log", "/srv", "/opt", "/tmp", "/usr", "/usr/local", "/mnt", "/media")}
    if path in broad or path == Path.home() or path.parent == Path("/home") or len(path.parts) < 3:
        raise SafetyError("use a dedicated data directory, never a system or home directory")
    return path


class PermissionPlan:
    """Preflight a bounded tree, then mutate pinned descriptors, deepest first.

    It never reads captured bytes, follows symlinks, changes unlisted siblings,
    or hands a recursive pathname to chown/chmod. The caller must separately
    refuse active services and validate account ownership before applying it.
    """
    limit = 200000

    def __init__(self, root: Path, owners: set[int] | None = None, *, create=True):
        self.root = dedicated_data_path(root)
        self.owners = {0, os.geteuid(), *(owners or set())}
        self.stack = contextlib.ExitStack()
        self.entries: dict[str, tuple[os.stat_result, str]] = {}
        self.dirs: dict[str, os.stat_result] = {}
        self.create = create

    def __enter__(self):
        try:
            parent = self.stack.enter_context(directory(self.root.parent, create=self.create))
            if self.create:
                try:
                    os.mkdir(self.root.name, 0o700, dir_fd=parent)
                    os.fsync(parent)
                except FileExistsError:
                    pass
            self.fd = os.open(self.root.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            self.stack.callback(os.close, self.fd)
            info = os.fstat(self.fd)
            if info.st_uid not in self.owners:
                raise SafetyError("unrecognized data-directory owner")
            self.dirs[""] = info
            self.mount = mount_id(self.fd)
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *args):
        self.stack.close()

    def _parts(self, rel: str) -> tuple[str, ...]:
        if rel == "":
            return ()
        parts = Path(rel).parts
        if Path(rel).is_absolute() or ".." in parts or len(parts) > 64:
            raise SafetyError("invalid or excessively nested relative path")
        return parts

    def _directory(self, parts: tuple[str, ...], *, create=False, register=False) -> int:
        fd = os.dup(self.fd)
        try:
            for index, part in enumerate(parts):
                key = str(Path(*parts[:index+1]))
                try:
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    os.mkdir(part, 0o700, dir_fd=fd)
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd)
                fd = child
                info = os.fstat(fd)
                if mount_id(fd) != self.mount:
                    raise SafetyError("nested mounts require separate ownership review")
                if info.st_uid not in self.owners:
                    raise SafetyError("unrecognized directory owner in service data")
                previous = self.dirs.get(key)
                if previous is not None and not same_object(previous, info):
                    raise SafetyError("directory replaced after preflight")
                if previous is None:
                    if not register:
                        raise SafetyError("directory was not preflighted")
                    self.dirs[key] = info
            return fd
        except BaseException:
            os.close(fd)
            raise

    def ensure_directory(self, rel: str) -> None:
        verify_directory(self.root, self.fd, owners=self.owners)
        fd = self._directory(self._parts(rel), create=True, register=True)
        os.close(fd)
        verify_directory(self.root, self.fd, owners=self.owners)

    def _probe(self, rel: str, *, register=False) -> int:
        parts = self._parts(rel)
        if not parts:
            return os.dup(self.fd)
        parent = self._directory(parts[:-1], register=register)
        try:
            return os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        finally:
            os.close(parent)

    def collect(self, rel: str, role: str, *, recursive=False, preserve_symlinks=False, exclude=()) -> None:
        if len(self.entries) >= self.limit:
            raise SafetyError("permission preflight entry limit exceeded")
        probe = self._probe(rel, register=True)
        try:
            info = os.fstat(probe)
            if mount_id(probe) != self.mount:
                raise SafetyError("nested mounts require separate ownership review")
            if stat.S_ISLNK(info.st_mode) and preserve_symlinks:
                return  # Keep code/venv links literally; never follow or chmod.
            if not stat.S_ISDIR(info.st_mode) and not stat.S_ISREG(info.st_mode):
                raise SafetyError("symlink or special file in service data")
            if info.st_uid not in self.owners or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
                raise SafetyError("foreign-owned or hard-linked service data")
            self.entries[rel] = (info, role)
            if stat.S_ISDIR(info.st_mode):
                self.dirs[rel] = info
                if recursive:
                    fd = self._directory(self._parts(rel), register=True)
                    try:
                        with os.scandir(fd) as children:
                            for child in children:
                                name = str(Path(rel) / child.name)
                                if name not in exclude:
                                    self.collect(name, role, recursive=True, preserve_symlinks=preserve_symlinks, exclude=exclude)
                    finally:
                        os.close(fd)
        finally:
            os.close(probe)

    def apply(self, policy) -> None:
        for rel in sorted(self.entries, key=lambda p: len(self._parts(p)), reverse=True):
            original, role = self.entries[rel]
            verify_directory(self.root, self.fd, owners=self.owners)
            probe = self._probe(rel)
            fd = None
            try:
                current = os.fstat(probe)
                if (not same_object(original, current) or current.st_uid != original.st_uid or
                        current.st_gid != original.st_gid or
                        (stat.S_ISREG(current.st_mode) and current.st_nlink != 1)):
                    raise SafetyError("service entry changed after preflight")
                # Reopen only this process's pinned O_PATH descriptor, never the
                # original pathname. FIFOs/devices were rejected above.
                fd = os.open(f"/proc/self/fd/{probe}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
                if not same_object(current, os.fstat(fd)):
                    raise SafetyError("descriptor identity changed")
                uid, gid, mode = policy(role, original)
                self.owners.add(uid)
                os.fchown(fd, uid, gid)
                os.fchmod(fd, mode)
                os.fsync(fd)
                check = self._probe(rel)
                try:
                    after = os.fstat(check)
                    if not same_object(original, after) or (stat.S_ISREG(after.st_mode) and after.st_nlink != 1):
                        raise SafetyError("service entry replaced during permission update")
                finally:
                    os.close(check)
            finally:
                if fd is not None:
                    os.close(fd)
                os.close(probe)
        verify_directory(self.root, self.fd, owners=self.owners)


def plan_service_permissions(plan: PermissionPlan, *, cowrie: bool) -> None:
    plan.collect("", "data")
    for rel in ("evidence", "artifacts", "logs", "captures", "payloads"):
        plan.ensure_directory(rel)
        plan.collect(rel, "private", recursive=True)
    for rel in ("shardlure.db", "shardlure.db-wal", "shardlure.db-shm", "shardlure.yaml"):
        try:
            plan.collect(rel, "config" if rel.endswith(".yaml") else "private")
        except FileNotFoundError:
            pass
    if cowrie:
        plan_cowrie_runtime(plan)


def plan_cowrie_runtime(plan: PermissionPlan) -> None:
    """Cowrie's output the live daemon reads through the cowrie group: its
    parents traversable, logs/downloads/TTY logs group-readable, and the two
    capture directories group-writable for retention."""
    for rel in ("cowrie", "cowrie/var", "cowrie/var/lib", "cowrie/var/lib/cowrie", "cowrie/var/log"):
        plan.ensure_directory(rel)
        plan.collect(rel, "cowrie-parent")
    for rel in ("cowrie/var/log/cowrie", "cowrie/var/lib/cowrie/downloads", "cowrie/var/lib/cowrie/tty"):
        plan.ensure_directory(rel)
        plan.collect(rel, "cowrie-runtime", recursive=True)
        if not rel.endswith("/log/cowrie"):
            plan.collect(rel, "retention")


def service_policy(service, cowrie=None):
    def policy(role, info):
        is_dir = stat.S_ISDIR(info.st_mode)
        if role == "data":
            return service.pw_uid, cowrie.pw_gid if cowrie else service.pw_gid, 0o710
        if role == "private":
            return service.pw_uid, service.pw_gid, 0o700 if is_dir else 0o600
        if role == "config":
            return os.geteuid(), service.pw_gid, 0o640
        if cowrie is None:
            raise SafetyError("Cowrie policy requested without its account")
        if role == "cowrie-parent":
            return info.st_uid, cowrie.pw_gid, 0o750
        if role == "retention":
            return cowrie.pw_uid, cowrie.pw_gid, 0o770
        if role == "cowrie-runtime":
            return cowrie.pw_uid, cowrie.pw_gid, 0o750 if is_dir else 0o640
        raise SafetyError("unknown permission role")
    return policy


def data_identity(path: Path) -> dict:
    path = dedicated_data_path(path)
    with directory(path.parent) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            info = os.fstat(fd)
            return {"path": str(path), "device": info.st_dev, "inode": info.st_ino}
        finally:
            os.close(fd)


def resource_identity(path: Path) -> dict:
    raw = read_regular(path, 128 << 20)
    with directory(path.parent) as parent:
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
            raise SafetyError("unrecognized administrative resource owner")
    return {"device": info.st_dev, "inode": info.st_ino, "mode": stat.S_IMODE(info.st_mode), "sha256": hashlib.sha256(raw).hexdigest()}


def data_stamp(path: Path) -> str:
    try:
        with directory(path.parent) as parent:
            root = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                fd = os.open(".shardlure-installation-id", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=root)
                with os.fdopen(fd, "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                        raise SafetyError("unsafe installation identity stamp")
                    raw = stream.read(34)
                    if info.st_size != 33 or re.fullmatch(rb"[0-9a-f]{32}\n", raw) is None:
                        raise SafetyError("invalid installation identity stamp")
                    return raw[:-1].decode("ascii")
            finally:
                os.close(root)
    except (OSError, UnicodeError) as exc:
        raise SafetyError("installation identity stamp unavailable") from exc


class InstallationState:
    """Root-owned provenance, shared by both installers. Never trust paths in it.

    Operations take explicit caller-selected paths and compare them to this
    record. Pending publications retain their exact intended digest, allowing
    interrupted setup to resume without claiming arbitrary existing resources.
    """
    def __init__(self, data: Path, systemd: Path):
        self.data = dedicated_data_path(data)
        self.marker = checked_absolute(systemd) / ".shardlure-installation.json"

    def load(self) -> dict:
        raw = read_regular(self.marker)
        info = self.marker.lstat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise SafetyError("unsafe installation provenance permissions")
        state = json.loads(raw)
        if (not isinstance(state, dict) or state.get("format") != 2 or
                state.get("data") != data_identity(self.data) or
                state.get("stamp") != data_stamp(self.data) or
                not isinstance(state.get("resources"), dict) or
                not isinstance(state.get("accounts"), dict)):
            raise SafetyError("installation provenance does not match this directory")
        return state

    @contextlib.contextmanager
    def locked(self):
        with directory(self.marker.parent) as parent:
            fd = os.open(".shardlure-installation.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
                    raise SafetyError("unsafe installer lock")
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                yield
            finally:
                os.close(fd)

    def _save(self, state: dict) -> None:
        raw = json.dumps(state, separators=(",", ":")).encode()
        if len(raw) > 65536:
            raise SafetyError("installation provenance limit exceeded")
        try:
            previous = self.marker.lstat()
        except FileNotFoundError:
            previous = None
        atomic_create(self.marker, raw, replace=previous)

    def begin(self) -> None:
        with self.locked():
            if self.marker.exists() or self.marker.is_symlink():
                self.load()
                return
            identity = data_identity(self.data)
            with directory(self.data.parent) as parent:
                fd = os.open(self.data.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    names = os.listdir(fd)
                    if names and names != [".shardlure-installation-id"]:
                        raise SafetyError("legacy nonempty data has no installation provenance")
                finally:
                    os.close(fd)
            stamp_file = self.data / ".shardlure-installation-id"
            if not names:
                atomic_create(stamp_file, (uuid.uuid4().hex + "\n").encode())
            self._save({"format": 2, "data": identity, "stamp": data_stamp(self.data), "phase": "preparing", "resources": {}, "accounts": {}})

    def finish(self) -> None:
        with self.locked():
            state = self.load()
            for name in state["resources"]:
                self._check_resource(state, Path(name))
            state["phase"] = "installed"
            state.pop("seal", None)
            self._save(state)

    def seal(self, owner_pid: int | None = None) -> None:
        """Prevent service users replacing checkout/config names during setup."""
        owner = process_identity(owner_pid or os.getpid())
        if owner is None:
            raise SafetyError("cannot identify the installer process")
        with self.locked():
            state = self.load()
            previous = state.get("seal")
            if previous and process_identity(previous["owner"]["pid"]) == previous["owner"] and previous["owner"] != owner:
                raise SafetyError("another installer owns the maintenance window")
            with directory(self.data.parent) as parent:
                fd = os.open(self.data.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    info = os.fstat(fd)
                    if (info.st_dev, info.st_ino) != (state["data"]["device"], state["data"]["inode"]):
                        raise SafetyError("data directory changed before maintenance")
                    saved = previous or {"uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}
                    saved["owner"] = owner
                    state["seal"] = saved
                    self._save(state)
                    try:
                        os.fchown(fd, os.geteuid(), info.st_gid)
                        os.fchmod(fd, 0o710)
                        os.fsync(fd)
                        if not same_object(info, os.stat(self.data.name, dir_fd=parent, follow_symlinks=False)):
                            raise SafetyError("data directory moved during maintenance entry")
                    except BaseException:
                        os.fchown(fd, saved["uid"], saved["gid"])
                        os.fchmod(fd, saved["mode"])
                        raise
                finally:
                    os.close(fd)

    def unseal(self, owner_pid: int | None = None) -> None:
        with self.locked():
            state = self.load()
            saved = state.get("seal")
            if not saved:
                return
            owner = process_identity(owner_pid or os.getpid())
            if process_identity(saved["owner"]["pid"]) == saved["owner"] and saved["owner"] != owner:
                raise SafetyError("another installer owns the maintenance window")
            with directory(self.data.parent) as parent:
                fd = os.open(self.data.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    info = os.fstat(fd)
                    if (info.st_dev, info.st_ino) != (state["data"]["device"], state["data"]["inode"]):
                        raise SafetyError("data identity changed; maintenance metadata retained")
                    os.fchown(fd, saved["uid"], saved["gid"])
                    os.fchmod(fd, saved["mode"])
                    os.fsync(fd)
                finally:
                    os.close(fd)
            state.pop("seal", None)
            self._save(state)

    def remember_account(self, account, created: bool = False) -> None:
        with self.locked():
            state = self.load()
            prior = state["accounts"].get(account.pw_name)
            identity = {"uid": account.pw_uid, "gid": account.pw_gid, "home": account.pw_dir}
            if prior is not None and any(prior.get(k) != v for k, v in identity.items()):
                raise SafetyError("installation account identity changed")
            identity["created"] = created or bool(prior and prior.get("created"))
            state["accounts"][account.pw_name] = identity
            self._save(state)

    def _check_resource(self, state: dict, path: Path) -> None:
        entry = state["resources"].get(str(path))
        if not isinstance(entry, dict):
            raise SafetyError("resource was not created by this installation")
        actual = resource_identity(path)
        if actual == entry.get("file"):
            return
        pending = entry.get("pending")
        if isinstance(pending, dict) and actual["sha256"] == pending.get("sha256") and actual["mode"] == pending.get("mode"):
            return
        raise SafetyError("managed resource was replaced or customized; preserving it")

    def check_resources(self, paths: list[Path]) -> None:
        state = self.load()
        for path in paths:
            if path.exists() or path.is_symlink():
                self._check_resource(state, path)

    def publish(self, path: Path, raw: bytes, mode: int) -> None:
        path = checked_absolute(path)
        with self.locked():
            state = self.load()
            previous = None
            if path.exists() or path.is_symlink():
                self._check_resource(state, path)
                previous = path.lstat()
            entry = state["resources"].setdefault(str(path), {})
            entry["pending"] = {"sha256": hashlib.sha256(raw).hexdigest(), "mode": mode}
            self._save(state)  # Durable intent before publication; no blind adoption.
            atomic_create(path, raw, mode, replace=previous)
            state["resources"][str(path)] = {"file": resource_identity(path)}
            self._save(state)

    def remove(self, path: Path) -> None:
        with self.locked():
            state = self.load()
            if not path.exists() and not path.is_symlink():
                return
            self._check_resource(state, path)
            expected = path.lstat()
            with directory(path.parent) as parent:
                if not same_object(expected, os.stat(path.name, dir_fd=parent, follow_symlinks=False)):
                    raise SafetyError("resource replaced before removal")
                os.unlink(path.name, dir_fd=parent)
                os.fsync(parent)
            state["resources"].pop(str(path), None)
            self._save(state)

    def purge(self) -> None:
        with self.locked():
            state = self.load()
            if state["resources"]:
                raise SafetyError("remove verified administrative resources before purging data")
            owners = {a["uid"] for a in state["accounts"].values()}
            with PermissionPlan(self.data, owners, create=False) as plan:
                plan.collect("", "purge", recursive=True, preserve_symlinks=True)
            marker_info = self.marker.lstat()
            if not shutil.rmtree.avoids_symlink_attacks:
                raise SafetyError("descriptor-based tree removal unavailable")
            with directory(self.data.parent) as parent:
                before = os.stat(self.data.name, dir_fd=parent, follow_symlinks=False)
                if (before.st_dev, before.st_ino) != (state["data"]["device"], state["data"]["inode"]) or not stat.S_ISDIR(before.st_mode):
                    raise SafetyError("purge directory changed")
                hold_name = ".shardlure-purge-" + uuid.uuid4().hex
                os.mkdir(hold_name, 0o700, dir_fd=parent)
                hold = os.open(hold_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    os.rename(self.data.name, "data", src_dir_fd=parent, dst_dir_fd=hold)
                    claimed = os.stat("data", dir_fd=hold, follow_symlinks=False)
                    if not same_object(before, claimed):
                        # Never delete a replacement. Keep it in the private
                        # recovery directory rather than overwrite another entry.
                        raise SafetyError("purge identity changed; recovery directory retained")
                    os.fsync(parent)
                    os.fsync(hold)
                    shutil.rmtree("data", dir_fd=hold)
                    os.fsync(hold)
                finally:
                    os.close(hold)
                os.rmdir(hold_name, dir_fd=parent)
                os.fsync(parent)
            with directory(self.marker.parent) as parent:
                if not same_object(marker_info, os.stat(self.marker.name, dir_fd=parent, follow_symlinks=False)):
                    raise SafetyError("provenance changed; metadata retained")
                os.unlink(self.marker.name, dir_fd=parent)
                os.fsync(parent)


def validate_accounts(data: Path, cowrie_user: str | None = "cowrie") -> dict:
    data = dedicated_data_path(data)
    if cowrie_user and (cowrie_user == "shardlure" or re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", cowrie_user) is None):
        raise SafetyError("invalid Cowrie account name")
    specs = [("shardlure", {str(data)}, {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false"})]
    if cowrie_user:
        specs.append((cowrie_user, {str(data / "cowrie"), f"/home/{cowrie_user}"}, {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/bin/bash", "/bin/sh"}))
    accounts = {}
    for name, homes, shells in specs:
        try:
            account = pwd.getpwnam(name)
        except KeyError:
            try:
                grp.getgrnam(name)
            except KeyError:
                continue
            raise SafetyError("service group exists without its account")
        try:
            group = grp.getgrgid(account.pw_gid)
        except KeyError as exc:
            raise SafetyError("service account has no primary group") from exc
        if (account.pw_name != name or not 0 < account.pw_uid < 2**32-1 or not 0 < account.pw_gid < 2**32-1 or
                account.pw_dir not in homes or account.pw_shell not in shells or group.gr_name != name):
            raise SafetyError("service account conflicts with this installation")
        if any(p.pw_uid == account.pw_uid and p.pw_name != name for p in pwd.getpwall()):
            raise SafetyError("ambiguous service UID")
        groups = grp.getgrall()
        if any(g.gr_gid == account.pw_gid and g.gr_name != name for g in groups):
            raise SafetyError("ambiguous service GID")
        allowed = {name} if name == cowrie_user else {name, cowrie_user, "systemd-journal"}
        if any(name in g.gr_mem and g.gr_name not in allowed for g in groups):
            raise SafetyError("unrelated supplementary service groups")
        accounts[name] = account
    return accounts


def refuse_active_services(cowrie: bool, runner=None) -> None:
    runner = runner or subprocess.run
    units = ["shardlure-live.service"] + (["cowrie.service"] if cowrie else [])
    for unit in units:
        result = runner(["systemctl", "show", unit, "--property=ActiveState", "--value"], capture_output=True, text=True)
        if result.returncode != 0:
            raise SafetyError("cannot inspect service state")
        if (result.stdout or "").strip() not in ("inactive", "failed", ""):
            raise SafetyError("stop services and back up data before installer maintenance")


def verify_unit_accounts(cowrie_user="cowrie", runner=None, systemd_dir=None) -> None:
    runner = runner or subprocess.run
    systemd_dir = Path(systemd_dir) if systemd_dir is not None else Path("/etc/systemd/system")
    units = {"shardlure-live.service": "shardlure"}
    # The share cadence runs the CLI as the same unprivileged account as the
    # live service; it needs the data dir (ledgers + keystore), nothing else.
    # Only units actually present are checked: the `run` wrapper installs the
    # live unit alone, and asking systemd about a unit that does not exist
    # reports no User= and would refuse a perfectly good installation.
    units.update({unit: "shardlure" for unit in SHARE_UNITS
                  if unit.endswith(".service") and (systemd_dir / unit).exists()})
    if cowrie_user:
        units["cowrie.service"] = cowrie_user
    for unit, user in units.items():
        result = runner(["systemctl", "show", unit, "--property=User", "--property=Group"], capture_output=True, text=True)
        result.check_returncode()
        values = dict(line.split("=", 1) for line in (result.stdout or "").splitlines() if "=" in line)
        if values.get("User") != user or values.get("Group") != user:
            raise SafetyError("effective service account differs from the verified installation")


def preflight(data: Path, systemd: Path, binary_dir: Path, cowrie_user="cowrie", runner=None) -> None:
    runner = runner or subprocess.run
    accounts = validate_accounts(data, cowrie_user)
    refuse_active_services(bool(cowrie_user), runner)
    if cowrie_user and os.path.lexists(systemd / COWRIE_PORTS_DROPIN):
        raise SafetyError("reset extra SSH listeners with cowrie-ports --reset --apply before reinstalling Cowrie")
    paths = [systemd / "shardlure-live.service", binary_dir / "shardlure"]
    if cowrie_user:
        paths.append(systemd / "cowrie.service")
    state = InstallationState(data, systemd)
    current = data
    while not current.exists() and not current.is_symlink():
        current = current.parent
    with directory(current, owners={a.pw_uid for a in accounts.values()}):
        pass
    if state.marker.exists() or state.marker.is_symlink():
        state.check_resources(paths)
        saved = state.load()
        seal = saved.get("seal")
        if seal and process_identity(seal["owner"]["pid"]) == seal["owner"]:
            raise SafetyError("another installer owns the maintenance window")
        known = saved["accounts"]
        for name, identity in known.items():
            account = accounts.get(name)
            if account is None or (account.pw_uid, account.pw_gid, account.pw_dir) != (identity["uid"], identity["gid"], identity["home"]):
                raise SafetyError("registered service account changed")
    else:
        if any(p.exists() or p.is_symlink() for p in paths):
            raise SafetyError("unrecognized installed resources; use binary-only upgrade or explicit ownership review")
        if data.exists():
            with directory(data, owners={a.pw_uid for a in accounts.values()}) as fd:
                names = os.listdir(fd)
                if names and names != [".shardlure-installation-id"]:
                    raise SafetyError("legacy nonempty data lacks installation provenance")
                if names:
                    data_stamp(data)


def prepare_accounts(data: Path, systemd: Path, cowrie_user="cowrie", runner=None) -> None:
    runner = runner or subprocess.run
    accounts = validate_accounts(data, cowrie_user)
    refuse_active_services(bool(cowrie_user), runner)
    state = InstallationState(data, systemd)
    with PermissionPlan(data, {a.pw_uid for a in accounts.values()}) as plan:
        plan_service_permissions(plan, cowrie=bool(cowrie_user))
        if cowrie_user and cowrie_user not in accounts:
            raise SafetyError("Cowrie account missing; complete Cowrie setup first")
        created = "shardlure" not in accounts
        if created:
            runner(["useradd", "--system", "--user-group", "--no-create-home", "--home-dir", str(data), "--shell", "/usr/sbin/nologin", "shardlure"]).check_returncode()
            accounts["shardlure"] = pwd.getpwnam("shardlure")
        groups = "systemd-journal" + ("," + cowrie_user if cowrie_user else "")
        runner(["usermod", "-a", "-G", groups, "shardlure"]).check_returncode()
        if state.marker.exists():
            state.remember_account(accounts["shardlure"], created)
            if cowrie_user:
                state.remember_account(accounts[cowrie_user])
        plan.apply(service_policy(accounts["shardlure"], accounts.get(cowrie_user)))


def _cowrie_data_owners(data: Path, cowrie) -> set[int]:
    owners = {cowrie.pw_uid}
    # Current installs give the shared data directory to the live service,
    # while Cowrie owns its subtree. Legacy installs give it to root.
    try:
        live = pwd.getpwnam("shardlure")
    except KeyError:
        return owners
    if live.pw_dir == str(data):
        owners.add(live.pw_uid)
    return owners


def prepare_cowrie_tree(data: Path, user: str) -> None:
    """Hand the Cowrie tree to its account: code private, runtime output with
    the same modes the service policy gives it. Making the logs private too
    would lock the live daemon (a cowrie-group member) out of cowrie.json
    after every `plant-bait` or Cowrie move."""
    account = pwd.getpwnam(user)
    runtime = service_policy(None, account)
    with PermissionPlan(data, _cowrie_data_owners(data, account)) as plan:
        plan.collect("cowrie", "code", recursive=True, preserve_symlinks=True)
        plan.collect("", "parent")
        plan_cowrie_runtime(plan)
        def policy(role, info):
            if role == "parent":
                return info.st_uid, account.pw_gid, 0o710
            if role == "cowrie-parent":
                # The service policy keeps the owner it finds; a fresh checkout
                # is still root's here, and Cowrie writes under var/lib/cowrie.
                return account.pw_uid, account.pw_gid, 0o750
            if role in ("cowrie-runtime", "retention"):
                return runtime(role, info)
            mode = 0o700 if stat.S_ISDIR(info.st_mode) or info.st_mode & 0o111 else 0o600
            return account.pw_uid, account.pw_gid, mode
        plan.apply(policy)


def verify_cowrie_patches(home: Path, pin: str, manifest: Path, owners: set[int]) -> None:
    """Compare the installed patch targets as data, never import installed code.
    The manifest belongs to the trusted installer checkout. CI takes its list
    and hashes from the actual diff after applying the release's ordered patches."""
    expected = json.loads(read_regular(manifest, owners={os.stat(__file__, follow_symlinks=False).st_uid}))
    if not isinstance(expected, dict) or expected.get("pin") != pin:
        raise SafetyError("release patch manifest does not match the Cowrie pin")
    files = expected.get("files")
    if not isinstance(files, dict) or not files:
        raise SafetyError("empty release patch manifest")
    for rel, digest in files.items():
        if (not re.fullmatch(r"src/cowrie/(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+\.py", rel)
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise SafetyError("invalid release patch manifest")
        source = read_regular(home / rel, 4 << 20, owners=owners)
        if hashlib.sha256(source).hexdigest() != digest:
            raise SafetyError(f"installed {rel} does not match the fully patched release")


def verify_cowrie_runtime(home: Path, owners: set[int]) -> None:
    """Basic file preflight, not a start/import test. Permit normal venv
    interpreter links but never execute the interpreter or any entry point."""
    for rel in ("etc/cowrie.cfg", "src/cowrie/_version.py"):
        if not read_regular(home / rel, 4 << 20, owners=owners):
            raise SafetyError(f"empty runtime file: {rel}")
    with directory(home / "venv/bin", owners=owners) as fd:
        for binary in ("twistd", "python"):
            name = binary
            for _ in range(8):
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if info.st_uid not in {0, os.geteuid(), *owners}:
                    raise SafetyError(f"unrecognized owner: venv/bin/{binary}")
                if not stat.S_ISLNK(info.st_mode) or binary != "python":
                    break
                target = os.readlink(name, dir_fd=fd)
                if re.fullmatch(r"python(?:3(?:\.\d+)?)?", target):
                    name = target
                    continue
                if target == sys.executable or re.fullmatch(r"/usr/(?:local/)?bin/python3(?:\.\d+)?", target):
                    # The destination is a system interpreter, never an
                    # arbitrary pathname supplied by the Cowrie account.
                    info = os.stat(target)
                    break
                raise SafetyError("unrecognized venv/bin/python link")
            if (not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111 or not info.st_size
                    or (binary == "twistd" and info.st_nlink != 1)):
                raise SafetyError(f"invalid or non-executable runtime file: venv/bin/{binary}")


# Only the three flat runtime output directories participate in evidence
# reconciliation. Never import an arbitrary path from the replacement tree.
COWRIE_STATE_DIRS = ("var/log/cowrie", "var/lib/cowrie/downloads", "var/lib/cowrie/tty")
COWRIE_STATE_FILES = (("etc", ("userdb.txt",)), ("var/lib/cowrie", ("uuid", "ssh_host_*")))


_RENAMEAT2 = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
if _RENAMEAT2 is not None:
    _RENAMEAT2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    _RENAMEAT2.restype = ctypes.c_int


def _rename_new(src: int, name: str, dst: int, target: str) -> None:
    """Linux renameat2(RENAME_NOREPLACE): one inode, no overwrite window."""
    if _RENAMEAT2 is None:
        raise SafetyError("atomic no-replace rename is unavailable")
    if _RENAMEAT2(src, os.fsencode(name), dst, os.fsencode(target), 1) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def is_cowrie_tree(path: Path, identity: os.stat_result, owners: set[int]) -> bool:
    try:
        with directory(path, owners=owners) as fd:
            return same_object(identity, os.fstat(fd))
    except FileNotFoundError:
        return False


def relocate_cowrie_tree(src: Path, dst: Path, owners: set[int], *, expected=None) -> None:
    if src.parent != dst.parent:
        raise SafetyError("Cowrie cutover requires sibling directories")
    with directory(src.parent, owners=owners) as parent, directory(src, owners=owners) as tree:
        if expected is not None and not same_object(os.fstat(tree), expected):
            raise SafetyError("Cowrie tree identity changed; refusing cutover")
        if mount_id(parent) != mount_id(tree):
            raise SafetyError("Cowrie tree is a separate mount")
        _rename_new(parent, src.name, parent, dst.name)
        os.fsync(parent)
        verify_directory(dst, tree, owners=owners)


def park_cowrie_replacement(src: Path, dst: Path, owners: set[int], expected) -> str:
    """Vacate the known service pathname without opening/link-following an
    unexpected replacement. Only the identified tree is eligible for scanning."""
    if src.parent != dst.parent:
        raise SafetyError("Cowrie cutover requires sibling directories")
    with directory(src.parent, owners=owners) as parent:
        try:
            obj = os.open(src.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        except FileNotFoundError:
            return "absent"
        try:
            info = os.fstat(obj)
            if mount_id(obj) != mount_id(parent):
                raise SafetyError("replacement is a separate mount; refusing to detach it")
            _rename_new(parent, src.name, parent, dst.name)
            os.fsync(parent)
            named = os.stat(dst.name, dir_fd=parent, follow_symlinks=False)
            if expected is not None and same_object(expected, named) and same_object(info, named):
                return "identified"
            return "opaque"
        finally:
            os.close(obj)


@contextlib.contextmanager
def _cowrie_roots(old: Path, new: Path, owners: set[int],
                  identities: tuple[os.stat_result, os.stat_result]):
    """Pin and verify the actual opened roots before touching any contents."""
    if old.parent != new.parent or old == new:
        raise SafetyError("Cowrie state transfer requires distinct sibling directories")
    with contextlib.ExitStack() as stack:
        parent = stack.enter_context(directory(old.parent, owners=owners))
        mount = mount_id(parent)
        roots = []
        for path, expected in zip((old, new), identities, strict=True):
            fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            stack.callback(os.close, fd)
            actual = os.fstat(fd)
            if (not same_object(expected, actual) or actual.st_uid not in {0, os.geteuid(), *owners}
                    or actual.st_mode & 0o002 or mount_id(fd) != mount):
                raise SafetyError("Cowrie state tree identity changed or is unsafe")
            roots.append(fd)
        yield tuple(roots)
        # Recheck names for recovery reporting, not as handles for any write.
        verify_directory(old.parent, parent, owners=owners)
        for path, fd in zip((old, new), roots, strict=True):
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if not same_object(named, os.fstat(fd)):
                raise SafetyError("Cowrie state tree name changed during transfer")


@contextlib.contextmanager
def _cowrie_dir(root: int, rel: str, account, owners: set[int], *, create=False):
    """Open only known directory components on the same mount as this tree.
    If the older tree lacks an output directory, create it service-accessible."""
    with contextlib.ExitStack() as stack:
        fd = root
        mount = mount_id(fd)
        for part in Path(rel).parts:
            flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                # Set ownership on our own private, unpublished inode, never
                # a name that the service can replace between mkdir and open.
                with _transfer_hold(root, "dirs") as hold:
                    os.mkdir(part, 0o700, dir_fd=hold)
                    child = os.open(part, flags, dir_fd=hold)
                    stack.callback(os.close, child)
                    os.fchown(child, account.pw_uid, account.pw_gid)
                    os.fchmod(child, 0o770 if part in ("downloads", "tty") else 0o750)
                    os.fsync(child)
                    _rename_new(hold, part, fd, part)
                    os.fsync(fd)
            else:
                stack.callback(os.close, child)
            fd = child
            info = os.fstat(fd)
            if info.st_uid not in {0, os.geteuid(), *owners} or info.st_mode & 0o002 or mount_id(fd) != mount:
                raise SafetyError("unrecognized, publicly writable or mounted runtime directory")
        yield fd


def _flat_names(fd):
    with os.scandir(fd) as entries:
        names = [entry.name for entry in itertools.islice(entries, PermissionPlan.limit + 1)]
    if len(names) > PermissionPlan.limit:
        raise SafetyError("runtime directory inventory limit exceeded")
    return sorted(names)


def _regular_state(fd, name, owners):
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", name):
        raise SafetyError("unexpected capture filename")
    obj = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        info = os.fstat(obj)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid not in {0, os.geteuid(), *owners}
                or info.st_mode & 0o6002 or mount_id(obj) != mount_id(fd)):
            raise SafetyError("expected an owned, unaliased regular file on the capture mount")
        return info
    finally:
        os.close(obj)


@contextlib.contextmanager
def _transfer_hold(parent: int, label: str):
    # Move a source entry out of the service-writable namespace BEFORE the
    # final type/identity check. A raced link can never get published as data.
    # If a concurrent writer also claims its old name, the private hold in
    # the failed tree retains it under its original basename for recovery.
    name = f".shardlure-hold-{label}-{uuid.uuid4().hex}"
    os.mkdir(name, 0o700, dir_fd=parent)
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077 or mount_id(fd) != mount_id(parent):
            raise SafetyError("unsafe evidence hold")
        os.fsync(parent)
        try:
            yield fd
        finally:
            os.fsync(fd)
            if not os.listdir(fd) and same_object(info, os.stat(name, dir_fd=parent, follow_symlinks=False)):
                os.rmdir(name, dir_fd=parent)
            os.fsync(parent)
    finally:
        os.close(fd)


def _move_capture(src, dst, hold, name, owners, *, expected=None):
    before = _regular_state(src, name, owners)
    if expected is not None and not same_object(before, expected):
        raise SafetyError("carried file no longer has its original identity")
    _rename_new(src, name, hold, name)
    try:
        if not same_object(before, _regular_state(hold, name, owners)):
            raise SafetyError("capture changed before transfer")
        _rename_new(hold, name, dst, name)
    except BaseException:
        _rename_new(hold, name, src, name)  # no clobber; an occupied name leaves the hold intact
        raise
    return before


def carry_cowrie_state(old: Path, new: Path, user: str, moved: list, *,
                       identities: tuple[os.stat_result, os.stat_result]) -> None:
    """Transfer captures by inode, recording partial progress. Leave original
    keys, UUID and userdb in the old tree; a failed start cannot replace them."""
    account = pwd.getpwnam(user)
    owners = _cowrie_data_owners(new.parent, account)
    with _cowrie_roots(old, new, owners, identities) as (old_fd, new_fd):
        for rel in COWRIE_STATE_DIRS:
            with contextlib.ExitStack() as stack:
                dst = stack.enter_context(_cowrie_dir(new_fd, rel, account, owners, create=True))
                if set(_flat_names(dst)) - {".gitignore"}:
                    raise SafetyError("fresh Cowrie output directory unexpectedly contains evidence")
                try:
                    src = stack.enter_context(_cowrie_dir(old_fd, rel, account, owners))
                except FileNotFoundError:
                    continue
                hold = stack.enter_context(_transfer_hold(new_fd, Path(rel).name))
                for name in _flat_names(src):
                    if name == ".gitignore":
                        continue
                    info = _move_capture(src, dst, hold, name, owners)
                    moved.append((rel, name, info))
                os.fsync(dst)
                os.fsync(src)

        for rel, patterns in COWRIE_STATE_FILES:
            with contextlib.ExitStack() as stack:
                try:
                    src = stack.enter_context(_cowrie_dir(old_fd, rel, account, owners))
                except FileNotFoundError:
                    continue
                dst = stack.enter_context(_cowrie_dir(new_fd, rel, account, owners, create=True))
                hold = stack.enter_context(_transfer_hold(new_fd, "identity"))
                for name in _flat_names(src):
                    if not any(fnmatch.fnmatchcase(name, p) for p in patterns):
                        continue
                    if not stat.S_ISREG(os.stat(name, dir_fd=src, follow_symlinks=False).st_mode):
                        continue  # never materialize a link as a key or userdb
                    _regular_state(src, name, owners)
                    raw = _read_regular_at(src, name, 4 << 20, owners)
                    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=hold)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(raw)
                        stream.flush()
                        os.fsync(stream.fileno())
                    # Only these explicit identities replace fresh generated
                    # defaults. No capture ever goes through this replace path.
                    os.replace(name, name, src_dir_fd=hold, dst_dir_fd=dst)
                os.fsync(dst)


def return_cowrie_state(old: Path, new: Path, user: str, moved: list, *,
                        identities: tuple[os.stat_result, os.stat_result], started=False) -> dict:
    """With the writer stopped, move each file ONCE at its current basename.
    A rotated carried log and the new active log are two distinct inodes. Do
    not relabel one, copy it or replay a directory into the database."""
    account = pwd.getpwnam(user)
    owners = _cowrie_data_owners(new.parent, account)
    review = {"count": 0, "entries": []}

    def retain(rel, name, reason, original=None):
        review["count"] += 1
        if len(review["entries"]) < 64:
            note = {"directory": rel, "name": name, "reason": reason}
            if original is not None:
                note.update(device=original.st_dev, inode=original.st_ino)
            review["entries"].append(note)

    with _cowrie_roots(old, new, owners, identities) as (old_fd, new_fd):
        for rel in COWRIE_STATE_DIRS:
            original = {name: info for parent, name, info in moved if parent == rel}
            if not started and not original:
                continue
            seen = set()
            try:
                with (_cowrie_dir(new_fd, rel, account, owners) as src,
                      _cowrie_dir(old_fd, rel, account, owners, create=True) as dst,
                      _transfer_hold(new_fd, Path(rel).name) as hold):
                    names = _flat_names(src) if started else sorted(original)
                    for name in names:
                        if name == ".gitignore":
                            continue
                        try:
                            info = _move_capture(src, dst, hold, name, owners,
                                                 expected=None if started else original[name])
                            seen.add((info.st_dev, info.st_ino))
                        except (OSError, ValueError) as exc:
                            retain(rel, name, exc.strerror if isinstance(exc, OSError) else str(exc))
                    os.fsync(dst)
                    os.fsync(src)
            except (OSError, ValueError) as exc:
                retain(rel, None, exc.strerror if isinstance(exc, OSError) else str(exc))
            for name, info in original.items():
                if (info.st_dev, info.st_ino) not in seen:
                    retain(rel, name, "original inode was not returned; compare the retained tree and backup", info)
    moved.clear()
    return review


def ensure_authbind(port: int, user: str) -> None:
    if port >= 1024:
        return
    if not 1 <= port <= 65535:
        raise SafetyError("invalid authbind port")
    account = pwd.getpwnam(user)
    root = Path("/etc/authbind/byport")
    with directory(root) as parent:
        try:
            fd = os.open(str(port), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o500, dir_fd=parent)
        except FileExistsError:
            info = os.stat(str(port), dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != account.pw_uid or stat.S_IMODE(info.st_mode) != 0o500:
                raise SafetyError("existing authbind rule is not compatible; preserving it")
            return
        try:
            os.fchown(fd, account.pw_uid, account.pw_gid)
            os.fchmod(fd, 0o500)
            os.fsync(fd)
            os.fsync(parent)
        finally:
            os.close(fd)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("preflight", "begin", "seal", "unseal", "prepare", "verify-units", "cowrie-permissions", "authbind", "publish", "config", "finish", "remember-account"))
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--systemd-dir", type=Path, default=Path("/etc/systemd/system"))
    parser.add_argument("--bin-dir", type=Path, default=Path("/usr/local/bin"))
    parser.add_argument("--cowrie", choices=("0", "1"), default="1")
    parser.add_argument("--cowrie-user", default="cowrie")
    parser.add_argument("--path", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--mode", type=lambda x: int(x, 8), default=0o600)
    parser.add_argument("--name")
    parser.add_argument("--created", action="store_true")
    parser.add_argument("--owner-pid", type=int)
    parser.add_argument("--port", type=int)
    args = parser.parse_args(argv)
    user = args.cowrie_user if args.cowrie == "1" else None
    state = InstallationState(args.data_dir, args.systemd_dir)
    if args.operation == "preflight":
        preflight(args.data_dir, args.systemd_dir, args.bin_dir, user)
    elif args.operation == "begin":
        accounts = validate_accounts(args.data_dir, user)
        with PermissionPlan(args.data_dir, {a.pw_uid for a in accounts.values()}) as plan:
            state.begin()
            for name in ("evidence", "captures", "payloads", "artifacts", "logs"):
                plan.ensure_directory(name)
        print(str(args.data_dir))
    elif args.operation == "prepare":
        prepare_accounts(args.data_dir, args.systemd_dir, user)
    elif args.operation == "verify-units":
        verify_unit_accounts(user, systemd_dir=args.systemd_dir)
    elif args.operation == "seal":
        state.seal(args.owner_pid)
    elif args.operation == "unseal":
        state.unseal(args.owner_pid)
    elif args.operation == "cowrie-permissions":
        if not user:
            raise SafetyError("Cowrie account required")
        prepare_cowrie_tree(args.data_dir, user)
    elif args.operation == "authbind":
        if not user or args.port is None:
            raise SafetyError("Cowrie account and port required")
        ensure_authbind(args.port, user)
    elif args.operation == "publish":
        allowed = {args.bin_dir / "shardlure", args.systemd_dir / "shardlure-live.service"}
        allowed.update(args.systemd_dir / unit for unit in SHARE_UNITS)
        if user:
            allowed.add(args.systemd_dir / "cowrie.service")
        if args.path not in allowed or args.source is None or args.mode not in (0o600, 0o755):
            raise SafetyError("unsupported administrative publication")
        state.publish(args.path, read_regular(args.source, 128 << 20), args.mode)
    elif args.operation == "config":
        target = args.data_dir / "shardlure.yaml"
        if target.exists() or target.is_symlink():
            accounts = validate_accounts(args.data_dir, user)
            with PermissionPlan(args.data_dir, {a.pw_uid for a in accounts.values()}) as plan:
                plan.collect("shardlure.yaml", "config")
            print("existing configuration preserved")
        else:
            if args.source is None:
                raise SafetyError("configuration source required")
            atomic_create(target, read_regular(args.source, 4 << 20))
    elif args.operation == "finish":
        state.finish()
    elif args.operation == "remember-account":
        if args.name not in ("shardlure", user):
            raise SafetyError("unexpected service account")
        state.remember_account(pwd.getpwnam(args.name), args.created)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"installer safety: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
