"""Native SSH listeners for an existing Cowrie. No SSH daemon or firewall edits."""
from __future__ import annotations

import configparser
import os
import re
from pathlib import Path
from typing import NamedTuple

if __package__:
    from . import installer_safety as safe
else:
    import installer_safety as safe


ENDPOINTS = "COWRIE_SSH_LISTEN_ENDPOINTS"
MAX_EXTRA = 8
_ENDPOINT = re.compile(r"tcp:([1-9][0-9]{0,4}):interface=(0\.0\.0\.0|127\.0\.0\.1)")


class Listeners(NamedTuple):
    host: str
    ports: tuple[int, ...]  # primary first, then sorted extras

    def describe(self) -> str:
        return ", ".join(f"{self.host}:{p}" for p in self.ports)

    def with_extras(self, value: str, admin: int, dashboard: int) -> Listeners:
        parts = value.split(",")
        if len(parts) > MAX_EXTRA or not all(re.fullmatch(r"[1-9][0-9]{0,4}", p) for p in parts):
            raise ValueError(f"specify 1–{MAX_EXTRA} comma-separated extra SSH ports")
        extras = sorted(map(int, parts))
        if not 1024 <= extras[0] <= extras[-1] <= 65535:
            raise ValueError("extra SSH listeners require unprivileged ports (1024–65535)")
        if len(set(extras)) != len(extras) or {self.ports[0], admin, dashboard}.intersection(extras):
            raise ValueError("duplicate, primary, admin SSH and dashboard ports cannot be extra listeners")
        return Listeners(self.host, (self.ports[0], *extras))

    def dropin(self) -> bytes:
        endpoints = " ".join(f"tcp:{p}:interface={self.host}" for p in self.ports)
        return (f'# Managed by ShardLure cowrie-ports v1\n[Service]\n'
                f'Environment="{ENDPOINTS}={endpoints}"\n').encode("ascii")


def primary(text: str, port: int) -> Listeners:
    # Only extend the single native endpoint the installers create. In particular,
    # replacing a loopback or PROXY listener with a public direct bind is unsafe.
    cfg = configparser.ConfigParser(interpolation=None)
    try:
        cfg.read_string(text)
        match = _ENDPOINT.fullmatch(cfg.get("ssh", "listen_endpoints", fallback=""))
        enabled = cfg.getboolean("ssh", "enabled", fallback=True)
        telnet = cfg.getboolean("telnet", "enabled", fallback=False)
    except (configparser.Error, ValueError):
        raise ValueError("cannot parse Cowrie listener configuration") from None
    if not enabled or telnet or not match or int(match[1]) != port:
        raise ValueError("expected a single standard SSH endpoint matching ssh.honeypot_port")
    return Listeners(match[2], (port,))


def path(systemd: Path) -> Path:
    return systemd / safe.COWRIE_PORTS_DROPIN


def read(systemd: Path) -> Listeners | None:
    """Only recognize our exact, root-controlled format, never arbitrary unit text."""
    target = path(systemd)
    # Do not impose new ownership requirements on unrelated operator drop-ins
    # during a single-port upgrade. Actual reads and writes still check every
    # ancestor, including the service.d directory.
    try:
        info = target.lstat()
    except FileNotFoundError:
        return None
    raw = safe.read_regular(target, 1024)
    fields = _ENDPOINT.findall(raw.decode("ascii"))
    if info.st_uid == os.geteuid() and not info.st_mode & 0o022 and 2 <= len(fields) <= MAX_EXTRA + 1:
        ports = tuple(int(p) for p, _ in fields)
        listeners = Listeners(fields[0][1], ports)
        if (ports[0] <= 65535 and 1024 <= ports[1] <= ports[-1] <= 65535
                and ports[1:] == tuple(sorted(set(ports[1:]))) and ports[0] not in ports[1:]
                and listeners.dropin() == raw):
            return listeners
    raise ValueError(f"unrecognized or customized {target}; preserving it")


def publish(systemd: Path, previous: Listeners | None, desired: Listeners | None) -> None:
    target = path(systemd)
    with safe.directory(target.parent, create=desired is not None, mode=0o755) as parent:
        before = os.stat(target.name, dir_fd=parent, follow_symlinks=False) if previous else None
        if read(systemd) != previous:
            raise ValueError("listener settings changed during operation; preserving them")
        if desired:
            safe.atomic_create(target, desired.dropin(), replace=before)
        elif before:
            safe.verify_directory(target.parent, parent)
            if not safe.same_object(before, os.stat(target.name, dir_fd=parent, follow_symlinks=False)):
                raise ValueError("listener settings were replaced; preserving them")
            os.unlink(target.name, dir_fd=parent)
            os.fsync(parent)


def sockets(runner, pid: int) -> tuple[set[tuple[str, int]], set[int]]:
    """Read the local kernel socket table. Never create a synthetic honeypot session."""
    result = runner(["ss", "-H", "-ltnp"], capture_output=True, text=True, timeout=5)
    result.check_returncode()
    owned, busy = set(), set()
    for line in result.stdout.splitlines():
        fields = line.split(None, 5)
        if len(fields) < 5:
            raise ValueError("cannot parse ss listening sockets")
        address, _, port = fields[3].rpartition(":")
        owners = re.findall(r"\bpid=(\d+),", fields[5]) if len(fields) == 6 else []
        if str(pid) in owners:
            owned.add((address, int(port)))
        if not owners or any(owner != str(pid) for owner in owners):
            busy.add(int(port))
    return owned, busy


def matches(expected: Listeners, owned: set[tuple[str, int]]) -> bool:
    return owned == {(expected.host, p) for p in expected.ports}
