from __future__ import annotations

import configparser
import contextlib
import datetime
import io
import json
import os
import pwd
import re
import grp
import hashlib
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts import shardlure


EXPECTED_PIN = "484021d30e339b248421a1d68073534256a218c6"


def tailscale_fixture(root: Path) -> tuple[Path, dict[str, str]]:
    # Quotes, shell variables and systemd specifiers must remain literal.
    directory = root / "custom bin \"quoted\" $HOME %n and apostrophe's \\ path"
    directory.mkdir()
    executable = directory / "tailscale"
    executable.write_text(
        '#!/bin/sh\n'
        'printf \'%s\\n\' "$*" >> "$TAILSCALE_CALLS"\n'
        '[ "$*" = "ip -4" ] || exit 99\n'
        'case "$TAILSCALE_STATE" in\n'
        '  empty) exit 0 ;;\n'
        '  error) printf \'100.64.0.10\\n\'; exit 1 ;;\n'
        '  delayed) [ "$(wc -l < "$TAILSCALE_CALLS")" -ge 3 ] || exit 1 ;;\n'
        'esac\n'
        'printf \'100.64.0.10\\n\'\n'
    )
    executable.chmod(0o755)
    runtime_bin = root / "runtime-bin"
    runtime_bin.mkdir()
    sleep = runtime_bin / "sleep"
    sleep.write_text("#!/bin/sh\nexit 0\n")
    sleep.chmod(0o755)
    env = dict(os.environ, PATH=f"{runtime_bin}:/usr/bin:/bin",
               TAILSCALE_CALLS=str(root / "tailscale-calls"), TAILSCALE_STATE="ready",
               TAILSCALE_EXECUTABLE=str(executable))
    return executable, env


def service_command(unit: str, directive: str) -> list[str]:
    lines = [line.partition("=")[2] for line in unit.splitlines()
             if line.startswith(f"{directive}=")]
    if len(lines) != 1:
        raise AssertionError(f"expected one {directive} command, got {lines}")
    # These commands use systemd's quoted-word subset shared with shlex, then
    # literal dollar/specifier escapes. No host service is started in the test.
    return [arg.replace("%%", "%").replace("$$", "$") for arg in shlex.split(lines[0])]


def service_values(unit: str, directive: str) -> list[str]:
    return [word.replace("%%", "%") for line in unit.splitlines()
            if line.startswith(directive + "=") for word in shlex.split(line.partition("=")[2])]


def run_service_prestart(unit: str, env: dict[str, str]) -> subprocess.CompletedProcess:
    args = service_command(unit, "ExecStartPre")
    if env["TAILSCALE_EXECUTABLE"] not in args:
        raise AssertionError("readiness command does not use the resolved Tailscale executable")
    return subprocess.run(args, env=env, capture_output=True, text=True, timeout=5)


def daemon_fixture(root: Path) -> Path:
    executable = root / "shardlure"
    executable.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    executable.chmod(0o755)
    return executable


def installation_fixture(root: Path, systemd: Path | None = None):
    data = root / "provenance-data"
    data.mkdir(mode=0o700)
    state = shardlure.installer_safety.InstallationState(data, systemd or root)
    state.begin()
    return state


def check_service_unit(test: unittest.TestCase, root: Path, text: str) -> None:
    if shutil.which("systemd-analyze"):
        unit = root / "readiness-test.service"
        unit.write_text(text)
        checked = subprocess.run(["systemd-analyze", "verify", str(unit)],
                                 capture_output=True, text=True)
        test.assertEqual(checked.returncode, 0, checked.stderr)


def read_cowrie_pin(path: Path) -> str:
    fn = getattr(shardlure, "read_cowrie_pin", None)
    if fn is None:
        raise AssertionError("scripts.shardlure.read_cowrie_pin is not implemented")
    return fn(path)


def ensure_cowrie_checkout(target: Path, pin: str, repository: str) -> None:
    fn = getattr(shardlure, "ensure_cowrie_checkout", None)
    if fn is None:
        raise AssertionError("scripts.shardlure.ensure_cowrie_checkout is not implemented")
    fn(target, pin, repository)


class CowriePinTests(unittest.TestCase):
    def test_read_cowrie_pin_accepts_one_lowercase_full_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cowrie.commit"
            path.write_text(EXPECTED_PIN + "\n", encoding="utf-8")
            self.assertEqual(read_cowrie_pin(path), EXPECTED_PIN)

    def test_repository_pin_is_the_tested_cowrie_commit(self) -> None:
        # The persona patches are anchored on exact upstream text, so the
        # shipped pin must be the commit the patch set was validated against
        # (v3.1.12). check-cowrie-patches.sh asserts the same value.
        self.assertEqual(read_cowrie_pin(shardlure.COWRIE_PIN_FILE), EXPECTED_PIN)

    def test_read_cowrie_pin_rejects_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.commit"
            with self.assertRaises(FileNotFoundError):
                read_cowrie_pin(path)

    def test_read_cowrie_pin_rejects_nonimmutable_values(self) -> None:
        invalid = {
            "branch": "main\n",
            "tag": "v3.0.8\n",
            "short hash": EXPECTED_PIN[:12] + "\n",
            "uppercase hash": EXPECTED_PIN.upper() + "\n",
            "nonhex hash": EXPECTED_PIN[:-1] + "g\n",
            "extra line": EXPECTED_PIN + "\nmain\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cowrie.commit"
            for name, content in invalid.items():
                with self.subTest(name=name):
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "invalid Cowrie pin"):
                        read_cowrie_pin(path)


class CowrieCheckoutTests(unittest.TestCase):
    def _git(self, repository: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(repository), *args],
            check=check,
            capture_output=True,
            text=True,
        )

    def _source_repository(self, base: Path) -> tuple[Path, str, str]:
        source = base / "source"
        source.mkdir()
        subprocess.run(["git", "init", "-q", str(source)], check=True)
        self._git(source, "config", "user.email", "tests@example.invalid")
        self._git(source, "config", "user.name", "ShardLure Tests")

        tracked = source / "tracked.txt"
        tracked.write_text("first\n", encoding="utf-8")
        self._git(source, "add", "tracked.txt")
        self._git(source, "commit", "-q", "-m", "first")
        first = self._git(source, "rev-parse", "HEAD").stdout.strip()

        tracked.write_text("second\n", encoding="utf-8")
        self._git(source, "commit", "-q", "-am", "second")
        second = self._git(source, "rev-parse", "HEAD").stdout.strip()
        return source, first, second

    def test_new_checkout_fetches_only_requested_detached_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source, pin, _ = self._source_repository(base)
            target = base / "cowrie"

            ensure_cowrie_checkout(target, pin, source.resolve().as_uri())

            self.assertEqual(self._git(target, "rev-parse", "HEAD").stdout.strip(), pin)
            self.assertNotEqual(
                self._git(target, "symbolic-ref", "-q", "HEAD", check=False).returncode,
                0,
                "Cowrie checkout must be detached",
            )
            self.assertEqual((target / "tracked.txt").read_text(encoding="utf-8"), "first\n")

    def test_matching_existing_checkout_preserves_dirty_patch_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source, pin, _ = self._source_repository(base)
            target = base / "cowrie"
            ensure_cowrie_checkout(target, pin, source.resolve().as_uri())
            (target / "tracked.txt").write_text("locally patched\n", encoding="utf-8")

            ensure_cowrie_checkout(target, pin, source.resolve().as_uri())

            self.assertEqual((target / "tracked.txt").read_text(encoding="utf-8"), "locally patched\n")
            self.assertEqual(self._git(target, "rev-parse", "HEAD").stdout.strip(), pin)

    def test_existing_checkout_validation_scopes_safe_directory_to_resolved_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "nested").mkdir()
            resolved_target = base / "cowrie"
            (resolved_target / ".git").mkdir(parents=True)
            target = base / "nested" / ".." / "cowrie"
            fake_run = mock.Mock(
                return_value=subprocess.CompletedProcess(
                    args=[], returncode=0, stdout=EXPECTED_PIN + "\n"
                )
            )

            with mock.patch.object(shardlure, "run", fake_run):
                ensure_cowrie_checkout(target, EXPECTED_PIN, "https://example.invalid/cowrie.git")

            fake_run.assert_called_once_with(
                [
                    "git",
                    "-c",
                    f"safe.directory={resolved_target.resolve()}",
                    "-C",
                    str(target),
                    "rev-parse",
                    "HEAD",
                ],
                capture_output=True,
                text=True,
            )
            command = fake_run.call_args.args[0]
            self.assertNotIn("--global", command)
            self.assertNotIn("safe.directory=*", command)

    def test_mismatched_existing_checkout_fails_without_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source, expected, actual = self._source_repository(base)
            target = base / "cowrie"
            subprocess.run(["git", "clone", "-q", source.resolve().as_uri(), str(target)], check=True)
            stderr = io.StringIO()

            with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                ensure_cowrie_checkout(target, expected, source.resolve().as_uri())

            self.assertEqual(self._git(target, "rev-parse", "HEAD").stdout.strip(), actual)
            self.assertIn("refusing to pull or reset", stderr.getvalue())

    def test_existing_non_git_target_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source, pin, _ = self._source_repository(base)
            target = base / "cowrie"
            target.mkdir()
            sentinel = target / "keep-me"
            sentinel.write_text("operator data\n", encoding="utf-8")
            stderr = io.StringIO()

            with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                ensure_cowrie_checkout(target, pin, source.resolve().as_uri())

            self.assertEqual(sentinel.read_text(encoding="utf-8"), "operator data\n")
            self.assertIn("not a Git checkout", stderr.getvalue())


class CowrieUpgradeTests(unittest.TestCase):
    """`cowrie-upgrade` is the only way to move a running host, or one
    installed before v2.8.0, to a new Cowrie pin: `run` refuses both."""

    BASE_CONFIG = "[ssh]\nlisten_endpoints = tcp:22:interface=127.0.0.1\n# hand-edited\n"
    OLD = "183a3b1bc361bb941e1d54874922399baac42af0"

    def _host(self, data: Path) -> Path:
        home = data / "cowrie"
        for rel, text in {".git/HEAD": "", "etc/cowrie.cfg": self.BASE_CONFIG, "etc/userdb.txt": "operator\n",
                          "var/log/cowrie/cowrie.json": "{}\n", "var/lib/cowrie/tty/t1": "tty",
                          "var/lib/cowrie/ssh_host_ed25519_key": "old key"}.items():
            (home / rel).parent.mkdir(parents=True, exist_ok=True)
            (home / rel).write_text(text)
        return home

    def _upgrade(self, data: Path, head: str, install, handoff=None, *, unit=None,
                 initial="active", failure=None, environment="", replacement=None) -> list:
        self.calls = []
        starts = 0
        reads = 0

        def fake_run(args, **kwargs):
            nonlocal starts, reads
            self.calls.append(args)
            rc, out = 0, ""
            if args[:2] == ["systemctl", "start"]:
                starts += 1
                if starts == 1 and replacement:
                    replacement()
                reads = 0
                rc = int(starts == 1 and failure == "start")
            elif args[:2] == ["systemctl", "show"]:
                if "--property=FragmentPath" in args:
                    out = (f"LoadState=loaded\nNeedDaemonReload=no\nActiveState={initial}\nFragmentPath={unit or ''}\n"
                           f"Environment={environment}\nMainPID={1234 if initial == 'active' else 0}\n"
                           f"User={pwd.getpwuid(os.getuid()).pw_name}\nWorkingDirectory={data / 'cowrie'}\n"
                           f"SubState={'running' if initial == 'active' else 'dead'}\n")
                else:
                    reads += 1
                    if starts == 1 and failure == "crash" and reads > 1:
                        out = "ActiveState=activating\nSubState=auto-restart\nMainPID=0\nNRestarts=0\n"
                    else:
                        out = "ActiveState=active\nSubState=running\nMainPID=1234\nNRestarts=0\n"
            elif args == ["ss", "-H", "-tnp", "state", "established"]:
                owner = 1234 if failure == "existing_session" else 91234
                out = f'0 0 127.0.0.1:22 127.0.0.1:53123 users:(("python",pid={owner},fd=9))\n'
            elif args[0] == "ss":
                pid = 4321 if starts == 1 and failure == "crash" else 1234
                bind = "0.0.0.0" if starts == 0 and failure == "config_runtime_drift" else "127.0.0.1"
                out = f'LISTEN 0 50 {bind}:22 0.0.0.0:* users:(("python",pid={pid},fd=8))\n'
                if failure == "missing_extra":
                    if starts == 1 and reads > 1:
                        raise AssertionError("partial listener failure should already have timed out")
                    owner = 4321 if starts == 1 else 1234
                    out += f'LISTEN 0 50 127.0.0.1:8022 0.0.0.0:* users:(("python",pid={owner},fd=9))\n'
            return subprocess.CompletedProcess(args, rc, out, "")

        with (mock.patch.object(shardlure, "DATA_DIR", data),
              mock.patch.object(shardlure, "COWRIE_HOME", data / "cowrie"),
              mock.patch.object(shardlure, "COWRIE_PATCH_DIGESTS", data.parent / "expected.json", create=True),
              mock.patch.object(shardlure, "SYSTEMD_DIR", unit.parent if unit else data.parent / "units"),
              mock.patch.object(shardlure, "PERSONA_REGEN_LIB", data.parent / "persona"),
              mock.patch.object(shardlure.shutil, "which", return_value="/usr/bin/ss"),
              mock.patch.object(shardlure, "COWRIE_USER", pwd.getpwuid(os.getuid()).pw_name),
              mock.patch.object(shardlure, "need_root"),
              mock.patch.object(shardlure, "require_cowrie_python"),
              mock.patch.object(shardlure, "validate_existing_accounts"),
              mock.patch.object(shardlure, "read_cowrie_pin", return_value=EXPECTED_PIN),
              mock.patch.object(shardlure, "cowrie_checkout_head", return_value=head),
              mock.patch.object(shardlure, "load_ports_from_config", return_value=(22, 2222, 8080)),
              mock.patch.object(shardlure, "install_cowrie", side_effect=install) as installed,
              mock.patch.object(shardlure.installer_safety, "prepare_cowrie_tree", side_effect=handoff),
              mock.patch.object(shardlure, "run", side_effect=fake_run),
              contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO())):
            try:
                shardlure.cmd_cowrie_upgrade()
            finally:
                self.installed = installed.call_args_list
        return self.calls

    @staticmethod
    def _fresh_tree(home: Path) -> None:
        for rel, text in {".git/HEAD": "", "etc/userdb.txt": "persona\n", "var/log/cowrie/.gitignore": "",
                          "var/lib/cowrie/ssh_host_ed25519_key": "fresh key"}.items():
            (home / rel).parent.mkdir(parents=True, exist_ok=True)
            (home / rel).write_text(text)

    def test_moves_cowrie_and_carries_its_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            home = self._host(data)
            inode = (home / "var/log/cowrie/cowrie.json").stat().st_ino

            def install(port, **kwargs):
                self._fresh_tree(home)
                template = Path(__file__).resolve().parents[1] / "install/persona/cowrie-stealth.cfg"
                (home / "etc/cowrie.cfg").write_text(shardlure.patch_cowrie_cfg(template.read_text(), port, **kwargs))

            calls = self._upgrade(data, self.OLD, install)
            cfg = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
            cfg.read(home / "etc/cowrie.cfg")
            self.assertEqual(cfg["ssh"]["listen_endpoints"], "tcp:22:interface=127.0.0.1")
            self.assertEqual(cfg.getint("honeypot", "download_idle_timeout"), 60)
            self.assertEqual(cfg.getfloat("honeypot", "session_cpu_limit"), 10)
            self.assertEqual(cfg.getint("honeypot", "interactive_timeout"), 300)
            self.assertFalse(cfg.getboolean("output_otx", "enabled"))
            self.assertFalse(cfg.getboolean("output_malwarebazaar", "enabled"))
            aside = data / f"cowrie.{self.OLD[:12]}"
            self.assertEqual([c[1] for c in calls if c[0] == "systemctl"], ["show", "stop", "start", "show"])
            self.assertEqual(self.installed, [mock.call(22, interface="127.0.0.1")])
            # Ingest keeps its place: the same file, not a copy.
            self.assertEqual((home / "var/log/cowrie/cowrie.json").stat().st_ino, inode)
            self.assertEqual((home / "var/lib/cowrie/tty/t1").read_text(), "tty")
            self.assertEqual((home / "etc/userdb.txt").read_text(), "operator\n")
            self.assertEqual((home / "var/lib/cowrie/ssh_host_ed25519_key").read_text(), "old key")
            # The old tree is kept, with what was not carried.
            self.assertEqual((aside / "etc/cowrie.cfg").read_text(), self.BASE_CONFIG)

    def test_live_upgrade_refuses_to_interrupt_existing_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            home = self._host(data)
            with self.assertRaises(SystemExit):
                self._upgrade(data, self.OLD, lambda port, **kwargs: self._fresh_tree(home),
                              failure="existing_session")
            self.assertNotIn(["systemctl", "stop", "cowrie.service"], self.calls)
            self.assertEqual(self.installed, [])
            self.assertEqual((home / "etc/cowrie.cfg").read_text(), self.BASE_CONFIG)

    def test_unsupported_listener_configuration_aborts_before_stopping(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            home = self._host(data)
            cfg = home / "etc/cowrie.cfg"
            cfg.write_text(self.BASE_CONFIG.replace("127.0.0.1", "192.0.2.8"))
            original = cfg.read_bytes()
            with self.assertRaises(SystemExit):
                self._upgrade(data, self.OLD, lambda port, **kwargs: None)
            self.assertEqual(self.installed, [])
            self.assertEqual(cfg.read_bytes(), original)
            self.assertNotIn(["systemctl", "stop", "cowrie.service"], self.calls)

    def test_upgrade_refuses_config_runtime_listener_drift_before_stopping(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            home = self._host(data)
            with self.assertRaises(SystemExit):
                self._upgrade(data, self.OLD, lambda port, **kwargs: None,
                              failure="config_runtime_drift")
            self.assertEqual(self.installed, [])
            self.assertEqual((home / "etc/cowrie.cfg").read_text(), self.BASE_CONFIG)
            self.assertNotIn(["systemctl", "stop", "cowrie.service"], self.calls)

    def test_upgrade_refuses_unmanaged_listener_override_before_stopping(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            self._host(data)
            with self.assertRaises(SystemExit):
                self._upgrade(data, self.OLD, lambda port, **kwargs: None,
                              environment="COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=127.0.0.1")
            self.assertEqual(self.installed, [])
            self.assertNotIn(["systemctl", "stop", "cowrie.service"], self.calls)

    def test_failed_move_puts_the_old_cowrie_back(self) -> None:
        def install_fails(home: Path):
            def install(port, **kwargs):
                self._fresh_tree(home)
                shardlure.die("pip install failed")
            return install, None

        def handoff_fails(home: Path):
            def handoff(data, user):
                raise shardlure.installer_safety.SafetyError("symlink or special file in service data")
            return (lambda port, **kwargs: self._fresh_tree(home)), handoff

        for name, failure in (("install", install_fails), ("handoff", handoff_fails)):
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                data = Path(tmp) / "data"
                home = self._host(data)
                inode = (home / "var/log/cowrie/cowrie.json").stat().st_ino
                install, handoff = failure(home)
                with self.assertRaises(SystemExit):
                    self._upgrade(data, self.OLD, install, handoff)
                self.assertEqual((home / "var/log/cowrie/cowrie.json").stat().st_ino, inode)
                self.assertEqual((home / "var/lib/cowrie/ssh_host_ed25519_key").read_text(), "old key")
                self.assertEqual((home / "etc/cowrie.cfg").read_text(), self.BASE_CONFIG)
                self.assertFalse((data / f"cowrie.{self.OLD[:12]}").exists())
                failed = list(data.glob(f"cowrie.failed-{EXPECTED_PIN[:12]}-*"))
                self.assertEqual(len(failed), 1)
                self.assertTrue((failed[0] / "var/log/cowrie/.gitignore").exists())

    def test_failed_start_or_crash_rolls_back_and_restarts_original(self):
        for failure in ("start", "crash"):
            with self.subTest(failure), tempfile.TemporaryDirectory() as tmp:
                data = Path(tmp) / "data"
                home = self._host(data)
                log = home / "var/log/cowrie/cowrie.json"
                inode = log.stat().st_ino
                with self.assertRaises(SystemExit):
                    self._upgrade(data, self.OLD, lambda port, **kwargs: self._fresh_tree(home), failure=failure)
                actions = [c[1] for c in self.calls if c[0] == "systemctl" and c[1] != "show"]
                self.assertEqual(actions, ["stop", "start", "stop", "start"])
                self.assertEqual((home / "etc/cowrie.cfg").read_text(), self.BASE_CONFIG)
                self.assertEqual(log.stat().st_ino, inode)

    def test_upgrade_rolls_back_when_another_pid_owns_the_extra_listener(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data, units = root / "data", root / "units"
            home = self._host(data)
            ports = shardlure.cowrie_ports
            original = ports.Listeners("127.0.0.1", (22, 8022))
            ports.publish(units, None, original)
            with (mock.patch.object(time, "monotonic", side_effect=[0, 1, 21, 30, 31]),
                  mock.patch.object(time, "sleep"), self.assertRaises(SystemExit)):
                self._upgrade(data, self.OLD, lambda port, **kwargs: self._fresh_tree(home), failure="missing_extra")
            self.assertEqual((home / "etc/cowrie.cfg").read_text(), self.BASE_CONFIG)
            self.assertEqual(ports.read(units), original)
            self.assertEqual(sum(c[:2] == ["systemctl", "start"] for c in self.calls), 2)

    def test_failed_start_restores_the_old_startup_helpers(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            data = parent / "data"
            home = self._host(data)
            persona = parent / "persona"
            persona.mkdir(mode=0o700)
            (persona / "shardlure.py").write_bytes(b"old helper")
            (persona / "operator.py").write_bytes(b"keep")

            def install(port, **kwargs):
                self._fresh_tree(home)
                (persona / "shardlure.py").write_bytes(b"new helper")
                (persona / "installer_safety.py").write_bytes(b"added helper")

            with self.assertRaises(SystemExit):
                self._upgrade(data, self.OLD, install, failure="start")
            self.assertEqual({p.name: p.read_bytes() for p in persona.iterdir()},
                             {"shardlure.py": b"old helper", "operator.py": b"keep"})

    def _legacy_host(self, base, variant, *, managed=True):
        data = base / 'data "quoted" $VALUE %n'
        data.mkdir(mode=0o700)
        units = base / "units"
        units.mkdir(mode=0o700)
        unit = units / "cowrie.service"
        state = shardlure.installer_safety.InstallationState(data, units)
        state.begin()
        home = self._host(data)
        py, launcher = (("venv/bin/python", "venv/bin/cowrie") if variant == "modern"
                        else ("venv/bin/python3", "bin/cowrie"))
        start = (f"ExecStart=/usr/bin/authbind --deep {shardlure.systemd_exec_arg(str(home / py))} "
                 f"{shardlure.systemd_exec_arg(str(home / launcher))} start -n --umask=0027\n")
        env = "Environment=AUTHBIND_ENABLED=yes\n" if variant == "modern" else ""
        original = ("[Service]\nUser=cowrie\nEnvironment=TZ=UTC\n" + env + start + "Restart=always\n").encode()
        if managed:
            state.publish(unit, original, 0o600)
        else:
            unit.write_bytes(original)
        dropin = units / "cowrie.service.d" / "local.conf"
        dropin.parent.mkdir()
        dropin.write_text("[Service]\nRestartSec=8s\n")
        return data, home, state, unit, original, dropin

    def test_failed_legacy_service_is_migrated_and_started(self):
        for variant in ("modern", "fallback"):
            with self.subTest(variant), tempfile.TemporaryDirectory() as tmp:
                data, home, state, unit, _, dropin = self._legacy_host(Path(tmp), variant)
                self._upgrade(data, self.OLD, lambda port, **kwargs: self._fresh_tree(home), unit=unit, initial="failed")
                text = unit.read_text()
                self.assertIn(f'ExecStart=/usr/bin/authbind --deep '
                              f'{shardlure.systemd_exec_arg(str(home / "venv/bin/python"))} '
                              f'{shardlure.systemd_exec_arg(str(home / "venv/bin/twistd"))} '
                              '--umask 0027 --nodaemon --pidfile= -l - cowrie\n', text)
                self.assertIn(f'Environment={shardlure.systemd_environment("PYTHONPATH", str(home / "src"))}\n', text)
                self.assertNotIn("AUTHBIND_ENABLED", text)
                self.assertTrue(text.endswith("Restart=always\n"))
                self.assertEqual(dropin.read_text(), "[Service]\nRestartSec=8s\n")
                state.check_resources([unit])
                self.assertEqual([c[1] for c in self.calls if c[0] == "systemctl" and c[1] != "show"],
                                 ["stop", "daemon-reload", "reset-failed", "start"])

    def test_failed_legacy_cutover_restores_owned_unit_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            data, home, state, unit, original, _ = self._legacy_host(Path(tmp), "modern")
            with self.assertRaises(SystemExit):
                self._upgrade(data, self.OLD, lambda port, **kwargs: self._fresh_tree(home), unit=unit,
                              initial="failed", failure="start")
            self.assertEqual(unit.read_bytes(), original)
            state.check_resources([unit])
            self.assertEqual((home / "etc/cowrie.cfg").read_text(), self.BASE_CONFIG)
            self.assertEqual([c[1] for c in self.calls if c[0] == "systemctl" and c[1] != "show"],
                             ["stop", "daemon-reload", "reset-failed", "start", "stop", "daemon-reload"])

    def test_unverified_legacy_unit_is_left_unchanged_before_stopping(self):
        with tempfile.TemporaryDirectory() as tmp:
            data, home, _, unit, original, _ = self._legacy_host(Path(tmp), "modern", managed=False)
            with self.assertRaises(SystemExit):
                self._upgrade(data, self.OLD, lambda port, **kwargs: self.fail("touched an unverified install"), unit=unit)
            self.assertEqual(unit.read_bytes(), original)
            self.assertEqual((home / "etc/cowrie.cfg").read_text(), self.BASE_CONFIG)
            self.assertEqual([c[1] for c in self.calls], ["show"])

    def _same_pin_fixture(self, root):
        data = root / "data"
        home = self._host(data)
        (home / "venv/bin").mkdir(parents=True)
        (home / "venv/bin/python").symlink_to(sys.executable)
        (home / "venv/bin/twistd").write_text("inert launcher fixture")
        (home / "venv/bin/twistd").chmod(0o750)
        (home / "src/cowrie").mkdir(parents=True)
        (home / "src/cowrie/_version.py").write_text("# generated fixture")
        files = {}
        for rel in ("src/cowrie/first.py", "src/cowrie/second.py"):
            (home / rel).write_bytes(b"# patched fixture")
            files[rel] = hashlib.sha256(b"# patched fixture").hexdigest()
        (root / "expected.json").write_text(json.dumps({"pin": EXPECTED_PIN, "files": files}))
        return data, home

    def test_cowrie_at_the_pin_is_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            data, home = self._same_pin_fixture(Path(tmp))
            before = {p: p.lstat() for p in home.rglob("*")}
            calls = self._upgrade(data, EXPECTED_PIN, lambda *a, **kw: self.fail("installed over the pin"))
            self.assertEqual(calls, [])  # no service or runtime process
            self.assertEqual(sorted(p.name for p in data.iterdir()), ["cowrie"])
            self.assertEqual(before.keys(), set(home.rglob("*")))
            for path, info in before.items():
                self.assertEqual((info.st_ino, info.st_mtime_ns), (path.lstat().st_ino, path.lstat().st_mtime_ns))

    def test_same_pin_rejects_incomplete_runtime_or_patch_set_without_changes(self):
        for case in ("pristine", "partial", "missing-runtime", "manifest-pin", "linked-target"):
            with self.subTest(case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                data, home = self._same_pin_fixture(root)
                first, second = (home / "src/cowrie" / name for name in ("first.py", "second.py"))
                if case == "pristine":
                    first.write_bytes(b"pristine")
                    second.write_bytes(b"pristine")
                elif case == "partial":
                    second.write_bytes(b"pristine")
                elif case == "missing-runtime":
                    (home / "venv/bin/twistd").unlink()
                elif case == "linked-target":
                    second.unlink()
                    second.symlink_to(first)
                else:
                    manifest = root / "expected.json"
                    manifest.write_text(manifest.read_text().replace(EXPECTED_PIN, self.OLD))
                before = {p: p.lstat() for p in home.rglob("*")}
                with self.assertRaises(SystemExit):
                    self._upgrade(data, EXPECTED_PIN, lambda *a, **kw: self.fail("changed the install"))
                self.assertEqual(self.calls, [])
                self.assertEqual(before.keys(), set(home.rglob("*")))
                for path, info in before.items():
                    self.assertEqual((path.lstat().st_ino, path.lstat().st_mtime_ns), (info.st_ino, info.st_mtime_ns))

    def test_rollback_keeps_rotated_log_and_new_download_and_tty_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            home = self._host(data)
            active = home / "var/log/cowrie/cowrie.json"
            rotated = active.with_name("cowrie.json.2026-12-18")
            download = home / "var/lib/cowrie/downloads" / ("a" * 64)
            tty = home / "var/lib/cowrie/tty/new-session"
            original = active.stat().st_ino
            created = {}
            def writes():
                active.rename(rotated)
                for path, text in ((active, "new log"), (download, "inert download"), (tty, "inert tty")):
                    path.parent.mkdir(exist_ok=True)
                    path.write_text(text)
                    created[path] = path.stat().st_ino

            with self.assertRaises(SystemExit):
                self._upgrade(data, self.OLD, lambda *a, **kw: self._fresh_tree(home),
                              failure="start", replacement=writes)
            self.assertEqual([c[1] for c in self.calls if c[0] == "systemctl" and c[1] != "show"],
                             ["stop", "start", "stop", "start"])
            self.assertEqual(rotated.stat().st_ino, original)
            self.assertEqual(rotated.read_text(), "{}\n")
            for path, inode in created.items():
                self.assertEqual(path.stat().st_ino, inode)
                self.assertEqual(path.stat().st_nlink, 1)
            self.assertEqual((home / "etc/cowrie.cfg").read_text(), self.BASE_CONFIG)
            failed, = data.glob("cowrie.failed-*")
            self.assertFalse(any((failed / p.relative_to(home)).exists() for p in (*created, rotated)))

    def test_rollback_records_collisions_and_unexpected_entries_but_restores_sensor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            home = self._host(data)
            aside = data / f"cowrie.{self.OLD[:12]}"
            rel = Path("var/lib/cowrie/tty")
            outside = root / "unrelated"
            outside.write_bytes(b"untouched")
            def writes():
                (aside / rel / "collision").write_bytes(b"keep original")
                (home / rel / "collision").write_bytes(b"keep failed")
                (home / rel / "ok").write_bytes(b"also return")
                (home / rel / "linked").symlink_to(outside)
                os.link(outside, home / rel / "aliased")
                os.mkfifo(home / rel / "special")
                (home / "etc/userdb.txt").write_text("replacement-only identity")

            with self.assertRaises(SystemExit):
                self._upgrade(data, self.OLD, lambda *a, **kw: self._fresh_tree(home),
                              failure="start", replacement=writes)
            self.assertEqual([c[1] for c in self.calls if c[0] == "systemctl" and c[1] != "show"],
                             ["stop", "start", "stop", "start"])
            failed, = data.glob("cowrie.failed-*")
            self.assertEqual((home / rel / "collision").read_bytes(), b"keep original")
            self.assertEqual((failed / rel / "collision").read_bytes(), b"keep failed")
            self.assertEqual((home / rel / "ok").read_bytes(), b"also return")
            self.assertFalse((home / rel / "linked").is_symlink())
            self.assertTrue((failed / rel / "linked").is_symlink())
            for name in ("aliased", "special"):
                self.assertFalse((home / rel / name).exists())
                self.assertTrue((failed / rel / name).exists())
            self.assertEqual((home / "etc/userdb.txt").read_text(), "operator\n")
            self.assertEqual(outside.read_bytes(), b"untouched")
            receipt, = root.glob("*.cowrie-recovery-*.json")
            self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
            rec = json.loads(receipt.read_bytes())
            self.assertEqual(rec["failed_tree"], str(failed))
            self.assertIn("do not", rec["instructions"].lower())
            self.assertIn("collision", str(rec["review"]))
            for name in ("linked", "aliased", "special"):
                self.assertIn(name, str(rec["review"]))
            # Reconciliation never copies or aliases an already returned file.
            again = shardlure.installer_safety.return_cowrie_state(
                home, failed, pwd.getpwuid(os.getuid()).pw_name, [],
                identities=(home.stat(), failed.stat()), started=True)
            self.assertEqual(again["count"], 4)
            self.assertFalse((failed / rel / "ok").exists())
            self.assertEqual((home / rel / "ok").stat().st_nlink, 1)

    def test_rollback_parks_unexpected_replacement_entry_without_following_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            home = self._host(data)
            original_inode = home.stat().st_ino
            misplaced = data / "misplaced-replacement"
            outside = root / "unrelated-directory"
            outside.mkdir()
            sentinel = outside / "sentinel"
            sentinel.write_bytes(b"unchanged")
            def unexpected_entry():
                home.rename(misplaced)
                home.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(SystemExit):
                self._upgrade(data, self.OLD, lambda *a, **kw: self._fresh_tree(home), failure="start",
                              replacement=unexpected_entry)
            self.assertFalse(home.is_symlink())
            self.assertEqual(home.stat().st_ino, original_inode)
            self.assertEqual((home / "etc/userdb.txt").read_text(), "operator\n")
            self.assertEqual(sentinel.read_bytes(), b"unchanged")
            self.assertEqual([c[1] for c in self.calls if c[0] == "systemctl" and c[1] != "show"],
                             ["stop", "start", "stop", "start"])
            receipt, = root.glob("*.cowrie-recovery-*.json")
            rec = json.loads(receipt.read_bytes())
            self.assertTrue(Path(rec["failed_tree"]).is_symlink())
            self.assertTrue(rec["review"]["count"])
            self.assertEqual(rec["replacement_identity"]["inode"], misplaced.stat().st_ino)

    def test_rollback_refuses_a_different_replacement_directory_after_parking(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            home = self._host(data)
            original = home.stat().st_ino
            retained = data / "reviewed-replacement"
            rel = Path("var/lib/cowrie/tty")
            park = shardlure.installer_safety.park_cowrie_replacement

            def replace_parked_name(src, dst, *args):
                result = park(src, dst, *args)
                dst.rename(retained)
                (dst / rel).mkdir(parents=True)
                (dst / rel / "unrelated").write_bytes(b"leave untouched")
                return result

            with (mock.patch.object(shardlure.installer_safety, "park_cowrie_replacement",
                                    side_effect=replace_parked_name),
                  self.assertRaises(SystemExit)):
                def write_capture():
                    (home / rel / "new").write_bytes(b"retained capture")
                self._upgrade(data, self.OLD, lambda *a, **kw: self._fresh_tree(home),
                              failure="start", replacement=write_capture)
            self.assertEqual(home.stat().st_ino, original)
            self.assertEqual((home / "etc/userdb.txt").read_text(), "operator\n")
            self.assertEqual([c[1] for c in self.calls if c[0] == "systemctl" and c[1] != "show"],
                             ["stop", "start", "stop", "start"])
            receipt, = root.glob("*.cowrie-recovery-*.json")
            record = json.loads(receipt.read_bytes())
            failed = Path(record["failed_tree"])
            self.assertFalse((home / rel / "unrelated").exists())
            self.assertEqual((failed / rel / "unrelated").read_bytes(), b"leave untouched")
            self.assertEqual((retained / rel / "new").read_bytes(), b"retained capture")
            self.assertTrue(record["review"]["count"])
            self.assertEqual(record["replacement_identity"]["inode"], retained.stat().st_ino)

    def test_rollback_holds_and_output_scans_stay_with_open_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            home = self._host(data)
            rel = Path("var/lib/cowrie/tty")
            retained = data / "relocated-replacement"
            move = shardlure.installer_safety._move_capture
            park = shardlure.installer_safety.park_cowrie_replacement
            parked = None

            def record_park(src, dst, *args):
                nonlocal parked
                result = park(src, dst, *args)
                parked = dst
                return result

            def between_outputs(src, dst, hold, name, owners, **kwargs):
                info = move(src, dst, hold, name, owners, **kwargs)
                if parked is not None and name == "cowrie.json":
                    parked.rename(retained)
                    (parked / rel).mkdir(parents=True)
                    (parked / rel / "unrelated").write_bytes(b"not evidence")
                return info

            def write_capture():
                (home / rel / "new").write_bytes(b"actual evidence")

            with (mock.patch.object(shardlure.installer_safety, "park_cowrie_replacement", side_effect=record_park),
                  mock.patch.object(shardlure.installer_safety, "_move_capture", side_effect=between_outputs),
                  self.assertRaises(SystemExit)):
                self._upgrade(data, self.OLD, lambda *a, **kw: self._fresh_tree(home),
                              failure="start", replacement=write_capture)
            self.assertFalse((home / rel / "unrelated").exists())
            self.assertEqual((parked / rel / "unrelated").read_bytes(), b"not evidence")
            self.assertEqual((home / rel / "new").read_bytes(), b"actual evidence")
            self.assertEqual([c[1] for c in self.calls if c[0] == "systemctl" and c[1] != "show"],
                             ["stop", "start", "stop", "start"])
            receipt, = root.glob("*.cowrie-recovery-*.json")
            self.assertTrue(json.loads(receipt.read_bytes())["review"]["count"])

    def test_error_reported_after_tree_rename_restores_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            home = self._host(data)
            original_inode = home.stat().st_ino
            relocate = shardlure.installer_safety.relocate_cowrie_tree
            def relocate_then_error(src, dst, *args, **kwargs):
                relocate(src, dst, *args, **kwargs)
                if src == home:
                    raise OSError("fixture: post-rename sync failed")
            with (mock.patch.object(shardlure.installer_safety, "relocate_cowrie_tree", side_effect=relocate_then_error),
                  self.assertRaises(SystemExit)):
                self._upgrade(data, self.OLD, lambda *a, **kw: self.fail("install should not run"))
            self.assertTrue(home.is_dir())
            self.assertEqual(home.stat().st_ino, original_inode)
            self.assertEqual((home / "etc/cowrie.cfg").read_text(), self.BASE_CONFIG)

    def test_recovery_instructions_survive_final_receipt_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            home = self._host(data)
            original = shardlure.installer_safety.atomic_create
            def no_space_on_update(path, raw, *args, **kwargs):
                if ".cowrie-recovery-" in path.name and kwargs.get("replace") is not None:
                    raise OSError("fixture: cannot finalize record")
                return original(path, raw, *args, **kwargs)
            with (mock.patch.object(shardlure.installer_safety, "atomic_create", side_effect=no_space_on_update),
                  self.assertRaises(SystemExit)):
                self._upgrade(data, self.OLD, lambda *a, **kw: self._fresh_tree(home), failure="start")
            self.assertEqual((home / "etc/cowrie.cfg").read_text(), self.BASE_CONFIG)
            self.assertEqual([c[1] for c in self.calls if c[0] == "systemctl" and c[1] != "show"],
                             ["stop", "start", "stop", "start"])
            receipt, = root.glob("*.cowrie-recovery-*.json")
            record = json.loads(receipt.read_bytes())
            self.assertIn("outcome not yet recorded", record["status"])
            self.assertTrue(Path(record["failed_tree"]).is_dir())
            self.assertIn("do not", record["instructions"].lower())


class CowriePortTests(unittest.TestCase):
    """Operate on real staged files, with only systemd and the kernel socket table substituted."""

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        data = root / "data"
        self.home = data / "cowrie"
        self.units = root / "units"
        self.units.mkdir(mode=0o700)
        self.target = shardlure.cowrie_ports.path(self.units)
        self.target.parent.mkdir(mode=0o755)
        self.local = self.target.with_name("local.conf")
        self.local.write_text("[Service]\nRestartSec=8\n")
        self.yaml = data / "shardlure.yaml"
        self.cfg = self.home / "etc/cowrie.cfg"
        self.cfg.parent.mkdir(parents=True)
        self.cfg.write_text("[ssh]\nlisten_endpoints = tcp:2223:interface=127.0.0.1\n")
        self.yaml.write_text("ssh:\n  admin_port: 2200\n  honeypot_port: 2223\ndashboard:\n  port: 8090\n")
        self.user = pwd.getpwuid(os.geteuid()).pw_name
        self.pid, self.active, self.fail_restart = 120, False, False
        self.address, self.ports = "127.0.0.1", [2223]
        self.env = ""
        self.unit_state = "active"
        self.need_reload = "no"
        self.enterContext(mock.patch.multiple(shardlure, DATA_DIR=data, SYSTEMD_DIR=self.units,
                                               CONFIG_FILE=self.yaml, COWRIE_HOME=self.home, COWRIE_USER=self.user))
        self.enterContext(mock.patch.object(shardlure, "need_root"))
        self.enterContext(mock.patch.object(shardlure, "run", side_effect=self.manager))
        self.stdout = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.stderr = self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def manager(self, args, **kwargs):
        rc, out = 0, ""
        if args[:2] == ["systemctl", "show"]:
            out = (f"LoadState=loaded\nNeedDaemonReload={self.need_reload}\nMainPID={self.pid}\nNRestarts=0\n"
                   f"FragmentPath={self.units}/cowrie.service\nWorkingDirectory={self.home}\nUser={self.user}\n"
                   f"ActiveState={self.unit_state}\nSubState={'running' if self.pid else 'dead'}\nEnvironment={self.env}\n")
        elif args == ["systemctl", "daemon-reload"]:
            self.need_reload = "no"
            self.env = service_values(self.target.read_text(), "Environment")[0] if self.target.exists() else ""
        elif args == ["systemctl", "restart", "cowrie.service"]:
            self.pid += 1
            if self.fail_restart:
                self.fail_restart, rc = False, 1
            elif self.env:
                specs = self.env.split("=", 1)[1].split()
                self.ports = [int(spec.split(":")[1]) for spec in specs]
                self.address = specs[0].partition("interface=")[2]
            else:
                self.ports = [2223]
        elif args == ["ss", "-H", "-ltnp"]:
            for p in self.ports:
                out += f'LISTEN 0 50 {self.address}:{p} 0.0.0.0:* users:(("python",pid={self.pid},fd=8))\n'
            out += 'LISTEN 0 5 [::]:3001 [::]:* users:(("other",pid=901,fd=5))\n'
        elif args == ["ss", "-H", "-tnp", "state", "established"]:
            if self.active:
                out = f'0 0 127.0.0.1:2223 127.0.0.1:53238 users:(("python",pid={self.pid},fd=9))\n'
        else:
            raise AssertionError(args)
        return subprocess.CompletedProcess(args, rc, out, "")

    def test_preview_apply_repeat_replace_and_reset_preserve_existing_install(self):
        before = {p: p.read_bytes() for p in (self.cfg, self.yaml, self.local)}
        cmd = shardlure.cmd_cowrie_ports
        cmd([])
        cmd(["--extra-ssh", "8022,2022"])
        self.assertIn("127.0.0.1:8022", self.stdout.getvalue())
        self.assertFalse(self.target.exists())
        self.assertEqual(self.pid, 120)
        cmd(["--extra-ssh", "8022,2022", "--apply"])
        self.assertEqual(self.ports, [2223, 2022, 8022])
        self.assertEqual(self.address, "127.0.0.1")
        self.assertEqual(self.env, "COWRIE_SSH_LISTEN_ENDPOINTS=tcp:2223:interface=127.0.0.1 "
                                   "tcp:2022:interface=127.0.0.1 tcp:8022:interface=127.0.0.1")
        cmd(["--extra-ssh", "2022,8022", "--apply"])
        self.assertEqual(self.pid, 121)
        cmd(["--extra-ssh", "1024,65535", "--apply"])
        self.assertEqual(self.ports, [2223, 1024, 65535])
        cmd(["--reset", "--apply"])
        self.assertEqual(self.ports, [2223])
        self.assertFalse(self.target.exists())
        self.assertEqual({p: p.read_bytes() for p in before}, before)

    def test_invalid_reserved_and_busy_ports_never_restart(self):
        for value in ("", "-1", "0", "23", "1023", "65536", "2022,", "2022,2022", "2022;8022",
                      "2001,2002,2003,2004,2005,2006,2007,2008,2009", "2200", "2223", "8090", "3001"):
            with self.subTest(value), self.assertRaises(SystemExit):
                shardlure.cmd_cowrie_ports(["--apply", f"--extra-ssh={value}"])
        with self.assertRaises(SystemExit):
            shardlure.cmd_cowrie_ports(["--apply"])
        self.assertFalse(self.target.exists())
        self.assertEqual(self.pid, 120)

    def test_declines_drift_and_active_transfers(self):
        self.active = True
        cmd = ["--extra-ssh", "8022", "--apply"]
        with self.assertRaises(SystemExit):
            shardlure.cmd_cowrie_ports(cmd)
        self.assertIn("active TCP connections", self.stderr.getvalue())
        self.active = False
        self.address = "0.0.0.0"
        with self.assertRaises(SystemExit):
            shardlure.cmd_cowrie_ports(cmd)
        self.address = "127.0.0.1"
        self.env = "COWRIE_SSH_LISTEN_ENDPOINTS=tcp:2223:interface=127.0.0.1"
        with self.assertRaises(SystemExit):
            shardlure.cmd_cowrie_ports(cmd)
        self.env = ""
        self.cfg.write_text("[ssh]\nlisten_endpoints = haproxy:tcp:2223:interface=127.0.0.1\n")
        with self.assertRaises(SystemExit):
            shardlure.cmd_cowrie_ports(cmd)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.pid, 120)

    def test_no_guessing_admin_or_dashboard_ports(self):
        original = self.yaml.read_text()
        for text in (original.replace("admin_port: 2200", "admin_port: auto"),
                     original.replace("dashboard:", "something:"),
                     original + "  port: 8080\n", original.replace("8090", "2200")):
            self.yaml.write_text(text)
            with self.assertRaises(SystemExit):
                shardlure.cmd_cowrie_ports(["--extra-ssh", "8022", "--apply"])
        self.assertFalse(self.target.exists())
        self.assertEqual(self.pid, 120)

    def test_group_writable_dropin_directory_cannot_receive_root_configuration(self):
        self.target.parent.chmod(0o775)
        with self.assertRaises(SystemExit):
            shardlure.cmd_cowrie_ports(["--extra-ssh", "8022", "--apply"])
        self.assertIn("replaceable by an untrusted account", self.stderr.getvalue())
        self.assertFalse(self.target.exists())
        self.assertEqual(self.pid, 120)

    def test_unrecognized_dropin_or_link_preserved(self):
        self.target.symlink_to(self.local)
        with self.assertRaises(SystemExit):
            shardlure.cmd_cowrie_ports(["--extra-ssh", "8022", "--apply"])
        self.assertTrue(self.target.is_symlink())
        self.target.unlink()
        custom = self.local.read_bytes()
        self.target.write_bytes(custom)
        with self.assertRaises(SystemExit):
            shardlure.cmd_cowrie_ports(["--reset", "--apply"])
        self.assertEqual(self.target.read_bytes(), custom)
        self.assertEqual(self.pid, 120)

    def test_reset_removes_managed_dropin_while_failed_without_starting_service(self):
        listeners = shardlure.cowrie_ports.Listeners("127.0.0.1", (2223, 8022))
        shardlure.cowrie_ports.publish(self.units, None, listeners)
        self.need_reload, self.unit_state, self.pid = "yes", "failed", 0
        shardlure.cmd_cowrie_ports(["--reset", "--apply"])
        self.assertFalse(self.target.exists())
        self.assertEqual((self.unit_state, self.pid), ("failed", 0))
        self.assertEqual(self.cfg.read_text(), "[ssh]\nlisten_endpoints = tcp:2223:interface=127.0.0.1\n")
        self.assertEqual(self.local.read_text(), "[Service]\nRestartSec=8\n")

    def test_offline_reset_restores_managed_dropin_if_publication_reports_failure(self):
        listeners = shardlure.cowrie_ports.Listeners("127.0.0.1", (2223, 8022))
        publish = shardlure.cowrie_ports.publish
        publish(self.units, None, listeners)
        self.unit_state, self.pid = "inactive", 0

        def publish_then_report_error(systemd, previous, desired):
            publish(systemd, previous, desired)
            if desired is None:
                raise OSError("simulated disk sync failure")

        with (mock.patch.object(shardlure.cowrie_ports, "publish", side_effect=publish_then_report_error),
              self.assertRaises(SystemExit)):
            shardlure.cmd_cowrie_ports(["--reset", "--apply"])
        self.assertEqual(shardlure.cowrie_ports.read(self.units), listeners)
        self.assertEqual((self.unit_state, self.pid), ("inactive", 0))

    def test_restart_failure_reactivates_last_good_listener_set(self):
        cmd = shardlure.cmd_cowrie_ports
        self.fail_restart = True
        with self.assertRaises(SystemExit):
            cmd(["--extra-ssh", "2022", "--apply"])
        self.assertFalse(self.target.exists())
        self.assertEqual((self.ports, self.env, self.pid), ([2223], "", 122))
        cmd(["--extra-ssh", "2022", "--apply"])
        original = self.target.read_bytes()
        for change in (["--extra-ssh", "8022"], ["--reset"]):
            self.fail_restart = True
            with self.assertRaises(SystemExit):
                cmd(change + ["--apply"])
            self.assertEqual(self.target.read_bytes(), original)
            self.assertEqual(self.ports, [2223, 2022])
        self.assertEqual(self.stderr.getvalue().count("previous listeners restored and verified"), 3)

    def test_uninstall_removes_only_generated_listener_settings(self):
        shardlure.cmd_cowrie_ports(["--extra-ssh", "2022", "--apply"])
        with mock.patch.object(shardlure, "installation_state"):
            shardlure.remove_services()
        self.assertFalse(self.target.exists())
        self.assertEqual(self.local.read_text(), "[Service]\nRestartSec=8\n")


class PatchDeploymentTests(unittest.TestCase):
    def test_deploy_patches_invokes_atomic_orchestrator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            orchestrator = root / "install/persona/apply-patches.py"
            orchestrator.parent.mkdir(parents=True)
            orchestrator.write_text("# test orchestrator\n", encoding="utf-8")
            cowrie = root / "cowrie"
            fake_run = mock.Mock(
                return_value=subprocess.CompletedProcess(args=[], returncode=0)
            )

            with (
                mock.patch.object(shardlure, "ROOT", root),
                mock.patch.object(shardlure, "COWRIE_HOME", cowrie),
                mock.patch.object(shardlure, "run", fake_run),
            ):
                shardlure.deploy_patches()

            fake_run.assert_called_once_with(
                [sys.executable, str(orchestrator), str(cowrie)]
            )

    def test_deploy_patches_fails_hard_when_orchestrator_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            orchestrator = root / "install/persona/apply-patches.py"
            orchestrator.parent.mkdir(parents=True)
            orchestrator.write_text("# test orchestrator\n", encoding="utf-8")
            fake_run = mock.Mock(
                return_value=subprocess.CompletedProcess(args=[], returncode=1)
            )
            stderr = io.StringIO()

            with (
                mock.patch.object(shardlure, "ROOT", root),
                mock.patch.object(shardlure, "COWRIE_HOME", root / "cowrie"),
                mock.patch.object(shardlure, "run", fake_run),
                contextlib.redirect_stderr(stderr),
                self.assertRaises(SystemExit),
            ):
                shardlure.deploy_patches()

            self.assertIn("preflight/apply failed", stderr.getvalue())


class ServiceSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        # SSH changes are validated for the operator's real source address;
        # fixtures declare it instead of relying on a guessed loopback.
        operator = mock.patch.dict(os.environ, {"SSH_CONNECTION": "192.0.2.10 50000 192.0.2.1 2200"})
        operator.start()
        self.addCleanup(operator.stop)
        self.old_umask = os.umask(0o077)
        # These renderer/publication tests do not talk to the host manager.
        # Effective-account policy is tested against real/fake manager results
        # separately, and against real service accounts in the Ubuntu guest.
        policy = mock.patch.object(shardlure.installer_safety, "verify_unit_accounts")
        self.unit_policy = policy.start()
        self.addCleanup(policy.stop)

    def tearDown(self) -> None:
        os.umask(self.old_umask)

    def test_public_key_install_refuses_authorized_keys_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            ssh = home / ".ssh"
            ssh.mkdir(parents=True)
            victim = root / "unrelated"
            victim.write_text("operator data\n")
            victim.chmod(0o644)
            (ssh / "authorized_keys").symlink_to(victim)
            account = pwd.struct_passwd(("root", "x", os.getuid(), os.getgid(), "", str(home), "/bin/sh"))
            real_path = Path
            with (mock.patch.dict(os.environ, SUDO_USER="root"),
                  mock.patch("pwd.getpwnam", return_value=account),
                  mock.patch.object(shardlure, "Path", side_effect=lambda p: home if str(p)=="/root" else real_path(p)),
                  mock.patch.object(shardlure, "run", return_value=subprocess.CompletedProcess([],0))):
                try:
                    shardlure._install_pubkey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureOnlyInertKey fixture")
                except (OSError, ValueError, SystemExit):
                    pass
            self.assertEqual(victim.read_text(), "operator data\n")
            self.assertEqual(victim.stat().st_mode & 0o777, 0o644)

    def test_uninstall_disarms_the_share_timer_before_anything_else(self):
        """A leftover enabled timer would keep firing at a deleted data dir."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            units_dir = root / "units"
            units_dir.mkdir()
            for name in ("shardlure-live.service", "cowrie.service", *shardlure.installer_safety.SHARE_UNITS):
                (units_dir / name).write_text("inert unit")
            events = []

            class State:
                def check_resources(self, paths):
                    events.append(("check", None))

                def remove(self, path):
                    events.append(("remove", path.name))

            def fake_run(args, **kwargs):
                events.append(("run", tuple(args)))
                return subprocess.CompletedProcess(args, 0, "", "")

            with (mock.patch.object(shardlure, "SYSTEMD_DIR", units_dir),
                  mock.patch.object(shardlure, "installation_state", return_value=State()),
                  mock.patch.object(shardlure, "run", side_effect=fake_run)):
                shardlure.remove_services()

            runs = [value for kind, value in events if kind == "run"]
            disarm = [i for i, args in enumerate(runs)
                      if "disable" in args and "--now" in args and "shardlure-share.timer" in args]
            self.assertEqual(len(disarm), 1, runs)
            first_stop = next(i for i, args in enumerate(runs) if "stop" in args)
            self.assertLess(disarm[0], first_stop, "the timer must be disarmed before services stop")

            removed = {value for kind, value in events if kind == "remove"}
            for name in shardlure.installer_safety.SHARE_UNITS:
                self.assertIn(name, removed)

    def test_invalid_generated_units_are_not_published_or_started(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data, units = root / "data", root / "units"
            data.mkdir()
            units.mkdir()
            shardlure.installer_safety.InstallationState(data, units).begin()
            def command(args, **kwargs):
                return subprocess.CompletedProcess(args, 1 if args[0] == "systemd-analyze" else 0, "", "")
            with (mock.patch.object(shardlure, "DATA_DIR", data),
                  mock.patch.object(shardlure, "CONFIG_FILE", data / "shardlure.yaml"),
                  mock.patch.object(shardlure, "COWRIE_HOME", data / "cowrie"),
                  mock.patch.object(shardlure, "COWRIE_LOG", data / "cowrie/var/log/cowrie/cowrie.json"),
                  mock.patch.object(shardlure, "SYSTEMD_DIR", units),
                  mock.patch.object(shardlure, "BIN_DIR", root),
                  mock.patch.object(shardlure, "_tailscale_iface", return_value=""),
                  mock.patch.object(shardlure, "run", side_effect=command) as run):
                with self.assertRaises(subprocess.CalledProcessError):
                    shardlure.install_services(2222, 8080)
            self.assertFalse((units / "cowrie.service").exists())
            self.assertFalse((units / "shardlure-live.service").exists())
            self.assertFalse(any(c.args[0][0] == "systemctl" for c in run.call_args_list))

    def test_permission_updates_do_not_follow_a_replaced_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            evidence = data / "evidence"
            evidence.mkdir(parents=True)
            sample = evidence / "sample"
            sample.write_text("inert captured bytes")
            sample.chmod(0o640)
            victim = root / "unrelated"
            victim.write_text("must remain unchanged")
            victim.chmod(0o644)
            chmod = Path.chmod
            def replace_then_chmod(path, mode, **kwargs):
                if path == sample and not sample.is_symlink():
                    sample.rename(root / "original-sample")
                    sample.symlink_to(victim)
                return chmod(path, mode, **kwargs)
            def account(name):
                return pwd.struct_passwd((name, "x", os.getuid(), os.getgid(), "", str(data), "/bin/false"))
            with (mock.patch.object(shardlure, "DATA_DIR", data),
                  mock.patch.object(shardlure, "CONFIG_FILE", data / "shardlure.yaml"),
                  mock.patch.object(shardlure, "COWRIE_HOME", data / "cowrie"),
                  mock.patch.object(shardlure, "validate_existing_accounts"),
                  mock.patch("pwd.getpwnam", side_effect=account),
                  mock.patch.object(shardlure.installer_safety, "validate_accounts", side_effect=lambda *a: {n: account(n) for n in ("shardlure", "cowrie")}),
                  mock.patch.object(shardlure, "run", return_value=subprocess.CompletedProcess([], 0)),
                  mock.patch.object(Path, "chmod", replace_then_chmod)):
                try:
                    shardlure.prepare_service_account()
                except (OSError, ValueError, SystemExit):
                    pass  # A detected replacement must refuse, never follow it.
            self.assertEqual(victim.stat().st_mode & 0o777, 0o644,
                             "pathname chmod followed a replacement into unrelated data")
            self.assertEqual(victim.read_text(), "must remain unchanged")
            if not sample.is_symlink():
                self.assertEqual(sample.stat().st_mode & 0o777, 0o600, "fixture never reached the permission update")

    def test_config_quotes_literal_paths_and_preserves_existing_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / 'data # literal: "quoted" \\ path'
            cfg = data / "shardlure.yaml"
            with (mock.patch.object(shardlure, "DATA_DIR", data),
                  mock.patch.object(shardlure, "CONFIG_FILE", cfg),
                  mock.patch.object(shardlure, "COWRIE_HOME", data / "cowrie"),
                  mock.patch.object(shardlure, "COWRIE_LOG", data / "cowrie/var/log/cowrie/cowrie.json")):
                shardlure.write_config(["192.0.2.10"], 2222, 22, 8080)
                raw = cfg.read_text().splitlines()[0].partition(": ")[2]
                self.assertTrue(raw.startswith('"'), "literal path was emitted as unsafe YAML plain text")
                self.assertEqual(json.loads(raw), str(data))
                original = cfg.read_bytes() + b"# operator customization\n"
                cfg.write_bytes(original)
                shardlure.write_config(["192.0.2.10"], 2222, 22, 8080)
                self.assertEqual(cfg.read_bytes(), original, "setup overwrote operator configuration")

    def test_marker_fsync_failure_does_not_publish_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            with (mock.patch.object(shardlure, "DATA_DIR", data),
                  mock.patch.object(shardlure, "SYSTEMD_DIR", root),
                  mock.patch.object(shardlure.os, "fsync", side_effect=OSError("injected sync failure"))):
                with self.assertRaises(OSError):
                    shardlure.record_installation()
            self.assertFalse((root / ".shardlure-installation.json").exists(),
                             "failed persistence published an ownership marker")

    def test_duplicate_uid_is_not_adopted_as_service_account(self) -> None:
        account = pwd.struct_passwd(("shardlure", "x", 42345, 42345, "", str(shardlure.DATA_DIR), "/usr/sbin/nologin"))
        alias = pwd.struct_passwd(("unrelated", "x", 42345, 42345, "", "/srv/unrelated", "/bin/sh"))
        def lookup(name):
            if name == "shardlure":
                return account
            raise KeyError(name)
        with (mock.patch("pwd.getpwnam", side_effect=lookup),
              mock.patch("pwd.getpwall", return_value=[account, alias]),
              mock.patch("grp.getgrgid", return_value=grp.struct_group(("shardlure", "x", 42345, []))),
              mock.patch.object(shardlure, "run") as run):
            with self.assertRaises(SystemExit):
                shardlure.validate_existing_accounts()
            run.assert_not_called()

    def test_unproven_nonpurging_uninstall_preserves_foreign_resources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "shardlure"
            binary.write_bytes(b"unrelated installed binary")
            with (mock.patch.object(shardlure, "DATA_DIR", root / "legacy-data"),
                  mock.patch.object(shardlure, "SYSTEMD_DIR", root),
                  mock.patch.object(shardlure, "BIN_DIR", root),
                  mock.patch.object(shardlure, "need_root"),
                  mock.patch.object(shardlure, "load_ports_from_config", return_value=(2222, 2200, 8080)),
                  mock.patch.object(shardlure, "restore_sshd") as restore,
                  mock.patch.object(shardlure, "remove_services") as remove,
                  mock.patch.object(shardlure, "remove_firewall_rules"),
                  mock.patch.object(sys, "argv", ["shardlure", "uninstall"])):
                with self.assertRaises(SystemExit):
                    shardlure.cmd_uninstall()
                restore.assert_not_called()
                remove.assert_not_called()
            self.assertEqual(binary.read_bytes(), b"unrelated installed binary")

    def test_purge_provenance_tracks_directory_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            units = root / "units"
            units.mkdir()
            with (mock.patch.object(shardlure, "DATA_DIR", data),
                  mock.patch.object(shardlure, "SYSTEMD_DIR", units)):
                shardlure.record_installation()
                shardlure.validate_purge_target()
                data.rename(root / "original-data")
                data.mkdir()
                with self.assertRaises(SystemExit):
                    shardlure.validate_purge_target()
                self.assertTrue((root / "original-data").is_dir())

    def test_unproven_purge_stops_before_ssh_or_service_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with (mock.patch.object(shardlure, "DATA_DIR", root / "legacy-data"),
                  mock.patch.object(shardlure, "SYSTEMD_DIR", root),
                  mock.patch.object(shardlure, "need_root"),
                  mock.patch.object(shardlure, "load_ports_from_config", return_value=(2222,2200,8080)),
                  mock.patch.object(shardlure, "restore_sshd") as restore,
                  mock.patch.object(shardlure, "remove_services") as remove,
                  mock.patch.object(shardlure, "remove_firewall_rules"),
                  mock.patch.object(shardlure, "BIN_DIR", root),
                  mock.patch.object(sys, "argv", ["shardlure", "uninstall", "--purge"]),
                  mock.patch.object(shardlure, "run"),
                  mock.patch.object(shardlure.subprocess, "run", return_value=subprocess.CompletedProcess([],1))):
                with self.assertRaises(SystemExit):
                    shardlure.cmd_uninstall()
                restore.assert_not_called()
                remove.assert_not_called()

    def test_conflicting_service_account_is_rejected_before_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            account = pwd.struct_passwd(("shardlure", "x", 123, 123, "", "/unrelated/home", "/usr/sbin/nologin"))
            with (mock.patch.object(shardlure, "DATA_DIR", data),
                  mock.patch.object(shardlure, "CONFIG_FILE", data / "config.yaml"),
                  mock.patch.object(shardlure, "COWRIE_HOME", data / "cowrie"),
                  mock.patch("pwd.getpwnam", return_value=account),
                  mock.patch("grp.getgrgid", return_value=grp.struct_group(("shardlure", "x", 123, []))),
                  mock.patch.object(shardlure, "run", return_value=subprocess.CompletedProcess([], 0)) as run):
                with self.assertRaises(SystemExit):
                    shardlure.prepare_service_account()
                self.assertFalse(run.called, "account conflict reached host mutation commands")

    def test_all_service_paths_are_literal_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / 'data "quote" $VALUE %n apostrophe\'s \\ back'
            data.mkdir()
            cowrie = data / "cowrie"
            cowrie.mkdir()
            executable = daemon_fixture(data)
            state = installation_fixture(root)
            with (
                mock.patch.object(shardlure, "DATA_DIR", data),
                mock.patch.object(shardlure, "COWRIE_HOME", cowrie),
                mock.patch.object(shardlure, "COWRIE_LOG", cowrie / "cowrie.json"),
                mock.patch.object(shardlure, "CONFIG_FILE", data / "config.yaml"),
                mock.patch.object(shardlure, "BIN_DIR", data),
                mock.patch.object(shardlure, "SYSTEMD_DIR", root),
                mock.patch.object(shardlure, "installation_state", return_value=state),
                mock.patch.object(shardlure, "_tailscale_iface", return_value=""),
                mock.patch.object(shardlure, "run", return_value=subprocess.CompletedProcess([], 0)),
            ):
                shardlure.install_services(2222, 8080)
            unit = (root / "shardlure-live.service").read_text()
            args = service_command(unit, "ExecStart")
            result = subprocess.run(args, capture_output=True, text=True, check=True)
            self.assertEqual(args[0], str(executable))
            self.assertEqual(result.stdout.splitlines(), ["live", "127.0.0.1:8080", "--cowrie=" + str(cowrie / "cowrie.json")])
            assignments = [shlex.split(line.partition("=")[2])[0].replace("%%", "%")
                           for line in unit.splitlines() if line.startswith("Environment=")]
            self.assertIn("SHARDLURE_CONFIG=" + str(data / "config.yaml"), assignments)

    def test_generated_units_verify_with_literal_adversarial_paths(self) -> None:
        # Regression (disposable-guest CI run 36099193385): WorkingDirectory= is
        # not a quote-aware systemd setting, so the quoted encoding shared with
        # Exec/Environment made systemd read it as a relative path and refuse
        # the whole cowrie.service. The literal-path test above mocks `run`,
        # so only the real verifier catches this.
        if not shutil.which("systemd-analyze"):
            self.skipTest("systemd-analyze unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / 'data "quote" $VALUE %n apostrophe\'s \\ back'
            venv = data / "cowrie" / "venv" / "bin"
            venv.mkdir(parents=True)
            for name in ("python", "twistd"):
                (venv / name).write_text("#!/bin/sh\n")
                (venv / name).chmod(0o755)
            # Own daemon binary: the verifier checks the executable exists, and
            # the unit must not depend on this host's /usr/local/bin.
            bindir = root / "bin"
            bindir.mkdir()
            daemon_fixture(bindir)
            with (
                mock.patch.object(shardlure, "BIN_DIR", bindir),
                mock.patch.object(shardlure, "DATA_DIR", data),
                mock.patch.object(shardlure, "COWRIE_HOME", data / "cowrie"),
                mock.patch.object(shardlure, "COWRIE_LOG", data / "cowrie/var/log/cowrie/cowrie.json"),
                mock.patch.object(shardlure, "CONFIG_FILE", data / "shardlure.yaml"),
                mock.patch.object(shardlure, "_tailscale_iface", return_value=""),
            ):
                units = shardlure.render_services(2222, 8080)
            for name, text in units.items():
                with self.subTest(unit=name):
                    check_service_unit(self, root, text)
            workdir = [line.partition("=")[2] for line in units["cowrie.service"].splitlines()
                       if line.startswith("WorkingDirectory=")]
            self.assertEqual([w.replace("%%", "%") for w in workdir], [str(data / "cowrie")])

    def test_bait_tool_runs_through_venv_interpreter(self) -> None:
        # Regression (guest CI run 36099193385): pip's generated fsctl script
        # starts with a /bin/sh trampoline that quotes the interpreter path
        # without escaping `"`, `$` or `\`, so every call failed "not found"
        # on the adversarial path and bait silently never loaded.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / 'data "q" $VALUE %n a\'s \\ p' / "cowrie"
            (home / "venv/bin").mkdir(parents=True)
            (home / "src/cowrie/data").mkdir(parents=True)
            (home / "var/lib/cowrie").mkdir(parents=True)
            (home / "src/cowrie/data/fs.pickle").write_bytes(b"inert")
            (home / "venv/bin/fsctl").write_text("inert")
            calls = []
            with (mock.patch.object(shardlure, "COWRIE_HOME", home),
                  mock.patch.object(shardlure, "run", side_effect=lambda a, **k: calls.append(a) or subprocess.CompletedProcess(a, 0))):
                shardlure.plant_bait_files()
            self.assertTrue(calls)
            for args in calls:
                self.assertEqual(args[:2], [str(home / "venv/bin/python"), str(home / "venv/bin/fsctl")])

    def test_cowrie_cfg_paths_survive_extended_interpolation(self) -> None:
        # Cowrie (install/cowrie.commit) reads cowrie.cfg with
        # configparser.ExtendedInterpolation, where a bare `$` is a syntax
        # error: a data path containing one made every path lookup raise and
        # Cowrie could not start. Values must be written with `$` as `$$`.
        import configparser
        home = Path('/srv/data "q" $VALUE %n a\'s \\ p/cowrie')
        with mock.patch.object(shardlure, "COWRIE_HOME", home):
            text = shardlure.patch_cowrie_cfg("[honeypot]\nhostname = x\n", 2222)
        parser = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        parser.read_string(text)
        self.assertEqual(parser.get("honeypot", "log_path"), f"{home}/var/log/cowrie")
        self.assertEqual(parser.get("honeypot", "etc_path"), f"{home}/etc")
        self.assertEqual(parser.get("shell", "filesystem"), f"{home}/src/cowrie/data/fs.pickle")
        self.assertEqual(parser.get("output_jsonlog", "logfile"), f"{home}/var/log/cowrie/cowrie.json")

    def test_download_cap_is_under_honeypot(self):
        # Cowrie reads download_limit_size only from [honeypot]
        # (wget.py/curl.py/tftp.py/ssh/channel.py/filetransfer.py at the pin);
        # under [output_jsonlog] it was ignored and downloads were unbounded.
        template = Path(__file__).resolve().parent.parent / "install" / "persona" / "cowrie-stealth.cfg"
        parser = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        parser.read_string(template.read_text())
        self.assertEqual(parser.getint("honeypot", "download_limit_size"), 52428800)
        self.assertFalse(parser.has_option("output_jsonlog", "download_limit_size"))
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(shardlure, "COWRIE_HOME", Path(tmp)):
            text = shardlure.patch_cowrie_cfg("[honeypot]\nhostname = x\n", 2222)
        patched = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        patched.read_string(text)
        self.assertEqual(patched.getint("honeypot", "download_limit_size"), 52428800)

    def test_boot_offset_is_one_constant_everywhere(self):
        # The persona's 42d 3h17m uptime (Phase B Task 5). v3.1.1 picks a
        # random 1-90 day boot_offset per process unless [honeypot] sets one,
        # and every time source must agree with it: Cowrie's /proc/uptime,
        # uptime, w and last (boot_time()), the deploy-time files
        # gen-time-persona writes (motd "Uptime: 42 days"), and the anchor the
        # behavioural harness checks against.
        import importlib.util
        root = Path(__file__).resolve().parent.parent
        anchor = 42 * 86400 + 3 * 3600 + 17 * 60
        template = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        template.read_string((root / "install" / "persona" / "cowrie-stealth.cfg").read_text())
        self.assertEqual(template.getint("honeypot", "boot_offset"), anchor)
        # A required key: a cfg without it still gets it (fresh install from
        # cowrie.cfg.dist, or a stealth template that lost the line).
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(shardlure, "COWRIE_HOME", Path(tmp)):
            text = shardlure.patch_cowrie_cfg("[honeypot]\nhostname = x\n", 2222)
        patched = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        patched.read_string(text)
        self.assertEqual(patched.getint("honeypot", "boot_offset"), anchor)
        # ...and an operator's own value is kept, not duplicated.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(shardlure, "COWRIE_HOME", Path(tmp)):
            text = shardlure.patch_cowrie_cfg("[honeypot]\nboot_offset = 864000\n", 2222)
        self.assertEqual(text.count("boot_offset"), 1)
        # gen-time-persona derives its anchor from the template, not a copy.
        spec = importlib.util.spec_from_file_location(
            "gen_time_persona_t5", root / "install" / "persona" / "gen-time-persona.py")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        self.assertEqual(int(gen.UPTIME.total_seconds()), anchor)
        source = (root / "install" / "persona" / "gen-time-persona.py").read_text()
        self.assertNotIn("timedelta(days=42", source)
        # The harness's anchor must agree too.
        hspec = importlib.util.spec_from_file_location(
            "cowrie_behaviour_test_t5", root / "scripts" / "cowrie-behaviour-test.py")
        harness = importlib.util.module_from_spec(hspec)
        sys.modules[hspec.name] = harness  # dataclasses resolve through sys.modules
        try:
            hspec.loader.exec_module(harness)
        finally:
            del sys.modules[hspec.name]
        self.assertEqual(harness.UPTIME_ANCHOR, anchor)
    def test_max_input_size_is_pinned_at_the_measured_16k_everywhere(self):
        # Phase B Task 8: [shell] max_input_size stays Cowrie's 16384, pinned
        # explicitly (the cfg comment records the arm measurement: a larger
        # cap stalls every session up to the 10 s parse timeout and then
        # answers a syntax error). The template, the patch_cowrie_cfg
        # injection and the managed config must agree, and
        # an operator's own value must be kept rather than duplicated.
        root = Path(__file__).resolve().parent.parent
        template = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        template.read_string((root / "install" / "persona" / "cowrie-stealth.cfg").read_text())
        self.assertEqual(template.getint("shell", "max_input_size"), 16384)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(shardlure, "COWRIE_HOME", Path(tmp)):
            text = shardlure.patch_cowrie_cfg("[honeypot]\nhostname = x\n", 2222)
            kept = shardlure.patch_cowrie_cfg("[shell]\nmax_input_size = 32768\n", 2222)
        patched = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        patched.read_string(text)
        self.assertEqual(patched.getint("shell", "max_input_size"), 16384)
        self.assertEqual(kept.count("max_input_size"), 1)
        self.assertIn("max_input_size = 32768", kept)
        # install.sh's managed cfg, the fourth writer, pins it too (an
        # install.sh-only box gets no persona merge).
        installer = (root / "scripts" / "install.sh").read_text()
        start = installer.index('cat > "$COWRIE_CFG" <<CFG\n') + len('cat > "$COWRIE_CFG" <<CFG\n')
        managed = installer[start:installer.index("\nCFG\n", start)]
        managed = (managed.replace("$CFG_MARKER", "# managed").replace("$HONEYPOT_PORT", "2222")
                   .replace("$COWRIE_CFG_HOME", "/x"))
        heredoc = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        heredoc.read_string(managed)
        self.assertEqual(heredoc.getint("shell", "max_input_size"), 16384)
        self.assertEqual(heredoc.getint("honeypot", "download_limit_size"), 52428800)

    def test_ttylog_bounds_and_bazaar_uploader_are_pinned_everywhere(self):
        # Cowrie v3.1.6 added [honeypot] ttylog_limit_size (default 10 MiB; a
        # session that fills it is disconnected) and ttylog_min_free (default
        # 0, off), and v3.1.4 an [output_malwarebazaar] uploader that would
        # share captures past bazaar.Vet. The supported cfg writers pin the same
        # values, and an operator's own value is kept rather than duplicated.
        root = Path(__file__).resolve().parent.parent

        def check(parser: configparser.ConfigParser, where: str) -> None:
            self.assertEqual(parser.getint("honeypot", "ttylog_limit_size"), 10485760, where)
            self.assertEqual(parser.getint("honeypot", "ttylog_min_free"), 2147483648, where)
            self.assertFalse(parser.getboolean("output_malwarebazaar", "enabled"), where)
            self.assertFalse(parser.getboolean("output_otx", "enabled"), where)
            self.assertEqual(parser.getint("honeypot", "download_idle_timeout"), 60, where)
            self.assertEqual(parser.getfloat("honeypot", "session_cpu_limit"), 10, where)
            self.assertEqual(parser.getint("honeypot", "interactive_timeout"), 300, where)

        def parse(text: str) -> configparser.ConfigParser:
            parser = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
            parser.read_string(text)
            return parser

        check(parse((root / "install" / "persona" / "cowrie-stealth.cfg").read_text()), "template")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(shardlure, "COWRIE_HOME", Path(tmp)):
            text = shardlure.patch_cowrie_cfg("[honeypot]\nhostname = x\n", 2222)
            kept = shardlure.patch_cowrie_cfg(
                "[honeypot]\nttylog_limit_size = 0\nsession_cpu_limit = 2.5\n"
                "download_idle_timeout = 15\ninteractive_timeout = 90\n", 2222)
        check(parse(text), "patch_cowrie_cfg")
        self.assertEqual(kept.count("ttylog_limit_size"), 1)
        self.assertIn("ttylog_limit_size = 0", kept)
        overrides = parse(kept)
        self.assertEqual(overrides.getfloat("honeypot", "session_cpu_limit"), 2.5)
        self.assertEqual(overrides.getint("honeypot", "download_idle_timeout"), 15)
        self.assertEqual(overrides.getint("honeypot", "interactive_timeout"), 90)
        installer = (root / "scripts" / "install.sh").read_text()
        start = installer.index('cat > "$COWRIE_CFG" <<CFG\n') + len('cat > "$COWRIE_CFG" <<CFG\n')
        managed = installer[start:installer.index("\nCFG\n", start)]
        managed = (managed.replace("$CFG_MARKER", "# managed").replace("$HONEYPOT_PORT", "2222")
                   .replace("$COWRIE_CFG_HOME", "/x"))
        check(parse(managed), "install.sh managed cfg")

    def test_operator_boot_offset_reaches_the_motd_and_short_ones_warn(self):
        # Review m-5: patch_cowrie_cfg keeps an operator's boot_offset, so
        # gen-time-persona must read the deployed cfg, not only the template.
        root = Path(__file__).resolve().parent.parent
        gen = root / "install" / "persona" / "gen-time-persona.py"
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / "etc").mkdir()
            (home / "honeyfs/etc").mkdir(parents=True)
            (home / "etc/cowrie.cfg").write_text("[honeypot]\nboot_offset = 864000\nlog_path = $$x\n")
            # A non-UTC host (arm is IST) must still get a UTC persona clock.
            env = dict(os.environ, TZ="Asia/Kolkata")
            subprocess.run([sys.executable, str(gen), str(home)], check=True,
                           capture_output=True, env=env)
            motd = (home / "honeyfs/etc/motd").read_text()
            stamp = re.search(r"System information as of (.+) UTC (\d{4})", motd)
            when = datetime.datetime.strptime(f"{stamp.group(1)} {stamp.group(2)}",
                                              "%a %b %d %H:%M:%S %Y")
            utcnow = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            self.assertLess(abs((utcnow - when).total_seconds()), 120)
            self.assertIn("Uptime:              10 days", motd)
            self.assertIn("Users logged in:     1", motd)
            (home / "etc/cowrie.cfg").write_text("[honeypot]\nhostname = x\n")
            subprocess.run([sys.executable, str(gen), str(home)], check=True, capture_output=True)
            self.assertIn("Uptime:              42 days", (home / "honeyfs/etc/motd").read_text())
        logs = []
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(shardlure, "COWRIE_HOME", Path(tmp)), \
                mock.patch.object(shardlure, "log", side_effect=logs.append):
            shardlure.patch_cowrie_cfg("[honeypot]\nboot_offset = 3600\n", 2222)
            self.assertTrue(any("boot_offset = 3600 is under 7 days" in m for m in logs), logs)
            logs.clear()
            shardlure.patch_cowrie_cfg("[honeypot]\nhostname = x\n", 2222)
            self.assertFalse(any("boot_offset" in m for m in logs), logs)

    def test_fresh_cowrie_source_keeps_build_generated_version(self) -> None:
        # Regression (guest CI run 36101105698): cowrie.service runs with
        # PYTHONPATH=<cowrie>/src so the anti-fingerprint patches applied to
        # src/ take effect. Pinned Cowrie's cowrie/__init__.py exits with
        # "Cowrie is not installed" unless src/cowrie/_version.py exists, and
        # that file is generated by the wheel build. Building in a temporary
        # copy left it there, so the real checkout crash-looped.
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / 'data "q" $VALUE %n a\'s \\ p'
            home = data / "cowrie"
            (home / "src/cowrie").mkdir(parents=True)
            (home / "src/cowrie/__init__.py").write_text("")
            (home / "etc").mkdir()
            (home / "etc/cowrie.cfg.dist").write_text("[honeypot]\nhostname = x\n")
            (home / "requirements.txt").write_text("")
            generated = "__version__ = '0.1.dev1+inert'\n"

            def fake_run(args, **kwargs):
                if "wheel" in args and "--wheel-dir" in args:
                    build = Path(kwargs["cwd"])
                    (build / "src/cowrie/_version.py").write_text(generated)
                    out = Path(args[args.index("--wheel-dir") + 1])
                    (out / "cowrie-0.1-py3-none-any.whl").write_bytes(b"inert")
                return subprocess.CompletedProcess(args, 0)

            with (mock.patch.object(shardlure, "DATA_DIR", data),
                  mock.patch.object(shardlure, "COWRIE_HOME", home),
                  mock.patch.object(shardlure, "read_cowrie_pin", return_value="0" * 40),
                  mock.patch.object(shardlure, "ensure_cowrie_checkout"),
                  mock.patch.object(shardlure, "run", side_effect=fake_run),
                  mock.patch.object(shardlure, "apply_stealth_persona"),
                  mock.patch.object(shardlure.installer_safety, "prepare_cowrie_tree"),
                  mock.patch.object(shardlure, "setup_authbind")):
                # ensure_cowrie_checkout is mocked; the checkout "appears" before it.
                with mock.patch.object(Path, "exists", autospec=True,
                                       side_effect=lambda p: False if p == home else Path.is_file(p) or Path.is_dir(p)):
                    shardlure.install_cowrie(22022)
            self.assertEqual((home / "src/cowrie/_version.py").read_text(), generated)

    def test_partial_cowrie_install_is_refused_not_silently_preserved(self) -> None:
        # Regression (whole-branch review): a first run that cloned Cowrie and
        # then failed (pip network blip, wheel build) left a checkout without a
        # venv or build-generated _version.py; a re-run saw the directory,
        # skipped every build step and published an unstartable honeypot.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "data" / "cowrie"
            (home / "src/cowrie").mkdir(parents=True)
            calls = []
            with (mock.patch.object(shardlure, "DATA_DIR", home.parent),
                  mock.patch.object(shardlure, "COWRIE_HOME", home),
                  mock.patch.object(shardlure, "read_cowrie_pin", return_value="0" * 40),
                  mock.patch.object(shardlure, "ensure_cowrie_checkout"),
                  mock.patch.object(shardlure, "run", side_effect=lambda a, **k: calls.append(a) or subprocess.CompletedProcess(a, 0))):
                with self.assertRaises(SystemExit):
                    shardlure.install_cowrie(22022)
                self.assertEqual(calls, [])
                # A complete installation is still preserved untouched.
                (home / "venv/bin").mkdir(parents=True)
                (home / "venv/bin/python").write_text("")
                (home / "src/cowrie/_version.py").write_text("")
                (home / "etc").mkdir()
                (home / "etc/cowrie.cfg").write_text("[honeypot]\n")
                shardlure.install_cowrie(22022)
                self.assertEqual(calls, [])

    def test_systemd_controls_reject_before_unit_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with (mock.patch.object(shardlure, "CONFIG_FILE", root / "bad\npath"),
                  mock.patch.object(shardlure, "SYSTEMD_DIR", root),
                  mock.patch.object(shardlure, "_tailscale_iface", return_value=""),
                  mock.patch.object(shardlure, "run")):
                with self.assertRaises(ValueError):
                    shardlure.install_services(2222, 8080)
            self.assertEqual(list(root.iterdir()), [])

    def test_tailscale_prestart_executes_resolved_path_and_waits_for_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            executable, env = tailscale_fixture(root)
            state = installation_fixture(root)
            # Only systemctl and interface discovery are stubbed; resolve the
            # executable from PATH and render the real service files.
            with (
                mock.patch.dict(os.environ, PATH=f"{executable.parent}:{env['PATH']}"),
                mock.patch.object(shardlure, "SYSTEMD_DIR", root),
                mock.patch.object(shardlure, "installation_state", return_value=state),
                mock.patch.object(shardlure, "BIN_DIR", root),
                mock.patch.object(shardlure, "_tailscale_iface", return_value="tailscale0"),
                mock.patch.object(shardlure, "run", return_value=subprocess.CompletedProcess([], 0)),
            ):
                (root / "shardlure").symlink_to("/usr/bin/true")
                shardlure.install_services(2222, 8080)
            unit = (root / "shardlure-live.service").read_text()
            check_service_unit(self, root, unit)
            for state, status, attempts in (("ready", 0, 1), ("delayed", 0, 3),
                                             ("empty", 1, 30), ("error", 1, 30)):
                with self.subTest(state=state):
                    calls = Path(env["TAILSCALE_CALLS"])
                    calls.unlink(missing_ok=True)
                    result = run_service_prestart(unit, dict(env, TAILSCALE_STATE=state))
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertEqual(calls.read_text().splitlines(), ["ip -4"] * attempts)

    def test_inactive_ufw_is_not_mistaken_for_active(self) -> None:
        fake_run = mock.Mock(return_value=subprocess.CompletedProcess([], 0, stdout="Status: inactive\n"))
        with mock.patch.object(shardlure.shutil, "which", return_value="/usr/sbin/ufw"), mock.patch.object(shardlure, "run", fake_run):
            self.assertFalse(shardlure.open_admin_firewall(2222))
        fake_run.assert_called_once_with(["ufw", "status"], capture_output=True, text=True)

    def test_failed_firewall_rule_aborts_before_moving_ssh(self) -> None:
        with (
            mock.patch.object(shardlure, "ensure_admin_ssh_keys"),
            mock.patch.object(shardlure, "open_admin_firewall", side_effect=subprocess.CalledProcessError(1, ["ufw"])),
            mock.patch.object(shardlure, "migrate_sshd") as migrate,
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                shardlure.migrate_ssh_safely(2222)
        migrate.assert_not_called()

    def test_dual_port_stage_keeps_existing_port_until_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            main = root / "sshd_config"
            dropin = root / "sshd_config.d/99-shardlure-admin.conf"
            socket = root / "ssh.socket.d/zz-shardlure-admin.conf"
            main.write_text("Port 2200\nInclude sshd_config.d/*.conf\n")
            state = installation_fixture(root)
            def fake_run(cmd, **kwargs):
                output = ""
                if cmd == ["systemctl", "show", "ssh.service", "--property=KillMode", "--value"]:
                    output = "process\n"
                if cmd[:2] == ["sshd", "-T"]:
                    output = "port 2200\n" if not dropin.exists() else dropin.read_text().lower()
                if "--property=Listen" in cmd:
                    values = re.findall(r'(?m)^ListenStream=.*:(\d+)"?$', socket.read_text()) if socket.exists() else ["2200"]
                    output = " ".join("127.0.0.1:" + p + " (Stream)" for p in values)
                if "--property=BindIPv6Only" in cmd:
                    output = "ipv6-only\n"
                return subprocess.CompletedProcess(cmd, 0, stdout=output)
            with (
                mock.patch.object(shardlure, "SSHD_CONFIG", main),
                mock.patch.object(shardlure, "installation_state", return_value=state),
                mock.patch.object(shardlure, "SSHD_DROPIN", dropin),
                mock.patch.object(shardlure, "SSH_SOCKET_DROPIN", socket),
                mock.patch.object(shardlure, "ssh_is_socket_activated", return_value=True),
                mock.patch.object(shardlure, "run", side_effect=fake_run),
                mock.patch.object(shardlure, "ensure_admin_ssh_keys"),
            ):
                shardlure.migrate_sshd(2222)
                self.assertIn("Port 2200\n", dropin.read_text())
                self.assertIn("Port 2222\n", dropin.read_text())
                # Normalize sockets without dropping the existing binding.
                self.assertIn("127.0.0.1:2200", socket.read_text())
                self.assertIn("127.0.0.1:2222", socket.read_text())
                shardlure.finalize_sshd_migration(2222)
                self.assertNotIn("Port 2200\n", dropin.read_text())
                self.assertIn("ListenStream=\n", socket.read_text())

    def test_install_services_runs_live_daemon_as_sandboxed_shardlure_user(self) -> None:
        """Removing User=shardlure or a listed sandbox boundary must fail this test."""
        with tempfile.TemporaryDirectory() as tmp:
            systemd_dir = Path(tmp) / "systemd"
            systemd_dir.mkdir()
            state = installation_fixture(Path(tmp), systemd_dir)
            fake_run = mock.Mock(
                return_value=subprocess.CompletedProcess(args=[], returncode=0)
            )


            with (
                mock.patch.object(shardlure, "SYSTEMD_DIR", systemd_dir),
                mock.patch.object(shardlure, "installation_state", return_value=state),
                mock.patch.object(shardlure, "_tailscale_iface", return_value="tailscale0"),
                mock.patch.object(shardlure, "run", fake_run),
                mock.patch.object(shardlure.shutil, "which", side_effect=lambda name: "/opt/bin/tailscale" if name == "tailscale" else None),
                mock.patch.object(shardlure, "COWRIE_HOME", Path("/srv/shardlure/cowrie")),
                mock.patch.object(shardlure, "COWRIE_LOG", Path("/srv/shardlure/cowrie/var/log/cowrie/cowrie.json")),
                mock.patch.object(shardlure, "CONFIG_FILE", Path("/etc/shardlure/shardlure.yaml")),
                mock.patch.object(shardlure, "DATA_DIR", Path("/srv/shardlure")),
                mock.patch.object(shardlure, "BIN_DIR", Path("/usr/local/bin")),
            ):
                shardlure.install_services(22, 8080)

            live = (systemd_dir / "shardlure-live.service").read_text(encoding="utf-8")
            self.assertIn("User=shardlure", live)
            self.assertIn("SupplementaryGroups=systemd-journal cowrie", live)
            self.assertIn("NoNewPrivileges=true", live)
            self.assertIn("ProtectSystem=strict", live)
            self.assertIn("/srv/shardlure/cowrie", service_values(live, "ReadOnlyPaths"))
            self.assertIn("/srv/shardlure", service_values(live, "ReadWritePaths"))
            self.assertIn("CapabilityBoundingSet=", live)
            self.assertIn("MemoryMax=1G", live)
            self.assertIn("TasksMax=256", live)
            self.assertIn("--tailscale", live)
            self.assertIn("Wants=network-online.target tailscaled.service", live)
            self.assertIn("After=network-online.target tailscaled.service", live)
            self.assertIn("ExecStartPre=/bin/sh -ec", live)
            self.assertEqual(live.count("ExecStart="), 1)
            self.unit_policy.assert_called_once_with("cowrie", runner=fake_run)
            self.assertEqual(
                [call.args[0] for call in fake_run.call_args_list if call.args[0][0] == "systemctl"],
                [
                    ["systemctl", "daemon-reload"],
                    ["systemctl", "enable", "cowrie.service", "shardlure-live.service"],
                    ["systemctl", "restart", "cowrie.service"],
                    ["systemctl", "restart", "shardlure-live.service"],
                    ["systemctl", "is-active", "--quiet", "cowrie.service"],
                    ["systemctl", "is-active", "--quiet", "shardlure-live.service"],
                ],
            )

    def test_install_services_does_not_accept_dashboard_only_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "systemd").mkdir()
            state = installation_fixture(root, root / "systemd")
            stopped = []

            def runner(args, **kwargs):
                if args[:2] == ["systemctl", "stop"]:
                    stopped.extend(args[2:])
                code = int(args == ["systemctl", "is-active", "--quiet", "cowrie.service"])
                return subprocess.CompletedProcess(args, code)

            with (mock.patch.multiple(shardlure, SYSTEMD_DIR=root / "systemd", BIN_DIR=root),
                  mock.patch.object(shardlure, "installation_state", return_value=state),
                  mock.patch.object(shardlure, "_tailscale_iface", return_value=""),
                  mock.patch.object(shardlure, "run", side_effect=runner),
                  self.assertRaises(subprocess.CalledProcessError)):
                shardlure.install_services(2222, 8080)
            self.assertEqual(set(stopped), {"cowrie.service", "shardlure-live.service"})

    def test_service_without_tailscale_binds_loopback(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(shardlure, "SYSTEMD_DIR", Path(tmp)),
            mock.patch.object(shardlure, "BIN_DIR", Path(tmp)),
            mock.patch.object(shardlure, "installation_state", return_value=installation_fixture(Path(tmp))),
            mock.patch.object(shardlure, "_tailscale_iface", return_value=""),
            mock.patch.object(shardlure, "run", return_value=subprocess.CompletedProcess([], 0)),
        ):
            daemon_fixture(Path(tmp))
            shardlure.install_services(2222, 8080)
            live = (Path(tmp) / "shardlure-live.service").read_text()
            self.assertEqual(service_command(live, "ExecStart")[1:3], ["live", "127.0.0.1:8080"])
            self.assertNotIn("--tailscale", live)
            self.assertNotIn("ExecStartPre=", live)
            self.assertNotIn("tailscaled.service", live)
            started = subprocess.run(service_command(live, "ExecStart"),
                                     capture_output=True, text=True, check=True)
            self.assertEqual(started.stdout.splitlines(),
                             ["live", "127.0.0.1:8080", f"--cowrie={shardlure.COWRIE_LOG}"])

    def test_service_account_access_is_scoped_and_symlinks_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            cowrie = data / "cowrie"
            cowrie.mkdir(parents=True)
            downloads = cowrie / "var/lib/cowrie/downloads"
            downloads.mkdir(parents=True)
            payload = downloads / "inert"
            payload.write_text("fixture")
            db = data / "shardlure.db"
            db.write_text("private fixture")
            config = data / "shardlure.yaml"
            config.write_text("data_dir: fixture")
            evidence = data / "evidence"
            evidence.mkdir()
            sample = evidence / "fixture"
            sample.write_text("inert")
            unrelated = data / "operator-notes"
            unrelated.write_text("leave alone")
            cp = subprocess.CompletedProcess(args=[], returncode=0, stdout="")
            def account(name):
                return pwd.struct_passwd((name, "x", os.getuid(), os.getgid(), "", str(data), "/bin/false"))
            with (
                mock.patch.object(shardlure, "DATA_DIR", data),
                mock.patch.object(shardlure, "COWRIE_HOME", cowrie),
                mock.patch.object(shardlure, "CONFIG_FILE", config),
                mock.patch.object(shardlure, "validate_existing_accounts"),
                mock.patch("pwd.getpwnam", side_effect=account),
                mock.patch.object(shardlure.installer_safety, "validate_accounts", side_effect=lambda *a: {n: account(n) for n in ("shardlure", "cowrie")}),
                mock.patch.object(shardlure, "run", return_value=cp) as run,
            ):
                shardlure.prepare_service_account()
                commands = [call.args[0] for call in run.call_args_list]
                self.assertIn(["usermod", "-a", "-G", "systemd-journal,cowrie", "shardlure"], commands)
                self.assertFalse(any(c[0] in ("chown", "chmod", "chgrp") for c in commands))
                self.assertEqual(db.stat().st_uid, os.getuid())
                self.assertEqual(db.stat().st_mode & 0o777, 0o600)
                self.assertFalse(any(str(unrelated) in c for c in commands))
                self.assertEqual(data.stat().st_mode & 0o777, 0o710)
                self.assertEqual(config.stat().st_mode & 0o777, 0o640)
                self.assertEqual(sample.stat().st_mode & 0o777, 0o600)
                self.assertEqual(evidence.stat().st_mode & 0o777, 0o700)
                self.assertEqual(downloads.stat().st_mode & 0o777, 0o770)
                self.assertEqual(payload.stat().st_mode & 0o777, 0o640)
                sample.unlink()
                sample.symlink_to(unrelated)
                run.reset_mock()
                with self.assertRaises(SystemExit):
                    shardlure.prepare_service_account()
                self.assertFalse(any(c.args[0][0] in ("useradd", "usermod", "chown", "chmod") for c in run.call_args_list), "validate paths before host mutations")

    def test_ssh_abort_restores_previous_configuration(self) -> None:
        rollback = mock.Mock()
        with (
            mock.patch.object(shardlure, "ensure_admin_ssh_keys"),
            mock.patch.object(shardlure, "open_admin_firewall"),
            mock.patch.object(shardlure, "migrate_sshd", return_value=rollback),
            mock.patch.object(shardlure, "verify_admin_ssh_gate", side_effect=KeyboardInterrupt),
            mock.patch.object(shardlure, "finalize_sshd_migration") as finalize,
        ):
            with self.assertRaises(KeyboardInterrupt):
                shardlure.migrate_ssh_safely(2222)
        rollback.assert_called_once_with()
        finalize.assert_not_called()

    def test_ssh_validation_failure_restores_exact_preexisting_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp) / "sshd_config"
            dropin = Path(tmp) / "99-shardlure-admin.conf"
            socket = Path(tmp) / "ssh.socket.conf"
            main.write_text("Include custom.conf\nPort 2200\n")
            dropin.write_text("# original policy\nPasswordAuthentication no\n")
            socket.write_text("[Socket]\nListenStream=\nListenStream=2200\n")
            originals = {p: p.read_bytes() for p in (main, dropin, socket)}
            state = installation_fixture(Path(tmp))
            validation = iter([1, 0])

            def fake_run(cmd, **_kwargs):
                if cmd == ["systemctl", "show", "ssh.service", "--property=KillMode", "--value"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="process\n")
                if cmd[:2] == ["sshd", "-T"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="port 2200\n")
                code = next(validation) if cmd[:2] == ["sshd", "-t"] else 0
                return subprocess.CompletedProcess(cmd, code, stdout="")

            with (
                mock.patch.object(shardlure, "SSHD_CONFIG", main),
                mock.patch.object(shardlure, "installation_state", return_value=state),
                mock.patch.object(shardlure, "SSHD_DROPIN", dropin),
                mock.patch.object(shardlure, "SSH_SOCKET_DROPIN", socket),
                mock.patch.object(shardlure, "ssh_is_socket_activated", return_value=False),
                mock.patch.object(shardlure, "run", side_effect=fake_run),
            ):
                with self.assertRaises(subprocess.CalledProcessError):
                    shardlure.migrate_sshd(2222)
            self.assertEqual({p: p.read_bytes() for p in originals}, originals)

    def test_repeated_ssh_stage_keeps_existing_key_only_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp) / "sshd_config"
            dropin = Path(tmp) / "99-shardlure-admin.conf"
            main.write_text("Include sshd_config.d/*.conf\n")
            dropin.write_text("Port 2222\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n")
            state = installation_fixture(Path(tmp))
            def fake_run(cmd, **_kwargs):
                return subprocess.CompletedProcess(cmd, 0, stdout=dropin.read_text().lower())
            with (
                mock.patch.object(shardlure, "SSHD_CONFIG", main),
                mock.patch.object(shardlure, "installation_state", return_value=state),
                mock.patch.object(shardlure, "SSHD_DROPIN", dropin),
                mock.patch.object(shardlure, "SSH_SOCKET_DROPIN", Path(tmp) / "socket"),
                mock.patch.object(shardlure, "ssh_is_socket_activated", return_value=False),
                mock.patch.object(shardlure, "run", side_effect=fake_run),
            ):
                shardlure.migrate_sshd(2222)
            self.assertIn("PasswordAuthentication no", dropin.read_text())

    def test_socket_reload_restarts_listener_process_without_killing_sessions(self) -> None:
        cp = subprocess.CompletedProcess([], 0, stdout="process\n")
        with mock.patch.object(shardlure, "run", return_value=cp) as run:
            shardlure._reload_ssh(True)
        self.assertIn(mock.call(["systemctl", "restart", "ssh.socket", "ssh.service"]), run.call_args_list)

    def test_unsafe_socket_killmode_aborts_before_any_reload(self) -> None:
        cp = subprocess.CompletedProcess([], 0, stdout="control-group\n")
        with mock.patch.object(shardlure, "run", return_value=cp) as run:
            with self.assertRaises(SystemExit):
                shardlure._reload_ssh(True)
        self.assertFalse(any("restart" in c.args[0] for c in run.call_args_list))

    def test_ssh_verification_requires_public_key_only_instructions(self) -> None:
        with mock.patch("builtins.input", return_value="yes"), mock.patch("builtins.print") as output:
            shardlure.verify_admin_ssh_gate(2222)
        instructions = "\n".join(str(c.args[0]) for c in output.call_args_list)
        self.assertIn("PreferredAuthentications=publickey", instructions)
        self.assertIn("PasswordAuthentication=no", instructions)
        self.assertIn("KbdInteractiveAuthentication=no", instructions)
        self.assertIn("old SSH ports remain open", instructions)

    def test_new_admin_firewall_port_is_opened_before_sshd_reconfiguration(self) -> None:
        """Moving this allow after sshd reload would strand a UFW-protected host."""
        calls: list[str] = []

        def record(name: str, result: object = None):
            def inner(*_args: object, **_kwargs: object) -> object:
                calls.append(name)
                return result

            return inner

        with (
            mock.patch.object(shardlure, "ensure_admin_ssh_keys", record("keys")),
            mock.patch.object(shardlure, "open_admin_firewall", record("firewall", True)),
            mock.patch.object(shardlure, "migrate_sshd", record("dual-port")),
            mock.patch.object(shardlure, "verify_admin_ssh_gate", record("verify")),
            mock.patch.object(shardlure, "finalize_sshd_migration", record("commit")),
        ):
            shardlure.migrate_ssh_safely(2222)

        self.assertEqual(calls, ["keys", "firewall", "dual-port", "verify", "commit"])

    def test_open_admin_firewall_uses_fake_ufw_without_touching_host_rules(self) -> None:
        """Replacing the fake with real subprocesses would change host firewall state."""
        fake_run = mock.Mock(
            side_effect=[
                subprocess.CompletedProcess(args=[], returncode=0, stdout="Status: active\n"),
                subprocess.CompletedProcess(args=[], returncode=0),
            ]
        )
        with (
            mock.patch.object(shardlure.shutil, "which", return_value="/usr/sbin/ufw"),
            mock.patch.object(shardlure, "run", fake_run),
        ):
            self.assertTrue(shardlure.open_admin_firewall(2222))

        self.assertEqual(
            [call.args[0] for call in fake_run.call_args_list],
            [["ufw", "status"], ["ufw", "allow", "2222/tcp"]],
        )


def _fs_node(name, kind, children=None, target=None, uid=0, gid=0, size=4096, mode=0o40755):
    return [name, kind, uid, gid, size, mode, 0, children if children is not None else [],
            target, None]


def persona_fs_tree():
    """A small fs.pickle-shaped tree: / with usr/{bin,sbin,lib}, etc, home,
    and the usr-merge links bin -> usr/bin, sbin -> usr/sbin (root-relative,
    as the pinned pickle stores them)."""
    d = lambda n, c=None: _fs_node(n, shardlure._FS_DIR, c)  # noqa: E731
    f = lambda n, size=10: _fs_node(n, shardlure._FS_FILE, size=size, mode=0o100755)  # noqa: E731
    return d("/", [
        d("usr", [d("bin", [f("ls", 151344), f("echo"), f("python3.11", 6831736),
                            _fs_node("python3", shardlure._FS_LINK, target="usr/bin/python3.11",
                                     mode=0o120777)]),
                  d("sbin"), d("lib", [f("os-release", 267), d("python3.11", [f("os.py")])])]),
        d("etc", [d("alternatives")]),
        d("home", [d("phil"), d("ubuntu", [d(".aws", [f("credentials")])]),
                   d("deploy", [d(".ssh", [f("id_rsa")])])]),
        d("root"),
        _fs_node("bin", shardlure._FS_LINK, target="usr/bin", mode=0o120777),
        _fs_node("sbin", shardlure._FS_LINK, target="usr/sbin", mode=0o120777),
    ])


def fs_lookup(tree, path, depth=0):
    """Cowrie's HoneyPotFilesystem.getfile: follow links, a relative target
    resolved from / (shell/fs.py)."""
    if depth > 16:
        return None
    node = tree
    for part in [p for p in path.split("/") if p]:
        if node[shardlure._FS_TYPE] == shardlure._FS_LINK:
            node = fs_lookup(tree, "/" + node[shardlure._FS_TARGET].lstrip("/"), depth + 1)
        if node is None or node[shardlure._FS_TYPE] != shardlure._FS_DIR:
            return None
        node = next((c for c in node[shardlure._FS_CONTENTS] if c[0] == part), None)
        if node is None:
            return None
    if node[shardlure._FS_TYPE] == shardlure._FS_LINK:
        return fs_lookup(tree, "/" + node[shardlure._FS_TARGET].lstrip("/"), depth + 1)
    return node


class PersonaFsTests(unittest.TestCase):
    """plant_bait_files' pickle edits (payload-yield Phase B Task 7)."""

    def test_server_tools_exist_with_their_modes(self):
        tree = persona_fs_tree()
        self.assertEqual(shardlure.persona_fs_edit(tree), [])
        sudo = fs_lookup(tree, "/usr/bin/sudo")
        self.assertEqual((sudo[shardlure._FS_SIZE], sudo[shardlure._FS_MODE]), (232416, 0o104755))
        crontab = fs_lookup(tree, "/bin/crontab")
        self.assertEqual((crontab[shardlure._FS_GID], crontab[shardlure._FS_MODE]), (104, 0o102755))
        for path in ("/usr/bin/busybox", "/usr/bin/lspci", "/usr/bin/ping", "/usr/bin/git"):
            with self.subTest(path=path):
                self.assertEqual(fs_lookup(tree, path)[shardlure._FS_TYPE], shardlure._FS_FILE)

    def test_every_link_resolves_to_a_file(self):
        tree = persona_fs_tree()
        shardlure.persona_fs_edit(tree)
        for path, _ in shardlure.PERSONA_FS_LINKS:
            with self.subTest(link=path):
                node = fs_lookup(tree, path)
                self.assertIsNotNone(node, f"{path} dangles")
                self.assertEqual(node[shardlure._FS_TYPE], shardlure._FS_FILE)
        self.assertEqual(fs_lookup(tree, "/usr/sbin/reboot")[shardlure._FS_SIZE], 1119856)
        self.assertEqual(fs_lookup(tree, "/usr/bin/nc")[shardlure._FS_SIZE], 39560)

    def test_systemctl_node_has_a_silent_txtcmd(self):
        # Cowrie registers no systemctl command: without a txtcmd the new node
        # would answer `systemctl enable x` with "cannot execute binary file"
        # where the pickle used to say "command not found". Both usr-merged
        # spellings resolve to their own txtcmd path.
        txtcmds = Path(shardlure.ROOT) / "install/persona/txtcmds"
        for rel in ("usr/bin/systemctl", "bin/systemctl"):
            with self.subTest(rel=rel):
                self.assertEqual((txtcmds / rel).read_bytes(), b"")

    def test_python3_is_22_04s_3_10(self):
        tree = persona_fs_tree()
        shardlure.persona_fs_edit(tree)
        node = fs_lookup(tree, "/usr/bin/python3")
        self.assertEqual((node[shardlure._FS_NAME], node[shardlure._FS_SIZE]), ("python3.10", 5941864))
        self.assertIsNone(fs_lookup(tree, "/usr/bin/python3.11"))
        self.assertIsNotNone(fs_lookup(tree, "/usr/lib/python3.10/os.py"))
        self.assertIsNone(fs_lookup(tree, "/usr/lib/python3.11"))
        again = persona_fs_tree()
        shardlure.persona_fs_edit(again)
        shardlure.persona_fs_edit(again)
        self.assertEqual(tree, again)

    def test_no_node_is_newer_than_the_persona_image(self):
        for path, *_, ctime in shardlure.PERSONA_FS_FILES:
            with self.subTest(path=path):
                self.assertLessEqual(ctime, shardlure.PERSONA_IMAGE_TIME)
        # Review m-6: no cluster of nodes at one instant.
        times = [ctime for *_, ctime in shardlure.PERSONA_FS_FILES]
        self.assertLessEqual(max(times.count(t) for t in times), 2)

    def test_account_files_carry_the_persona_time(self):
        tree = persona_fs_tree()
        etc = fs_lookup(tree, "/etc")
        etc[shardlure._FS_CONTENTS].append(_fs_node("passwd", shardlure._FS_FILE, size=1, mode=0o100644))
        shardlure.persona_fs_edit(tree)
        self.assertEqual(fs_lookup(tree, "/etc/passwd")[shardlure._FS_CTIME],
                         shardlure.PERSONA_ACCOUNTS_TIME)

    def test_edit_is_idempotent(self):
        once = persona_fs_tree()
        shardlure.persona_fs_edit(once)
        twice = persona_fs_tree()
        shardlure.persona_fs_edit(twice)
        shardlure.persona_fs_edit(twice)
        self.assertEqual(once, twice)

    def test_missing_parent_is_reported_not_invented(self):
        tree = persona_fs_tree()
        tree[shardlure._FS_CONTENTS] = [c for c in tree[shardlure._FS_CONTENTS] if c[0] != "etc"]
        skipped = shardlure.persona_fs_edit(tree)
        self.assertIn("/etc/alternatives/nc", skipped)
        self.assertIsNone(fs_lookup(tree, "/etc"))

    def test_unreadable_pickle_is_a_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fs.pickle"
            path.write_bytes(b"inert")
            with mock.patch.object(shardlure, "log") as log:
                shardlure.apply_persona_fs(path)
            self.assertIn("persona filesystem nodes not applied", log.call_args[0][0])
            self.assertEqual(path.read_bytes(), b"inert")

    def test_pickle_round_trip_keeps_mode(self):
        import pickle
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fs.pickle"
            path.write_bytes(pickle.dumps(persona_fs_tree()))
            path.chmod(0o640)
            shardlure.apply_persona_fs(path)
            tree = pickle.loads(path.read_bytes())
            self.assertEqual(stat_mode(path), 0o640)
            self.assertIsNotNone(fs_lookup(tree, "/usr/bin/sudo"))
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["fs.pickle"])

    def test_pickle_mode_and_owner_are_set_on_the_descriptor(self):
        # The pickle's directory belongs to the Cowrie account: a by-name
        # chmod/chown on the temp lets it swap in a symlink and have root
        # chown any root file to it (final review I-1).
        import pickle
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fs.pickle"
            path.write_bytes(pickle.dumps(persona_fs_tree()))
            path.chmod(0o640)
            with mock.patch.object(shardlure.os, "chmod", side_effect=AssertionError("by-name chmod")), \
                    mock.patch.object(shardlure.os, "chown", side_effect=AssertionError("by-name chown")), \
                    mock.patch.object(shardlure.os, "geteuid", return_value=0), \
                    mock.patch.object(shardlure.os, "fchown") as fchown:
                self.assertTrue(shardlure.apply_persona_fs(path))
            st = path.stat()
            fchown.assert_called_once_with(mock.ANY, st.st_uid, st.st_gid)
            self.assertEqual(stat_mode(path), 0o640)

    def test_honeyfs_files_list_their_own_size(self):
        tree = persona_fs_tree()
        sizes = {"/usr/lib/os-release": 386, "/root/notes": 5}
        self.assertEqual(shardlure.persona_fs_edit(tree, sizes, now=1234.0), [])
        self.assertEqual(fs_lookup(tree, "/usr/lib/os-release")[shardlure._FS_SIZE], 386)
        created = fs_lookup(tree, "/root/notes")
        self.assertEqual((created[shardlure._FS_TYPE], created[shardlure._FS_SIZE],
                          created[shardlure._FS_CTIME]), (shardlure._FS_FILE, 5, 1234.0))
        self.assertEqual(shardlure.persona_fs_edit(tree, {"/nope/x": 1}), ["/nope/x"])

    def test_ls_is_the_22_04_build(self):
        # `ls -lh $(which ls)`: 135K on a real 22.04 box (Task 1 ruling).
        tree = persona_fs_tree()
        shardlure.persona_fs_edit(tree)
        self.assertEqual(fs_lookup(tree, "/bin/ls")[shardlure._FS_SIZE], 138216)

    def test_honeyfs_bytes_are_embedded(self):
        # Review m-4: the pickle's own copy is what Cowrie serves when
        # contents_path is unset; it must not keep phil.
        tree = persona_fs_tree()
        shardlure.persona_fs_edit(tree, {"/usr/lib/os-release": b"ID=ubuntu\n"})
        node = fs_lookup(tree, "/usr/lib/os-release")
        self.assertEqual((node[shardlure._FS_CONTENTS], node[shardlure._FS_SIZE]), (b"ID=ubuntu\n", 10))

    def test_honeyfs_sizes_skip_proc_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "proc").mkdir()
            (root / "proc/uptime").write_text("1.00 2.00\n")
            (root / "etc").mkdir()
            (root / "etc/hostname").write_text("prod-app-server-01\n")
            (root / "etc/link").symlink_to("hostname")
            self.assertEqual(shardlure.honeyfs_files(root), {"/etc/hostname": b"prod-app-server-01\n"})

    def test_os_release_lives_behind_its_usr_lib_symlink(self):
        # 22.04's /etc/os-release is a symlink to ../usr/lib/os-release, and
        # the pickle keeps that link; an overlay at etc/os-release was never
        # served (Cowrie overlays only regular-file nodes). The file goes
        # where the link points, with the pickle's node sized to match.
        honeyfs = Path(shardlure.ROOT) / "install/persona/honeyfs"
        expected = Path(shardlure.ROOT) / "scripts/behaviour/expected"
        self.assertFalse((honeyfs / "etc/os-release").exists())
        text = (honeyfs / "usr/lib/os-release").read_text()
        self.assertEqual(text, (expected / "cat-os-release.out").read_text())
        self.assertEqual(len(text.encode()), 386)
        self.assertEqual((expected / "os-release-size.out").read_text(), "-rw-r--r-- 386\n386\n")
        self.assertIn((expected / "os-release-pretty.out").read_text(), text)

    def test_phil_is_gone_and_the_persona_users_own_their_homes(self):
        tree = persona_fs_tree()
        sizes = {"/home/ubuntu/.bash_history": 355, "/home/deploy/.ssh/id_rsa": 615,
                 "/home/ubuntu/.aws/credentials": 170}
        self.assertEqual(shardlure.persona_fs_edit(tree, sizes), [])
        self.assertIsNone(fs_lookup(tree, "/home/phil"))
        F = shardlure  # noqa: N806
        for home, uid in (("/home/ubuntu", 1000), ("/home/deploy", 1001)):
            with self.subTest(home=home):
                node = fs_lookup(tree, home)
                self.assertEqual((node[F._FS_UID], node[F._FS_GID], node[F._FS_MODE]),
                                 (uid, uid, 0o40750))
        hist = fs_lookup(tree, "/home/ubuntu/.bash_history")
        self.assertEqual((hist[F._FS_UID], hist[F._FS_MODE], hist[F._FS_SIZE]), (1000, 0o100600, 355))
        self.assertEqual(fs_lookup(tree, "/home/deploy/.ssh")[F._FS_MODE], 0o40700)
        key = fs_lookup(tree, "/home/deploy/.ssh/id_rsa")
        self.assertEqual((key[F._FS_UID], key[F._FS_MODE]), (1001, 0o100600))
        self.assertEqual(fs_lookup(tree, "/home/ubuntu/.aws/credentials")[F._FS_MODE], 0o100600)

    def test_bait_data_files_are_not_executable(self):
        # fsctl gives a touched file its parent directory's mode (0755).
        tree = persona_fs_tree()
        shardlure.persona_fs_edit(tree, {"/usr/lib/os-release": 386, "/root/.env": 9})
        self.assertEqual(fs_lookup(tree, "/usr/lib/os-release")[shardlure._FS_MODE], 0o100644)
        self.assertEqual(fs_lookup(tree, "/root/.env")[shardlure._FS_MODE], 0o100644)


class _ReducePayload:
    """Pickles as `posix.system(<cmd>)`: what a compromised cowrie account
    would plant in fs.pickle for root's next persona-fs or plant-bait."""

    def __init__(self, cmd: str) -> None:
        self.cmd = cmd

    def __reduce__(self):
        return (os.system, (self.cmd,))


class FsPickleLoaderTests(unittest.TestCase):
    """Task 7 re-review N-2: root never unpickles fs.pickle with pickle.load."""

    def test_reduce_payload_is_refused_and_runs_nothing(self):
        import pickle
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "ran"
            tree = persona_fs_tree()
            # Hidden inside an otherwise valid tree, as a planted file would be.
            tree[shardlure._FS_CONTENTS].append(_ReducePayload(f"touch {shlex.quote(str(marker))}"))
            data = pickle.dumps(tree)
            with self.assertRaises(shardlure.FsPickleRefused) as caught:
                shardlure.load_fs_pickle(data)
            self.assertIn("system", str(caught.exception))
            self.assertFalse(marker.exists(), "the pickle's payload ran")
            path = Path(tmp) / "fs.pickle"
            path.write_bytes(data)
            with mock.patch.object(shardlure, "log") as log:
                self.assertFalse(shardlure.apply_persona_fs(path))
            self.assertFalse(marker.exists(), "the pickle's payload ran")
            self.assertIn("refusing a pickle that references", log.call_args[0][0])
            self.assertEqual(path.read_bytes(), data)
            # The same file through the installed CLI: refused, rc 1.
            home = Path(tmp) / "cowrie"
            (home / "src/cowrie/data").mkdir(parents=True)
            shutil.copy2(path, home / "src/cowrie/data/fs.pickle")
            with mock.patch.object(shardlure, "log"):
                self.assertEqual(shardlure.cmd_persona_fs(home), 1)
            self.assertFalse(marker.exists(), "the pickle's payload ran")

    def test_type_valid_but_malformed_tree_is_refused_by_name(self):
        # Task 8 review I-2: only allowed types, broken node layout. It used
        # to load, then persona_fs_edit died with an IndexError traceback,
        # aborting a root installer run instead of refusing.
        import pickle
        looped = persona_fs_tree()
        home = fs_lookup(looped, "/home")
        home[shardlure._FS_CONTENTS].append(home)
        shared = persona_fs_tree()
        fs_lookup(shared, "/root")[shardlure._FS_CONTENTS].append(fs_lookup(shared, "/etc"))
        dangling = persona_fs_tree()
        next(c for c in dangling[shardlure._FS_CONTENTS]
             if c[shardlure._FS_NAME] == "bin")[shardlure._FS_TARGET] = None
        bad_kind = persona_fs_tree()
        fs_lookup(bad_kind, "/usr/bin/ls")[shardlure._FS_TYPE] = 9
        file_children = persona_fs_tree()
        fs_lookup(file_children, "/usr/bin/ls")[shardlure._FS_CONTENTS] = [["x"]]
        cases = {
            "review": ["/", 1, 0, 0, 0, 0, 0, [["etc"]], None, None],
            "nine-fields": ["/", 1, 0, 0, 4096, 0o40755, 0, [], None],
            "string-uid": ["/", 1, "0", 0, 4096, 0o40755, 0, [], None, None],
            "root-file": ["/", 2, 0, 0, 0, 0o100644, 0, [], None, None],
            "loop": looped, "shared-node": shared, "link-without-target": dangling,
            "unknown-type": bad_kind, "file-with-children": file_children,
        }
        for label, tree in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                data = pickle.dumps(tree)
                with self.assertRaises(shardlure.FsPickleRefused) as caught:
                    shardlure.load_fs_pickle(data)
                self.assertIn("not a Cowrie filesystem tree", str(caught.exception))
                path = Path(tmp) / "fs.pickle"
                path.write_bytes(data)
                with mock.patch.object(shardlure, "log") as log:
                    self.assertFalse(shardlure.apply_persona_fs(path))
                self.assertIn("not a Cowrie filesystem tree", log.call_args[0][0])
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(os.listdir(tmp), ["fs.pickle"])
        # The review's tree through the CLI root runs: a named refusal, rc 1,
        # no traceback.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "cowrie"
            (home / "src/cowrie/data").mkdir(parents=True)
            (home / "src/cowrie/data/fs.pickle").write_bytes(pickle.dumps(cases["review"]))
            proc = subprocess.run([sys.executable, str(Path(shardlure.ROOT) / "scripts/shardlure.py"),
                                   "persona-fs", str(home)], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
            self.assertIn("not a Cowrie filesystem tree", proc.stdout + proc.stderr)

    def test_an_edit_failure_is_a_named_refusal(self):
        # Defence in depth behind the layout check: an edit that still trips
        # over the tree refuses by name and writes nothing.
        import pickle
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fs.pickle"
            data = pickle.dumps(persona_fs_tree())
            path.write_bytes(data)
            with (mock.patch.object(shardlure, "persona_fs_edit", side_effect=IndexError("x")),
                  mock.patch.object(shardlure, "log") as log):
                self.assertFalse(shardlure.apply_persona_fs(path))
            self.assertIn("not a Cowrie filesystem tree: IndexError", log.call_args[0][0])
            self.assertEqual(path.read_bytes(), data)

    def test_every_global_and_persistent_id_is_refused(self):
        import pickle
        for data in (pickle.dumps(Path("/x")), pickle.dumps(len),
                     b"\x80\x02P0\n.", pickle.dumps([1, {"a": 1}]), pickle.dumps([True]),
                     pickle.dumps((1, 2)), b"not a pickle"):
            with self.subTest(data=data[:40]):
                with self.assertRaises(shardlure.FsPickleRefused):
                    shardlure.load_fs_pickle(data)

    def test_a_cowrie_tree_loads_in_every_bytes_protocol(self):
        # Protocols 0-2 spell bytes as a _codecs.encode call, a global, and
        # stay refused; Cowrie and fsctl write the default protocol (5 on the
        # pin's pickle) and persona-fs keeps it.
        import pickle
        tree = persona_fs_tree()
        shardlure.persona_fs_edit(tree, {"/etc/hostname": b"prod\n"}, now=1.5)
        for protocol in range(3, pickle.HIGHEST_PROTOCOL + 1):
            with self.subTest(protocol=protocol):
                self.assertEqual(shardlure.load_fs_pickle(pickle.dumps(tree, protocol)), tree)

    def test_unknown_persona_fs_option_is_a_usage_error(self):
        for argv in (["--bogus"], ["-h"], ["a", "b"]):
            with self.subTest(argv=argv):
                proc = subprocess.run([sys.executable, str(Path(shardlure.__file__)), "persona-fs", *argv],
                                      capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("usage:", proc.stderr)
                self.assertNotIn("fs.pickle under", proc.stdout)

    def test_plant_bait_runs_fsctl_as_the_cowrie_account_over_its_tree(self):
        # Root running fsctl from a venv the Cowrie account owns would
        # execute what that account planted; the tool runs as that account.
        if os.geteuid() == 0:
            self.skipTest("needs a non-root owner for the fixture tree")
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "cowrie"
            (home / "venv/bin").mkdir(parents=True)
            (home / "src/cowrie/data").mkdir(parents=True)
            (home / "var/lib/cowrie").mkdir(parents=True)
            (home / "src/cowrie/data/fs.pickle").write_bytes(b"inert")
            (home / "venv/bin/fsctl").write_text("inert")
            calls = []
            real_copy2 = shutil.copy2

            def refuse_pickle_copy(src, dst, *a, **k):
                if Path(dst).name == "fs.pickle":
                    raise AssertionError("root pickle copy")
                return real_copy2(src, dst, *a, **k)

            with (mock.patch.object(shardlure, "COWRIE_HOME", home),
                  mock.patch.object(shardlure.os, "geteuid", return_value=0),
                  mock.patch.object(shardlure, "log"),
                  mock.patch.object(shardlure, "run", side_effect=lambda a, **k: calls.append(a) or subprocess.CompletedProcess(a, 0)),
                  # Root must not rewrite or copy the account's pickles
                  # itself either (final review I-1): persona-fs re-runs as
                  # the account, and the var/lib copy is the account's cp.
                  mock.patch.object(shardlure, "apply_persona_fs", side_effect=AssertionError("root pickle edit")),
                  mock.patch.object(shardlure.shutil, "copy2", side_effect=refuse_pickle_copy),
                  mock.patch.object(shardlure, "cmd_persona_fs", return_value=0) as persona_fs):
                shardlure.plant_bait_files()
            persona_fs.assert_called_once_with(home)
            self.assertTrue(calls)
            for args in calls:
                self.assertEqual(args[:4], ["runuser", "-u", shardlure.COWRIE_USER, "--"])
            self.assertIn(["runuser", "-u", shardlure.COWRIE_USER, "--", "cp", "--",
                           str(home / "src/cowrie/data/fs.pickle"), str(home / "var/lib/cowrie/fs.pickle")], calls)
        with (mock.patch.object(shardlure.os, "geteuid", return_value=0),
              mock.patch.object(shardlure.os, "lstat", side_effect=[mock.Mock(st_uid=0), FileNotFoundError()])):
            self.assertEqual(shardlure.cowrie_owned_prefix(Path("/"), Path("/nonexistent")), [])
        self.assertEqual(shardlure.cowrie_owned_prefix(Path(tempfile.gettempdir())), [])


def prestart_commands(unit: str) -> list[tuple[str, list[str]]]:
    """(prefix, argv) of every ExecStartPre= line, in unit order."""
    out = []
    for line in unit.splitlines():
        if line.startswith("ExecStartPre="):
            value = line.partition("=")[2]
            prefix = value[:len(value) - len(value.lstrip("-+!@:"))]
            words = shlex.split(value[len(prefix):])
            out.append((prefix, [w.replace("%%", "%").replace("$$", "$") for w in words]))
    return out


def regen_lib(home: Path) -> Path:
    """Where regen_tree installs the root-owned regeneration copy (the test's
    stand-in for /usr/local/lib/shardlure/persona)."""
    return home.parent.parent / "lib" / "persona"


def regen_tree(root: Path) -> Path:
    """A deployed Cowrie tree as the per-start regeneration finds it: the
    regeneration copy (outside the tree, regen_lib), a venv python, a cfg,
    honeyfs and txtcmd dirs, and the pickle the cfg names."""
    import pickle
    home = root / 'data "q" $VALUE %n a\'s' / "cowrie"
    for d in ("venv/bin", "etc", "honeyfs/etc", "honeyfs/proc", "share/cowrie/txtcmds/usr/bin",
              "src/cowrie/data", "var/lib/cowrie"):
        (home / d).mkdir(parents=True, exist_ok=True)
    (home / "venv/bin/python").symlink_to(sys.executable)
    (home / "etc/cowrie.cfg").write_text(
        "[honeypot]\nboot_offset = 3640620\n[shell]\nfilesystem = "
        + shardlure.cowrie_cfg_value(home / "src/cowrie/data/fs.pickle") + "\n")
    (home / "honeyfs/etc/motd").write_text("stale\n")
    (home / "src/cowrie/data/fs.pickle").write_bytes(pickle.dumps(persona_fs_tree()))
    with (mock.patch.object(shardlure, "COWRIE_HOME", home),
          mock.patch.object(shardlure, "PERSONA_REGEN_LIB", regen_lib(home))):
        shardlure.deploy_persona_regen()
    return home


class PersonaRegenTests(unittest.TestCase):
    """Task 8: cowrie.service regenerates the time persona and the persona
    filesystem before every start, as the Cowrie account, fail-safe."""

    def render(self, home: Path) -> str:
        with (mock.patch.object(shardlure, "DATA_DIR", home.parent),
              mock.patch.object(shardlure, "COWRIE_HOME", home),
              mock.patch.object(shardlure, "COWRIE_LOG", home / "var/log/cowrie/cowrie.json"),
              mock.patch.object(shardlure, "CONFIG_FILE", home.parent / "shardlure.yaml"),
              mock.patch.object(shardlure, "PERSONA_REGEN_LIB", regen_lib(home)),
              mock.patch.object(shardlure, "_tailscale_iface", return_value="")):
            return shardlure.render_services(2222, 8080)["cowrie.service"]

    def test_unit_regenerates_as_the_cowrie_account_before_starting(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = regen_tree(Path(tmp))
            unit = self.render(home)
            pre = prestart_commands(unit)
            self.assertEqual(len(pre), 2)
            for prefix, argv in pre:
                with self.subTest(argv=argv[-3:]):
                    # `-` only: no `+`/`!`/`!!`, so User= applies and a
                    # failure never keeps Cowrie from starting.
                    self.assertEqual(prefix, "-")
                    self.assertEqual(argv[:2], ["/bin/sh", "-c"])
            lib = regen_lib(home)
            self.assertEqual(pre[0][1][4:], [str(home / "venv/bin/python"),
                                             str(lib / "gen-time-persona.py"), str(home)])
            self.assertEqual(pre[1][1][4:], [str(home / "venv/bin/python"),
                                             str(lib / "shardlure.py"), "persona-fs", str(home)])
            # The code it runs lives outside the tree the account owns.
            self.assertFalse(lib.is_relative_to(home))
            self.assertIn(f"User={shardlure.COWRIE_USER}\n", unit)
            self.assertLess(unit.index("ExecStartPre="), unit.index("ExecStart="))
            check_service_unit(self, Path(tmp), unit)

    def test_prestart_rewrites_motd_and_sizes_its_node(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = regen_tree(Path(tmp))
            env = {"PATH": "/usr/bin:/bin", "TZ": "UTC", "PYTHONPATH": str(home / "src")}
            for _, argv in prestart_commands(self.render(home)):
                proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            motd = (home / "honeyfs/etc/motd").read_bytes()
            self.assertIn(b"System information as of", motd)
            self.assertIn(b"Last login:", motd)
            tree = shardlure.load_fs_pickle((home / "src/cowrie/data/fs.pickle").read_bytes())
            node = fs_lookup(tree, "/etc/motd")
            self.assertEqual((node[shardlure._FS_SIZE], node[shardlure._FS_CONTENTS]), (len(motd), motd))
            self.assertIsNotNone(fs_lookup(tree, "/usr/bin/sudo"))

    def test_prestart_without_the_copy_is_a_silent_no_op(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = regen_tree(Path(tmp))
            shutil.rmtree(regen_lib(home))
            for _, argv in prestart_commands(self.render(home)):
                proc = subprocess.run(argv, capture_output=True, text=True, timeout=30)
                self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, "", ""))
            self.assertEqual((home / "honeyfs/etc/motd").read_text(), "stale\n")

    def test_a_failed_step_is_logged_and_the_next_still_runs(self):
        if os.geteuid() == 0:
            self.skipTest("root writes a read-only file")
        with tempfile.TemporaryDirectory() as tmp:
            home = regen_tree(Path(tmp))
            (home / "honeyfs/proc/uptime").write_text("0 0\n")
            # Files are replaced by rename, so what the account cannot write
            # is a directory (left root-owned by a manual step).
            (home / "honeyfs/proc").chmod(0o555)  # TemporaryDirectory restores it
            first, second = prestart_commands(self.render(home))
            proc = subprocess.run(first[1], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("honeyfs/proc/uptime", proc.stderr)
            self.assertIn("Cowrie starts with its existing persona files", proc.stderr)
            # Every other file was still refreshed.
            self.assertIn("System information as of", (home / "honeyfs/etc/motd").read_text())
            self.assertEqual(subprocess.run(second[1], capture_output=True, timeout=60).returncode, 0)

    def test_persona_writes_are_whole_or_absent(self):
        # Task 8 review m-2: `timeout` kills a step mid-run. gen-time-persona
        # replaces each file by rename and removes its temp on SIGTERM, and
        # both steps sweep temps a SIGKILL left behind.
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "gen_time_persona_m2", Path(shardlure.ROOT) / "install/persona/gen-time-persona.py")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            motd = d / "motd"
            motd.write_text("old complete motd\n")
            motd.chmod(0o640)
            # Killed between writing the temp and the rename: the old file
            # stays whole and no temp is left.
            with mock.patch.object(gen.os, "replace", side_effect=SystemExit(143)):
                with self.assertRaises(SystemExit):
                    gen.write_atomic(motd, "new motd\n")
            self.assertEqual(motd.read_text(), "old complete motd\n")
            self.assertEqual(sorted(os.listdir(d)), ["motd"])
            gen.write_atomic(motd, "new motd\n")
            self.assertEqual((motd.read_text(), stat.S_IMODE(motd.stat().st_mode)), ("new motd\n", 0o640))
            # A link at the name is replaced, never written through.
            victim = d / "victim"
            victim.write_text("v\n")
            link = d / "uptime"
            link.symlink_to(victim)
            gen.write_atomic(link, "1 1\n")
            self.assertEqual((victim.read_text(), link.is_symlink()), ("v\n", False))
            # SIGTERM becomes SystemExit, so the cleanup above runs.
            old = signal.signal(signal.SIGTERM, gen._terminate)
            try:
                with self.assertRaises(SystemExit) as caught:
                    os.kill(os.getpid(), signal.SIGTERM)
                    time.sleep(1)
                self.assertEqual(caught.exception.code, 128 + signal.SIGTERM)
            finally:
                signal.signal(signal.SIGTERM, old)
            # SIGKILL leftovers: only temps older than any run are removed.
            stale, fresh = d / ".motd.persona-stale", d / ".motd.persona-fresh"
            for p in (stale, fresh):
                p.write_text("x")
            os.utime(stale, (time.time() - 3600,) * 2)
            gen.remove_stale_temps(d, "motd")
            self.assertEqual((stale.exists(), fresh.exists()), (False, True))
            pstale, pfresh = d / ".fs.pickle.persona-stale", d / ".fs.pickle.persona-fresh"
            for p in (pstale, pfresh):
                p.write_text("x")
            os.utime(pstale, (time.time() - 3600,) * 2)
            shardlure.remove_stale_pickle_temps(d)
            self.assertEqual((pstale.exists(), pfresh.exists()), (False, True))
        # Both steps sweep on every run.
        with tempfile.TemporaryDirectory() as tmp:
            home = regen_tree(Path(tmp))
            left = [home / "honeyfs/etc/.motd.persona-killed", home / "src/cowrie/data/.fs.pickle.persona-killed"]
            for p in left:
                p.write_text("partial")
                os.utime(p, (time.time() - 3600,) * 2)
            for _, argv in prestart_commands(self.render(home)):
                proc = subprocess.run(argv, capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual([p.exists() for p in left], [False, False])
            names = [p.name for p in home.rglob("*") if ".persona-" in p.name]
            self.assertEqual(names, [])

    def test_regen_copy_is_the_scripts_the_steps_need(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = regen_tree(Path(tmp))
            lib = regen_lib(home)
            names = sorted(p.name for p in lib.iterdir())
            self.assertEqual(names, sorted(shardlure.PERSONA_REGEN_FILES))
            # Readable by the account, writable by nobody but its owner.
            self.assertEqual(stat.S_IMODE(lib.stat().st_mode), 0o755)
            for p in lib.iterdir():
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o644, p.name)
            self.assertFalse((home / shardlure.LEGACY_PERSONA_REGEN_DIR).exists())
        # Every writer uses the same location, and apply-stealth.sh installs
        # it through shardlure.py (same file list, same checks) instead of cp.
        default = "/usr/local/lib/shardlure/persona"
        self.assertEqual(str(shardlure.PERSONA_REGEN_LIB), os.environ.get("SHARDLURE_PERSONA_LIB") or default)
        installer = (Path(shardlure.ROOT) / "scripts/install.sh").read_text()
        self.assertIn('regen="${SHARDLURE_PERSONA_LIB:-' + default + '}"', installer)

    def test_root_never_follows_a_symlink_where_the_old_copy_went(self):
        # Task 8 review I-1: the copy used to be root's copyfile/cp into the
        # cowrie-owned COWRIE_HOME/shardlure-persona, following whatever the
        # account planted there. Plant both shapes: the directory itself as a
        # symlink, and a file symlink inside a real directory.
        for shape in ("dir-link", "file-link"):
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as tmp:
                home = regen_tree(Path(tmp))
                victim_dir = Path(tmp) / "victim"
                victim_dir.mkdir()
                victim = victim_dir / "shardlure.py"
                victim.write_text("root-owned original\n")
                legacy = home / shardlure.LEGACY_PERSONA_REGEN_DIR
                if shape == "dir-link":
                    legacy.symlink_to(victim_dir)
                else:
                    legacy.mkdir()
                    for name in shardlure.PERSONA_REGEN_FILES:
                        (legacy / name).symlink_to(victim)
                with (mock.patch.object(shardlure, "COWRIE_HOME", home),
                      mock.patch.object(shardlure, "PERSONA_REGEN_LIB", regen_lib(home))):
                    shardlure.deploy_persona_regen()
                self.assertEqual(victim.read_text(), "root-owned original\n")
                self.assertEqual(sorted(p.name for p in victim_dir.iterdir()), ["shardlure.py"])
                self.assertFalse(os.path.lexists(legacy))
                self.assertEqual((regen_lib(home) / "shardlure.py").read_bytes(),
                                 shardlure.PERSONA_REGEN_FILES["shardlure.py"].read_bytes())

    def test_regen_lib_refuses_a_location_another_account_can_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = regen_tree(Path(tmp))
            shared = Path(tmp) / "shared"
            shared.mkdir()
            shared.chmod(0o777)  # not sticky: anyone could swap the next name
            with (mock.patch.object(shardlure, "COWRIE_HOME", home),
                  mock.patch.object(shardlure, "PERSONA_REGEN_LIB", shared / "persona"),
                  mock.patch.object(shardlure, "die", side_effect=SystemExit) as died):
                with self.assertRaises(SystemExit):
                    shardlure.deploy_persona_regen()
            self.assertIn("replaceable", died.call_args[0][0])
            self.assertFalse((shared / "persona").exists())

    def test_regen_lib_replaces_a_link_never_its_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = regen_tree(Path(tmp))
            victim = Path(tmp) / "victim"
            victim.write_text("original\n")
            target = regen_lib(home) / "shardlure.py"
            target.unlink()
            target.symlink_to(victim)
            with (mock.patch.object(shardlure, "COWRIE_HOME", home),
                  mock.patch.object(shardlure, "PERSONA_REGEN_LIB", regen_lib(home))):
                shardlure.deploy_persona_regen()
            self.assertEqual(victim.read_text(), "original\n")
            self.assertFalse(target.is_symlink())

    def deployed_lib(self, tmp: str) -> Path:
        """The default layout under tmp: .../usr/local/lib/shardlure/persona."""
        lib = Path(tmp) / "usr/local/lib/shardlure/persona"
        home = Path(tmp) / "data/cowrie"
        home.mkdir(parents=True)
        with (mock.patch.object(shardlure, "COWRIE_HOME", home),
              mock.patch.object(shardlure, "PERSONA_REGEN_LIB", lib)):
            shardlure.deploy_persona_regen()
        self.assertEqual(sorted(p.name for p in lib.iterdir()), sorted(shardlure.PERSONA_REGEN_FILES))
        return lib

    def test_uninstall_removes_the_regen_lib_and_its_empty_parent(self):
        # Task 9: uninstall left /usr/local/lib/shardlure/persona behind.
        with tempfile.TemporaryDirectory() as tmp:
            lib = self.deployed_lib(tmp)
            (lib / ".shardlure-write-0123abcd").write_bytes(b"interrupted temp")
            with mock.patch.object(shardlure, "PERSONA_REGEN_LIB", lib):
                self.assertEqual(shardlure.remove_persona_regen(), [])
                self.assertFalse(os.path.lexists(lib))
                self.assertFalse(os.path.lexists(lib.parent))
                self.assertTrue((Path(tmp) / "usr/local/lib").is_dir())
                # Idempotent: a second uninstall finds nothing to do.
                self.assertEqual(shardlure.remove_persona_regen(), [])

    def test_uninstall_keeps_what_the_installer_did_not_create(self):
        with tempfile.TemporaryDirectory() as tmp:
            lib = self.deployed_lib(tmp)
            (lib / "operator-notes.txt").write_text("mine\n")
            sibling = lib.parent / "other-tool"
            sibling.mkdir()
            with mock.patch.object(shardlure, "PERSONA_REGEN_LIB", lib):
                kept = shardlure.remove_persona_regen()
            self.assertEqual(kept, [str(lib / "operator-notes.txt")])
            self.assertEqual([p.name for p in lib.iterdir()], ["operator-notes.txt"])
            self.assertTrue(sibling.is_dir())
            # Our files gone, the foreign one kept, so lib stays: and with an
            # empty lib but a foreign sibling, the shardlure parent stays.
            (lib / "operator-notes.txt").unlink()
            with mock.patch.object(shardlure, "PERSONA_REGEN_LIB", lib):
                self.assertEqual(shardlure.remove_persona_regen(), [str(lib.parent)])
            self.assertFalse(os.path.lexists(lib))
            self.assertTrue(sibling.is_dir())

    def test_uninstall_follows_no_symlink_in_the_regen_lib(self):
        with tempfile.TemporaryDirectory() as tmp:
            victim_dir = Path(tmp) / "victim"
            victim_dir.mkdir()
            victim = victim_dir / "shardlure.py"
            victim.write_text("original\n")
            # A link at a managed name, and a hard link to a foreign file.
            lib = self.deployed_lib(tmp)
            (lib / "shardlure.py").unlink()
            (lib / "shardlure.py").symlink_to(victim)
            (lib / "ssh_transition.py").unlink()
            os.link(victim, lib / "ssh_transition.py")
            with mock.patch.object(shardlure, "PERSONA_REGEN_LIB", lib):
                kept = shardlure.remove_persona_regen()
            self.assertEqual(sorted(kept), [str(lib / "shardlure.py"), str(lib / "ssh_transition.py")])
            self.assertEqual(victim.read_text(), "original\n")
            self.assertTrue((lib / "shardlure.py").is_symlink())
            # The directory itself as a symlink: neither it nor its target is touched.
            link = Path(tmp) / "linked/persona"
            link.parent.mkdir()
            link.symlink_to(victim_dir)
            with mock.patch.object(shardlure, "PERSONA_REGEN_LIB", link):
                self.assertEqual(shardlure.remove_persona_regen(), [f"{link} (not a directory)"])
            self.assertTrue(link.is_symlink())
            self.assertEqual(sorted(p.name for p in victim_dir.iterdir()), ["shardlure.py"])

    def test_uninstall_refuses_a_regen_lib_another_account_can_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            lib = self.deployed_lib(tmp)
            lib.chmod(0o777)  # not sticky: refused, nothing deleted
            with mock.patch.object(shardlure, "PERSONA_REGEN_LIB", lib):
                kept = shardlure.remove_persona_regen()
            self.assertEqual(len(kept), 1)
            self.assertIn("replaceable", kept[0])
            self.assertEqual(sorted(p.name for p in lib.iterdir()), sorted(shardlure.PERSONA_REGEN_FILES))

    def test_every_uninstall_removes_the_regen_lib_after_the_services(self):
        for argv in (["shardlure", "uninstall"], ["shardlure", "uninstall", "--purge"]):
            with self.subTest(argv=argv), tempfile.TemporaryDirectory() as tmp:
                calls = []
                with (mock.patch.object(shardlure, "need_root"),
                      mock.patch.object(shardlure, "validate_purge_target"),
                      mock.patch.object(shardlure, "installation_state"),
                      mock.patch.object(shardlure, "BIN_DIR", Path(tmp)),
                      mock.patch.object(shardlure, "DATA_DIR", Path(tmp) / "absent-data"),
                      mock.patch.object(shardlure, "load_ports_from_config", return_value=(2222, 2200, 8080)),
                      mock.patch.object(shardlure, "restore_sshd", side_effect=lambda: calls.append("ssh") or {2200}),
                      mock.patch.object(shardlure, "remove_services", side_effect=lambda: calls.append("units")),
                      mock.patch.object(shardlure, "remove_persona_regen", side_effect=lambda: calls.append("regen") or []),
                      mock.patch.object(shardlure, "remove_firewall_rules"),
                      mock.patch.object(shardlure, "log"),
                      mock.patch("builtins.print"),
                      mock.patch.object(sys, "argv", argv)):
                    shardlure.cmd_uninstall()
                self.assertEqual(calls, ["ssh", "units", "regen"])

    def test_root_runs_the_persona_steps_as_cowrie_over_its_tree(self):
        # Task 8 review m-3: root ran gen-time-persona (and persona-fs) over
        # the cowrie-owned honeyfs/share, writing through any symlink the
        # account planted. Over a tree another account owns, both now run as
        # cowrie from the root-owned copy, like the unit; root runs them only
        # over a tree root owns (the fresh install).
        if os.geteuid() == 0:
            # Under real root (a container, the OSS Scanner image) the fixture
            # tree is root-owned, so the drop is correctly not taken.
            self.skipTest("needs a non-root owner for the fixture tree")
        with tempfile.TemporaryDirectory() as tmp:
            home = regen_tree(Path(tmp))  # owned by the test's (non-root) user
            lib = regen_lib(home)
            calls = []
            fake_run = lambda argv, **k: calls.append(argv) or subprocess.CompletedProcess(argv, 0)  # noqa: E731
            with (mock.patch.object(shardlure, "PERSONA_REGEN_LIB", lib),
                  mock.patch.object(shardlure.os, "geteuid", return_value=0),
                  mock.patch.object(shardlure, "run", side_effect=fake_run),
                  mock.patch.object(shardlure, "log")):
                shardlure.deploy_time_persona(home)
                self.assertEqual(shardlure.cmd_persona_fs(home), 0)
            drop = ["runuser", "-u", shardlure.COWRIE_USER, "--", sys.executable]
            self.assertEqual(calls, [drop + [str(lib / "gen-time-persona.py"), str(home)],
                                     drop + [str(lib / "shardlure.py"), "persona-fs", str(home)]])
            # A root-owned tree (fresh install): root runs the checkout's own copy.
            calls.clear()
            with (mock.patch.object(shardlure, "PERSONA_REGEN_LIB", lib),
                  mock.patch.object(shardlure, "persona_tree_prefix", return_value=[]),
                  mock.patch.object(shardlure, "run", side_effect=fake_run),
                  mock.patch.object(shardlure, "log")):
                shardlure.deploy_time_persona(home)
            self.assertEqual(calls, [[sys.executable,
                                      str(Path(shardlure.ROOT) / "install/persona/gen-time-persona.py"),
                                      str(home)]])
            # No copy to drop to: refuse rather than fall back to root.
            calls.clear()
            shutil.rmtree(lib)
            with (mock.patch.object(shardlure, "PERSONA_REGEN_LIB", lib),
                  mock.patch.object(shardlure.os, "geteuid", return_value=0),
                  mock.patch.object(shardlure, "run", side_effect=fake_run),
                  mock.patch.object(shardlure, "log")):
                shardlure.deploy_time_persona(home)
                self.assertEqual(shardlure.cmd_persona_fs(home), 1)
            self.assertEqual(calls, [])
    def test_install_sh_renders_the_same_prestart(self):
        for override in (None, '/srv/lib "q" $V %n'):
            with self.subTest(override=override), tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp) / 'data "q" $VALUE %n a\'s' / "cowrie"
                env = dict(os.environ, SHARDLURE_INSTALL_SOURCE_ONLY="1", TEST_HOME=str(home),
                           INSTALLER=str(Path(shardlure.ROOT) / "scripts/install.sh"))
                env.pop("SHARDLURE_PERSONA_LIB", None)
                lib = Path("/usr/local/lib/shardlure/persona")
                if override:
                    env["SHARDLURE_PERSONA_LIB"] = override
                    lib = Path(override)
                proc = subprocess.run(
                    ["bash", "-c", 'source "$INSTALLER"; COWRIE_HOME="$TEST_HOME"; '
                     'COWRIE_EXEC="ExecStart=/bin/true"; render_cowrie_service'],
                    env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                lines = [line + "\n" for line in proc.stdout.splitlines() if line.startswith("ExecStartPre=")]
                with mock.patch.object(shardlure, "PERSONA_REGEN_LIB", lib):
                    self.assertEqual("".join(lines), shardlure.persona_regen_prestart(home))
            self.assertIn("User=cowrie\n", proc.stdout)
            self.assertLess(proc.stdout.index("ExecStartPre="), proc.stdout.index("ExecStart="))

    def test_install_sh_starts_cowrie_with_shardlures_twistd_command(self):
        # Cowrie's `cowrie start` launcher hands only positional arguments to
        # twistd, so the `start -n --umask=0027` install.sh used to write died
        # with "unrecognized arguments" and Cowrie never started on an
        # install.sh box. Both installers now run one twistd command.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / 'data "q" $VALUE %n a\'s' / "cowrie"
            env = dict(os.environ, SHARDLURE_INSTALL_SOURCE_ONLY="1", TEST_HOME=str(home),
                       INSTALLER=str(Path(shardlure.ROOT) / "scripts/install.sh"))
            proc = subprocess.run(
                ["bash", "-c", 'source "$INSTALLER"; COWRIE_HOME="$TEST_HOME"; render_cowrie_exec'],
                env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with (mock.patch.object(shardlure, "COWRIE_HOME", home),
                  mock.patch.object(shardlure, "_tailscale_iface", return_value=""),
                  mock.patch.object(shardlure.shutil, "which", return_value="/usr/bin/authbind")):
                unit = shardlure.render_services(22, 8080)["cowrie.service"]
        command = service_command(proc.stdout, "ExecStart")
        self.assertEqual(command, service_command(unit, "ExecStart"))
        self.assertEqual(command[2:], [str(home / "venv/bin/python"), str(home / "venv/bin/twistd"),
                                       "--umask", "0027", "--nodaemon", "--pidfile=", "-l", "-", "cowrie"])
        self.assertNotIn("start", command)
        environment = service_values(proc.stdout, "Environment")
        self.assertEqual(len(environment), 2)
        for assignment in environment:
            self.assertIn(assignment, service_values(unit, "Environment"))

    def test_plant_bait_alias_does_not_touch_an_installed_tree(self):
        with (mock.patch.object(shardlure, "need_root"),
              mock.patch.object(shardlure, "plant_bait_files") as plant,
              mock.patch.object(shardlure, "run") as run,
              mock.patch.object(sys, "argv", ["shardlure.py", "plant-bait"]),
              contextlib.redirect_stderr(io.StringIO()) as error,
              self.assertRaises(SystemExit)):
            shardlure.main()
        self.assertIn("No changes made", error.getvalue())
        plant.assert_not_called()
        run.assert_not_called()


class CowriePythonPreflightTests(unittest.TestCase):
    """Task 8: the pinned Cowrie (v3.1 on) needs Python >= 3.11 (22.04 ships 3.10); both installers
    refuse an older interpreter before changing anything."""

    def test_shardlure_refuses_python_3_10(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            shardlure.require_cowrie_python((3, 10, 12), "/usr/bin/python3")
        self.assertEqual(caught.exception.code, 1)
        message = err.getvalue()
        for part in ("needs Python 3.11 or newer", "Python 3.10.12 (/usr/bin/python3)",
                     "Ubuntu 22.04 ships 3.10", "Nothing was changed"):
            self.assertIn(part, message)

    def test_shardlure_accepts_python_3_11_and_newer(self):
        for version in ((3, 11, 0), (3, 12, 3), (3, 14, 0), (4, 0, 0)):
            with self.subTest(version=version):
                shardlure.require_cowrie_python(version, "/usr/bin/python3")
        shardlure.require_cowrie_python()  # the interpreter running these tests

    def test_run_checks_python_before_changing_anything(self):
        calls = []
        def refuse():
            calls.append("python")
            raise SystemExit(1)
        with (mock.patch.object(shardlure, "need_root", side_effect=lambda: calls.append("root")),
              mock.patch.object(shardlure, "require_cowrie_python", side_effect=refuse),
              mock.patch.object(shardlure, "install_deps", side_effect=lambda: calls.append("deps")),
              mock.patch.object(shardlure, "validate_existing_accounts", side_effect=lambda: calls.append("accounts")),
              mock.patch.object(shardlure, "validate_installation", side_effect=lambda: calls.append("install"))):
            with self.assertRaises(SystemExit):
                shardlure.cmd_run()
        self.assertEqual(calls, ["root", "python"])
        with mock.patch.object(shardlure, "require_cowrie_python", side_effect=refuse), \
                mock.patch.object(shardlure, "ensure_cowrie_checkout") as checkout:
            with self.assertRaises(SystemExit):
                shardlure.install_cowrie(2222)
        checkout.assert_not_called()

    def run_install_sh(self, python_stub: str | None, cowrie: str = "1"):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.environ["PATH"]
            if python_stub is not None:
                stub = Path(tmp) / "python3"
                stub.write_text(python_stub)
                stub.chmod(0o755)
                path = f"{tmp}:{path}"
            return subprocess.run(
                ["bash", "-c", f'source "$INSTALLER"; COWRIE={cowrie}; require_cowrie_python; echo passed'],
                env=dict(os.environ, SHARDLURE_INSTALL_SOURCE_ONLY="1", PATH=path,
                         INSTALLER=str(Path(shardlure.ROOT) / "scripts/install.sh")),
                capture_output=True, text=True, timeout=30)

    def test_install_sh_refuses_python_3_10(self):
        # The stub answers as 22.04's python3 does to the preflight's program:
        # its version, then exit 1 (sys.exit(True)).
        proc = self.run_install_sh("#!/bin/sh\necho 3.10.12\nexit 1\n")
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("passed", proc.stdout)
        for part in ("needs Python 3.11 or newer", "python3 is 3.10.12", "Ubuntu 22.04 ships 3.10",
                     "--no-cowrie", "Nothing was changed"):
            self.assertIn(part, proc.stderr)

    def test_install_sh_accepts_python_3_11_and_skips_without_cowrie(self):
        proc = self.run_install_sh(None)  # the real python3 (>= 3.11 here)
        self.assertEqual((proc.returncode, proc.stdout), (0, "passed\n"), proc.stderr)
        proc = self.run_install_sh("#!/bin/sh\necho 3.11.0\nexit 0\n")
        self.assertEqual((proc.returncode, proc.stdout), (0, "passed\n"), proc.stderr)
        proc = self.run_install_sh("#!/bin/sh\nexit 99\n", cowrie="0")
        self.assertEqual((proc.returncode, proc.stdout), (0, "passed\n"), proc.stderr)

    def test_install_sh_preflight_runs_the_check_before_any_change(self):
        script = (Path(shardlure.ROOT) / "scripts/install.sh").read_text()
        body = script[script.index("preflight_installation() {"):]
        body = body[:body.index("\n}\n")]
        self.assertIn("\n  require_cowrie_python\n", body)
        main = script[script.index("# -- parse CLI overrides"):]
        self.assertLess(main.index("\npreflight_installation\n"), main.index("apt-get"))


class PersonaMaintenanceTests(unittest.TestCase):
    """Check the safety boundaries of persona maintenance entry points."""

    def test_deprecated_scripts_do_not_run_privileged_commands(self):
        root = Path(shardlure.ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            home = tmp / "cowrie"
            (home / "etc").mkdir(parents=True)
            cfg = home / "etc/cowrie.cfg"
            cfg.write_text("[ssh]\nlisten_endpoints = tcp:2022:interface=127.0.0.1\n")
            key = home / "key"
            key.write_text("existing test key")
            sudo = tmp / "sudo"
            sudo.write_text("#!/bin/sh\nprintf invoked > \"$AUDIT_MARKER\"\nexit 97\n")
            sudo.chmod(0o755)
            marker = tmp / "sudo-called"
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}",
                       HOME=str(tmp), COWRIE_HOME=str(home), PERSONA_DIR=str(root / "install/persona"),
                       AUDIT_MARKER=str(marker))
            for name in ("apply-stealth.sh", "vps-finish.sh"):
                with self.subTest(name=name):
                    proc = subprocess.run(["bash", str(root / "scripts" / name)], env=env,
                                          capture_output=True, text=True, timeout=10)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn("No changes made", proc.stderr)
                    self.assertFalse(marker.exists())
                    self.assertEqual(cfg.read_text(), "[ssh]\nlisten_endpoints = tcp:2022:interface=127.0.0.1\n")
                    self.assertEqual(key.read_text(), "existing test key")

    def test_persona_fs_finds_the_pickle_the_cfg_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "cowrie $x"
            (home / "etc").mkdir(parents=True)
            (home / "custom").mkdir()
            (home / "custom/fs.pickle").write_bytes(b"x")
            (home / "etc/cowrie.cfg").write_text(
                "[shell]\nfilesystem = " + shardlure.cowrie_cfg_value(home / "custom/fs.pickle") + "\n")
            self.assertEqual(shardlure.cowrie_fs_pickles(home), [home / "custom/fs.pickle"])
            self.assertEqual(shardlure.cowrie_fs_pickles(Path(tmp) / "none"), [])


class PersonaUsersTests(unittest.TestCase):
    """honeyfs/etc/{passwd,group,shadow,gshadow}: the 22.04 cloud image's
    accounts, cloud-init's ubuntu and the persona's deploy, no phil."""

    ETC = Path(shardlure.ROOT) / "install/persona/honeyfs/etc"

    def rows(self, name):
        text = (self.ETC / name).read_text(encoding="ascii")  # Cowrie reads ASCII
        return [line.split(":") for line in text.splitlines()]

    def test_no_stock_cowrie_user(self):
        for name in ("passwd", "group", "shadow", "gshadow"):
            with self.subTest(file=name):
                self.assertNotIn("phil", (self.ETC / name).read_text())

    def test_persona_users_match_their_homes(self):
        users = {r[0]: r for r in self.rows("passwd")}
        for home, uid, gid in shardlure.PERSONA_HOMES:
            name = home.rsplit("/", 1)[1]
            with self.subTest(user=name):
                self.assertEqual(users[name][2:4], [str(uid), str(gid)])
                self.assertEqual(users[name][5:], [home, "/bin/bash"])
        expected = (Path(shardlure.ROOT) / "scripts/behaviour/expected/home-users.out").read_text()
        for name in ("ubuntu", "deploy"):
            self.assertIn(":".join(users[name]) + "\n", expected)

    def test_password_login_users_are_not_locked(self):
        # Review m-5: the userdb admits ubuntu and deploy by password, so a
        # locked `!` in shadow contradicts the login the attacker just made.
        # Their hashes are yescrypt of random, discarded passwords.
        shadow = {r[0]: r[1] for r in self.rows("shadow")}
        for user in ("root", "ubuntu", "deploy"):
            with self.subTest(user=user):
                self.assertTrue(shadow[user].startswith("$y$j9T$"), shadow[user])
        self.assertEqual(len({shadow[u] for u in ("root", "ubuntu", "deploy")}), 3)

    def test_files_agree_with_each_other(self):
        passwd, shadow = self.rows("passwd"), self.rows("shadow")
        group, gshadow = self.rows("group"), self.rows("gshadow")
        self.assertTrue(all(len(r) == 7 for r in passwd))
        self.assertEqual([r[0] for r in passwd], [r[0] for r in shadow])
        self.assertEqual([r[0] for r in group], [r[0] for r in gshadow])
        self.assertEqual({r[0]: r[3] for r in group}, {r[0]: r[3] for r in gshadow})
        gids = {r[0]: int(r[2]) for r in group}
        self.assertTrue({int(r[3]) for r in passwd} <= set(gids.values()))
        crontab = next(gid for path, _, _, gid, _ in shardlure.PERSONA_FS_FILES
                       if path == "/usr/bin/crontab")
        self.assertEqual(gids["crontab"], crontab)
        # cloud-init's default_user groups.
        for g in ("adm", "sudo", "lxd", "netdev"):
            self.assertIn("ubuntu", {r[0]: r[3] for r in group}[g].split(","))


class PersonaTxtcmdTests(unittest.TestCase):
    """txtcmds (payload-yield Phase B Task 7)."""

    TXTCMDS = Path(shardlure.ROOT) / "install/persona/txtcmds"

    def test_df_answers_on_both_usr_merged_paths(self):
        # PATH finds /usr/bin/df first; the stub used to sit at bin/df only,
        # so `df -h` ran the pickle's ELF node ("cannot execute binary file").
        self.assertEqual((self.TXTCMDS / "usr/bin/df").read_bytes(),
                         (self.TXTCMDS / "bin/df").read_bytes())

    def test_df_is_the_h_form_with_root_on_line_two(self):
        # Task 1 ruling: `df -h | head -n 2 | awk 'FNR == 2 {print $2;}'` is
        # 95G, the root fs's 99014048 1K-blocks under df's ceiling rounding
        # (94.43 GiB, the motd's "94.43GB").
        lines = (self.TXTCMDS / "usr/bin/df").read_text().splitlines()
        self.assertEqual(lines[0], "Filesystem      Size  Used Avail Use% Mounted on")
        self.assertEqual(lines[1].split(), ["/dev/sda1", "95G", "58G", "32G", "65%", "/"])
        self.assertEqual(-(-99014048 // (1024 * 1024)), 95)
        expected = Path(shardlure.ROOT) / "scripts/behaviour/expected"
        self.assertEqual((expected / "df-h-awk.out").read_text(), "95G\n")
        self.assertEqual((expected / "bin-df-h.out").read_text().splitlines(), lines[:2])

    def test_deploy_removes_a_retired_stub_left_by_an_older_deploy(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "cowrie"
            stale = home / "share/cowrie/txtcmds/bin/uname"
            stale.parent.mkdir(parents=True)
            stale.write_text("Linux static\n")
            with mock.patch.object(shardlure, "COWRIE_HOME", home), \
                    mock.patch.object(shardlure, "log"):
                shardlure.deploy_txtcmds()
            self.assertFalse(stale.exists())
            self.assertTrue((home / "share/cowrie/txtcmds/usr/bin/df").is_file())


def stat_mode(path: Path) -> int:
    return path.stat().st_mode & 0o7777


if __name__ == "__main__":
    unittest.main()
