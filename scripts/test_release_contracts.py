import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.test_shardlure import (
    check_service_unit, daemon_fixture, run_service_prestart, service_command, service_values, tailscale_fixture,
)


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_SCRIPT_PATH = ROOT / "scripts" / "publish-release.sh"
INSTALLER_PATH = ROOT / "scripts" / "install.sh"
COWRIE_PIN_PATH = ROOT / "install" / "cowrie.commit"
EXAMPLE_CONFIG_PATH = ROOT / "shardlure.yaml.example"
README_PATH = ROOT / "README.md"
PRODUCT_PATH = ROOT / "PRODUCT.md"


class ReleaseContractTests(unittest.TestCase):
    def _safety_fixture(self, root: Path) -> dict[str, str]:
        """Real descriptor operations; fake only NSS and privileged commands."""
        helper = root / "fixture-safety.py"
        units = root / "fixture-units"
        units.mkdir(mode=0o700, exist_ok=True)
        helper.write_text(
            "import os,pwd,subprocess,sys\n"
            f"sys.path.insert(0,{str(ROOT)!r})\n"
            "from scripts import installer_safety as s\n"
            "def account(name):\n"
            " return pwd.struct_passwd((name,'x',os.getuid(),os.getgid(),'',os.environ['TEST_DATA'],'/bin/false'))\n"
            "s.validate_accounts=lambda *a,**kw: {'shardlure':account('shardlure'),'cowrie':account('cowrie')}\n"
            "s.pwd.getpwnam=account\n"
            "def fake_run(args,**kwargs):\n"
            " assert args[0] in ('systemctl','useradd','usermod'), 'unexpected host command refused'\n"
            " return subprocess.CompletedProcess(args,0,'inactive\\n' if 'systemctl'==args[0] else '', '')\n"
            "s.subprocess.run=fake_run\n"
            "raise SystemExit(s.main())\n"
        )
        return {"INSTALL_SAFETY_HELPER": str(helper), "SHARDLURE_SYSTEMD_DIR": str(units)}

    def test_install_sh_caps_cowrie_downloads(self):
        script = (Path(__file__).resolve().parent / "install.sh").read_text()
        block = script[script.index("# managed by shardlure install.sh"):]
        self.assertIn("[honeypot]\ndownload_limit_size = 52428800", block[:600])

    def test_release_readiness_cannot_accept_the_dashboard_alone(self):
        proc = subprocess.run(["bash", "-c", 'source "$INSTALLER"; systemctl() { [[ "$*" == *shardlure-live.service* ]]; }; require_active_units shardlure-live.service cowrie.service'],
                              capture_output=True, text=True,
                              env=dict(os.environ, SHARDLURE_INSTALL_SOURCE_ONLY="1", INSTALLER=str(INSTALLER_PATH)))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cowrie.service", proc.stderr)

    def test_fresh_install_keeps_external_geoip_off(self):
        shell = INSTALLER_PATH.read_text()
        start = shell.index('cat > "$DL_CONFIG" <<YAML')
        self.assertIn("geoip:\n  enabled: false\n  insecure_http: false\n",
                      shell[start:shell.index("\nYAML\n", start) + 1])
        with tempfile.TemporaryDirectory() as tmp:
            from scripts import shardlure
            data = Path(tmp) / "data"
            config = data / "shardlure.yaml"
            with mock.patch.multiple(shardlure, DATA_DIR=data, CONFIG_FILE=config):
                shardlure.write_config(["127.0.0.1"], 2222, 22, 8080)
            self.assertIn("geoip:\n  enabled: false\n  insecure_http: false\n", config.read_text())

    def test_release_account_conflict_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            getent = root / "getent"
            getent.write_text('#!/bin/sh\ncase "$1" in passwd) echo "shardlure:x:123:123::/unrelated/home:/usr/sbin/nologin";; group) echo "shardlure:x:123:";; esac\n')
            getent.chmod(0o755)
            result = subprocess.run(["bash", "-c", 'source "$INSTALLER"; DATA_DIR=/srv/inert; COWRIE=0; validate_existing_accounts'],
                env=dict(os.environ, SHARDLURE_INSTALL_SOURCE_ONLY="1", INSTALLER=str(INSTALLER_PATH), PATH=str(root)+":/usr/bin:/bin"), capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("account conflicts", result.stderr)

    def test_release_service_paths_are_literal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / 'data "quote" $VALUE %n apostrophe\'s \\ back'
            data.mkdir()
            executable = daemon_fixture(data)
            result = subprocess.run(
                ["bash", "-c", 'source "$INSTALLER"; DATA_DIR="$TEST_DATA"; DEST="$TEST_DEST"; COWRIE=1; COWRIE_HOME="$DATA_DIR/cowrie"; COWRIE_LOG="$COWRIE_HOME/cowrie.json"; DASH_PORT=8080; DASH_TOKEN=inert; TSIP=; render_live_service'],
                env=dict(os.environ, SHARDLURE_INSTALL_SOURCE_ONLY="1", INSTALLER=str(INSTALLER_PATH), TEST_DATA=str(data), TEST_DEST=str(executable)),
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            args = service_command(result.stdout, "ExecStart")
            executed = subprocess.run(args, capture_output=True, text=True, check=True)
            self.assertEqual(executed.stdout.splitlines(), ["live", "127.0.0.1:8080", "--cowrie=" + str(data / "cowrie/cowrie.json")])

    def test_installer_publishes_share_units_and_gates_the_timer(self) -> None:
        """The share cadence ships as units, and enabling it stays opt-in.

        Without a cadence, captures sit until an operator remembers and
        MalwareBazaar's 10-day freshness rule expires the oldest; with an
        unconditional enable, a fresh install starts posting to abuse.ch under
        the operator's account without being asked. Both halves are asserted.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "share-data"
            data.mkdir()
            executable = daemon_fixture(data)
            result = subprocess.run(
                ["bash", "-c",
                 'source "$INSTALLER"; DATA_DIR="$TEST_DATA"; DEST="$TEST_DEST"; '
                 'render_share_service bazaar 10; echo "---TARGET---"; '
                 'render_share_target; echo "---TIMER---"; render_share_timer'],
                env=dict(os.environ, SHARDLURE_INSTALL_SOURCE_ONLY="1",
                         INSTALLER=str(INSTALLER_PATH), TEST_DATA=str(data),
                         TEST_DEST=str(executable)),
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            service, rest = result.stdout.split("---TARGET---", 1)
            target, timer = rest.split("---TIMER---", 1)

            check_service_unit(self, root, service)
            self.assertIn("Type=oneshot", service)
            self.assertIn("User=shardlure", service)
            self.assertIn("ConditionPathExists=" + str(data / "shardlure.db"), service)
            executed = subprocess.run(service_command(service, "ExecStart"),
                                      capture_output=True, text=True, check=True)
            self.assertEqual(executed.stdout.splitlines(), ["share", "bazaar", "--limit", "10"])

            for provider in ("bazaar", "urlhaus", "threatfox"):
                self.assertIn(f"shardlure-share-{provider}.service", target)
            self.assertIn("OnCalendar=*-*-* 00/6:20:00", timer)
            self.assertIn("Unit=shardlure-share.target", timer)
            self.assertIn("WantedBy=timers.target", timer)

            installer = INSTALLER_PATH.read_text(encoding="utf-8")
            self.assertIn('SHARE_TIMER="${SHARE_TIMER:-0}"', installer)
            self.assertIn("--share-timer)", installer)
            enable_block = installer[installer.index('systemctl enable "${UNITS[@]}"'):]
            self.assertIn("SHARE_TIMER", enable_block[:400],
                          "the share timer must be enabled conditionally, never by default")

    def test_release_binds_restored_tag_to_the_tested_event_commit(self):
        workflow = WORKFLOW_PATH.read_text()
        restore = workflow.index("- name: Restore annotated tag object")
        comparison = 'test "$(git rev-parse "refs/tags/${GITHUB_REF_NAME}^{commit}")" = "$GITHUB_SHA"'
        self.assertIn(comparison, workflow[restore:workflow.index("- name: Download all artifacts", restore)])

    def test_release_downloads_require_https_and_ignore_curl_config(self):
        proc = subprocess.run(["bash", "-c", 'source "$INSTALLER"; curl() { printf "%s\\n" "$@"; }; release_curl https://example.invalid/fixture'],
                              env=dict(os.environ, SHARDLURE_INSTALL_SOURCE_ONLY="1", INSTALLER=str(INSTALLER_PATH)),
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        flags = proc.stdout.splitlines()
        self.assertEqual(flags[0], "--disable")
        self.assertEqual(flags[flags.index("--proto") + 1], "=https")
        self.assertEqual(flags[flags.index("--proto-redir") + 1], "=https")

    def test_bundle_is_verified_before_the_pin_or_scripts_are_extracted(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            asset = root / "fixture.tar.gz"
            subprocess.run(["git", "archive", "--format=tar.gz", f"--output={asset}", "HEAD", "--",
                            "install/cowrie.commit", "install/persona/apply-patches.py", "install/persona/patches"],
                           cwd=ROOT, check=True)
            stage = root / "stage"
            stage.mkdir()
            sums = root / "SHA256SUMS"
            command = ("source \"$INSTALLER\"; curl() { cp \"$FIXTURE\" \"${@: -1}\"; }; "
                       "stage_release_cowrie_bundle; resolve_cowrie_commit; printf '%s\\n' \"$COWRIE_COMMIT\"")
            env = dict(os.environ, SHARDLURE_INSTALL_SOURCE_ONLY="1", INSTALLER=str(INSTALLER_PATH),
                       DL_SUMS=str(sums), COWRIE_BUNDLE_DIR=str(stage), FIXTURE=str(asset), TAG="vfixture",
                       COWRIE_BRANCH="")
            sums.write_text("0" * 64 + "  cowrie-safety.tar.gz\n")
            result = subprocess.run(["bash", "-c", command], env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("checksum mismatch", result.stderr)
            self.assertFalse((stage / "install").exists())
            sums.write_text(hashlib.sha256(asset.read_bytes()).hexdigest() + "  cowrie-safety.tar.gz\n")
            result = subprocess.run(["bash", "-c", command], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(COWRIE_PIN_PATH.read_text().strip(), result.stdout.splitlines())
            committed = subprocess.check_output(
                ["git", "show", "HEAD:install/persona/apply-patches.py"], cwd=ROOT)
            self.assertEqual((stage / "install/persona/apply-patches.py").read_bytes(), committed)
            self.assertEqual({p.name: p.read_bytes() for p in (stage / "install/persona/patches").glob("*.py")},
                             {p.name: p.read_bytes() for p in (ROOT / "install/persona/patches").glob("*.py")})
            result = subprocess.run(["bash", "-c", command], env=dict(env, COWRIE_BRANCH="1" * 40),
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match the release patch bundle", result.stderr)

    def test_release_installer_and_ci_use_the_same_patch_manifest(self):
        import ast

        installer = INSTALLER_PATH.read_text()
        self.assertIn('python3 -I "$COWRIE_BUNDLE_DIR/install/persona/apply-patches.py" "$1"', installer)
        self.assertNotIn('raw.githubusercontent.com/$REPO/$TAG/install/', installer)
        self.assertIn('checkout_fresh_cowrie apply_cowrie_release_patches', installer)
        staged = installer.index('"$patch_checkout" "$cowrie_staging"')
        self.assertLess(staged, installer.index('mv -T --no-clobber', staged))
        self.assertIn('installer_safety.py cowrie-safety.tar.gz > SHA256SUMS', WORKFLOW_PATH.read_text())
        stage = installer.index("  stage_release_cowrie_bundle\n")
        self.assertLess(stage, installer.index("initialize_data_paths\n", stage))

        tree = ast.parse((ROOT / "install/persona/apply-patches.py").read_text())
        patches = next(
            ast.literal_eval(node.value) for node in tree.body
            if isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "PATCHES"
        )
        check_script = (ROOT / "scripts/check-cowrie-patches.sh").read_text()
        for name in patches:
            with self.subTest(patch=name):
                self.assertIn(f'"$ROOT/install/persona/patches/{name}"', check_script,
                              "every active patch must be in check-cowrie-patches.sh's arg loop")

    def test_every_shipped_patch_is_active(self) -> None:
        # A patch file left out of PATCHES is never applied, yet it still ships
        # and reads as live hardening (grep-case-insensitive sat parked like
        # that from Task 2 until Task 4 replaced it with grep-options). Each
        # active patch also needs the OLD constant check-cowrie-patches.sh's
        # drift fixture reads.
        import ast  # noqa: PLC0415

        tree = ast.parse((ROOT / "install/persona/apply-patches.py").read_text())
        patches = next(
            ast.literal_eval(node.value) for node in tree.body
            if isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "PATCHES"
        )
        shipped = sorted(p.name for p in (ROOT / "install/persona/patches").glob("*.py"))
        self.assertEqual(sorted(patches), shipped)
        self.assertEqual(len(set(patches)), len(patches))
        for name in patches:
            with self.subTest(patch=name):
                body = ast.parse((ROOT / "install/persona/patches" / name).read_text()).body
                names = {n.targets[0].id for n in body if isinstance(n, ast.Assign)
                         and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)}
                self.assertIn("OLD", names)
                self.assertIn("NEW", names)

    def test_w_reads_its_admin_session_from_last_persona(self) -> None:
        # uptime-loadavg's w imports last-persona's helpers at run time, so w
        # and last name one login. Nothing checks that import until a session
        # runs w: pin the names and the order here.
        import ast  # noqa: PLC0415
        import re  # noqa: PLC0415

        def constants(name):
            body = ast.parse((ROOT / "install/persona/patches" / name).read_text()).body
            return {n.targets[0].id: n.value.value for n in body if isinstance(n, ast.Assign)
                    and isinstance(getattr(n.targets[0], "id", None), str)
                    and isinstance(n.value, ast.Constant)}

        last = constants("last-persona.py")["NEW"]
        uptime = constants("uptime-loadavg.py")
        who = constants("who-persona.py")["NEW"]
        imported = set()
        # who (who-persona.py, Task 7) reads the same helpers, so who, w and
        # last name one login.
        for block in (uptime["NEW_UPTIME"], uptime["NEW"], who):
            for names in re.findall(r"from cowrie\.commands\.last import ([\w, ]+)", block):
                imported |= {n.strip() for n in names.split(",")}
        self.assertEqual(imported, {"CALLER_TTY", "PERSONA_USER", "admin_session", "caller_has_utmp"})
        for name in imported:
            self.assertRegex(last, rf"(?m)^(def {name}\(|{name} = )")
        self.assertIn("from cowrie.commands.uptime import procps_uptime_line", uptime["NEW"])
        self.assertIn("def procps_uptime_line(", uptime["NEW_UPTIME"])
        tree = ast.parse((ROOT / "install/persona/apply-patches.py").read_text())
        patches = next(
            ast.literal_eval(node.value) for node in tree.body
            if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "PATCHES"
        )
        self.assertLess(patches.index("last-persona.py"), patches.index("uptime-loadavg.py"))
        self.assertLess(patches.index("last-persona.py"), patches.index("who-persona.py"))
        self.assertIn("from cowrie.commands.last import CALLER_TTY, PERSONA_USER, "
                      "admin_session, caller_has_utmp", who)

    def test_lspci_patch_emits_the_persona_txtcmd(self) -> None:
        # One device list, two copies: the registered command (patched) and
        # the txtcmd it shadows. They must never disagree.
        import ast  # noqa: PLC0415

        body = ast.parse((ROOT / "install/persona/patches/lspci-persona.py").read_text()).body
        new = next(n.value.value for n in body if isinstance(n, ast.Assign)
                   and getattr(n.targets[0], "id", "") == "NEW")
        listing = new[new.index('return """') + len('return """'):new.rindex('\\n"""')] + "\n"
        self.assertEqual(listing, (ROOT / "install/persona/txtcmds/usr/bin/lspci").read_text())
        self.assertIn("00:02.0 VGA compatible controller: Cirrus Logic GD 5446\n", listing)

    def test_live_service_is_unprivileged_and_preserves_retention_access(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result, _ = self._run_installer_functions(
                root,
                'DATA_DIR=/srv/shardlure\n'
                'COWRIE_HOME=/srv/shardlure/cowrie\n'
                'COWRIE_LOG=$COWRIE_HOME/var/log/cowrie/cowrie.json\n'
                'COWRIE=1\n'
                'DEST=/usr/local/bin/shardlure\n'
                'render_live_service\n',
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for required in (
                "User=shardlure", "Group=shardlure", "UMask=0077",
                "SupplementaryGroups=systemd-journal cowrie", "ProtectSystem=strict",
                "NoNewPrivileges=true", "CapabilityBoundingSet=\n",
                "MemoryMax=1G", "TasksMax=256", "TimeoutStopSec=45",
                " live 127.0.0.1:8080 ",
            ):
                self.assertIn(required, result.stdout)

            self.assertIn("/srv/shardlure/cowrie", service_values(result.stdout, "ReadOnlyPaths"))
            self.assertIn("/srv/shardlure/cowrie/var/lib/cowrie/downloads", service_values(result.stdout, "ReadWritePaths"))
            self.assertIn("/srv/shardlure/cowrie/var/lib/cowrie/tty", service_values(result.stdout, "ReadWritePaths"))

    def test_no_cowrie_service_needs_neither_cowrie_group_nor_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            executable = daemon_fixture(Path(tmp))
            result, _ = self._run_installer_functions(
                Path(tmp),
                'DATA_DIR=/srv/shardlure\nCOWRIE=0\nDEST="$TEST_DAEMON"\nTSIP=\nrender_live_service\n',
                extra={"TEST_DAEMON": str(executable)},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("SupplementaryGroups=systemd-journal\n", result.stdout)
            self.assertNotIn("ReadOnlyPaths=", result.stdout)
            self.assertNotIn("--cowrie=", result.stdout)
            self.assertNotIn("Wants=cowrie.service", result.stdout)
            self.assertNotIn("ExecStartPre=", result.stdout)
            self.assertNotIn("tailscaled.service", result.stdout)
            started = subprocess.run(service_command(result.stdout, "ExecStart"),
                                     capture_output=True, text=True, check=True)
            self.assertEqual(started.stdout.splitlines(), ["live", "127.0.0.1:8080"])

    def test_tailscale_prestart_executes_resolved_path_and_waits_for_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            executable, env = tailscale_fixture(root)
            result, _ = self._run_installer_functions(
                root,
                'DATA_DIR=/srv/shardlure\nCOWRIE=0\nDEST=/usr/bin/true\n'
                'TSIP=100.64.0.10\nrender_live_service\n',
                extra={"PATH": f"{executable.parent}:{env['PATH']}"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            check_service_unit(self, root, result.stdout)
            for state, status, attempts in (("ready", 0, 1), ("delayed", 0, 3),
                                             ("empty", 1, 30), ("error", 1, 30)):
                with self.subTest(state=state):
                    calls = Path(env["TAILSCALE_CALLS"])
                    calls.unlink(missing_ok=True)
                    ready = run_service_prestart(result.stdout, dict(env, TAILSCALE_STATE=state))
                    self.assertEqual(ready.returncode, status, ready.stderr)
                    self.assertEqual(calls.read_text().splitlines(), ["ip -4"] * attempts)

    def test_tailscale_service_waits_for_address_before_live_start(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            executable, env = tailscale_fixture(Path(tmp))
            result, _ = self._run_installer_functions(
                Path(tmp),
                'DATA_DIR=/srv/shardlure\nCOWRIE=0\nDEST=/usr/local/bin/shardlure\n'
                'TSIP=100.64.0.10\nrender_live_service\n',
                extra={"PATH": f"{executable.parent}:{env['PATH']}"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Wants=network-online.target tailscaled.service", result.stdout)
            self.assertIn("After=network-online.target tailscaled.service", result.stdout)
            self.assertIn("ExecStartPre=/bin/sh -ec", result.stdout)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "requires systemd unit verifier")
    def test_rendered_service_passes_systemd_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result, _ = self._run_installer_functions(
                root,
                'DATA_DIR=/srv/shardlure\nCOWRIE=0\nDEST=/usr/bin/true\nrender_live_service\n',
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            unit = root / "shardlure-live.service"
            unit.write_text(result.stdout)
            checked = subprocess.run(
                ["systemd-analyze", "verify", str(unit)], capture_output=True, text=True,
            )
            self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_runtime_account_migration_is_scoped_and_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            evidence = data / "evidence"
            evidence.mkdir()
            (data / "shardlure.db").write_text("fixture")
            (data / "shardlure.yaml").write_text("fixture")
            unrelated = data / "operator-notes"
            unrelated.write_text("untouched")
            result, _ = self._run_installer_functions(
                root,
                'DATA_DIR="$TEST_DATA"\nCOWRIE=0\n'
                'id() { return 0; }\n'
                'usermod() { printf "usermod %s\\n" "$*"; }\n'
                'chown() { printf "chown %s\\n" "$*"; }\n'
                'prepare_service_account\n',
                extra={"TEST_DATA": str(data), **self._safety_fixture(root)},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((data / "shardlure.db").stat().st_uid, os.getuid())
            self.assertNotIn(str(unrelated), result.stdout)
            self.assertEqual(evidence.stat().st_mode & 0o777, 0o700)
            self.assertEqual((data / "shardlure.db").stat().st_mode & 0o777, 0o600)
            self.assertEqual((data / "shardlure.yaml").stat().st_mode & 0o777, 0o640)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            (data / "evidence").symlink_to(root, target_is_directory=True)
            result, _ = self._run_installer_functions(
                root,
                'DATA_DIR="$TEST_DATA"\nCOWRIE=0\n'
                'id() { printf "MUTATION\\n"; return 0; }\n'
                'prepare_service_account\n',
                extra={"TEST_DATA": str(data), **self._safety_fixture(root)},
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("MUTATION", result.stdout)

    def _git(self, repository: Path, *args: str) -> None:
        subprocess.run(
            ["git", *args],
            cwd=repository,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def _git_stdout(self, repository: Path, *args: str) -> str:
        return subprocess.run(
            ["git", *args],
            cwd=repository,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ).stdout.strip()

    def _cowrie_repository(self, root: Path) -> tuple[Path, str, str]:
        repository = root / "cowrie-source"
        repository.mkdir()
        self._git(repository, "init", "--quiet")
        self._git(repository, "config", "user.name", "Installer Test")
        self._git(repository, "config", "user.email", "installer@example.test")
        tracked = repository / "tracked.txt"
        tracked.write_text("first\n", encoding="utf-8")
        self._git(repository, "add", "tracked.txt")
        self._git(repository, "commit", "--quiet", "-m", "first")
        first = self._git_stdout(repository, "rev-parse", "HEAD")
        tracked.write_text("second\n", encoding="utf-8")
        self._git(repository, "commit", "--quiet", "-am", "second")
        second = self._git_stdout(repository, "rev-parse", "HEAD")
        return repository, first, second

    def _installer_stub_environment(
        self,
        root: Path,
        *,
        curl_body: str = "",
        ambiguous_git_ref: bool = False,
        fail_git_fetch: bool = False,
        extra: dict[str, str] | None = None,
    ) -> tuple[dict[str, str], Path]:
        bin_dir = root / "installer-bin"
        bin_dir.mkdir()
        command_log = root / "installer-commands.jsonl"
        real_git = shutil.which("git")
        self.assertIsNotNone(real_git, "behavioral installer contracts require git")

        git_stub = bin_dir / "git"
        git_stub.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "with open(os.environ['INSTALLER_COMMAND_LOG'], 'a', encoding='utf-8') as log:\n"
            "    log.write(json.dumps({'command': 'git', 'args': args}) + '\\n')\n"
            "if os.environ.get('STUB_GIT_AMBIGUOUS') == '1' and args[:1] == ['ls-remote']:\n"
            "    print('1111111111111111111111111111111111111111\\trefs/heads/shared')\n"
            "    print('2222222222222222222222222222222222222222\\trefs/tags/shared')\n"
            "    raise SystemExit(0)\n"
            "if os.environ.get('STUB_GIT_REPOINT_PARENT_ON_VERIFY') == '1' and 'rev-parse' in args:\n"
            "    parent_link = Path(os.environ['STUB_GIT_PARENT_LINK'])\n"
            "    parent_link.unlink()\n"
            "    parent_link.symlink_to(os.environ['STUB_GIT_REPLACEMENT_PARENT'], target_is_directory=True)\n"
            "if os.environ.get('STUB_GIT_SWAP_ON_VERIFY') == '1' and 'rev-parse' in args:\n"
            "    target = Path(os.environ['STUB_GIT_SWAP_TARGET'])\n"
            "    replacement = Path(os.environ['STUB_GIT_SWAP_SOURCE'])\n"
            "    aside = Path(os.environ['STUB_GIT_SWAP_ASIDE'])\n"
            "    if target.exists() or target.is_symlink():\n"
            "        target.rename(aside)\n"
            "    replacement.rename(target)\n"
            "if os.environ.get('STUB_GIT_FAIL_FETCH') == '1' and 'fetch' in args:\n"
            "    raise SystemExit(1)\n"
            "real_git = os.environ['REAL_GIT']\n"
            "os.execv(real_git, [real_git, *args])\n",
            encoding="utf-8",
        )
        git_stub.chmod(0o755)

        curl_stub = bin_dir / "curl"
        curl_stub.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "with open(os.environ['INSTALLER_COMMAND_LOG'], 'a', encoding='utf-8') as log:\n"
            "    log.write(json.dumps({'command': 'curl', 'args': args}) + '\\n')\n"
            "try:\n"
            "    output = args[args.index('-o') + 1]\n"
            "except (ValueError, IndexError):\n"
            "    raise SystemExit(2)\n"
            "Path(output).write_text(os.environ.get('STUB_CURL_BODY', ''), encoding='utf-8')\n",
            encoding="utf-8",
        )
        curl_stub.chmod(0o755)

        id_stub = bin_dir / "id"
        id_stub.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "with open(os.environ['INSTALLER_COMMAND_LOG'], 'a', encoding='utf-8') as log:\n"
            "    log.write(json.dumps({'command': 'id', 'args': sys.argv[1:]}) + '\\n')\n"
            "raise SystemExit(97)\n",
            encoding="utf-8",
        )
        id_stub.chmod(0o755)

        environment = os.environ.copy()
        environment.update(
            {
                "INSTALLER_COMMAND_LOG": str(command_log),
                "INSTALLER_UNDER_TEST": str(INSTALLER_PATH),
                "PATH": str(bin_dir) + os.pathsep + environment["PATH"],
                "REAL_GIT": str(real_git),
                "SHARDLURE_INSTALL_SOURCE_ONLY": "1",
                "STUB_CURL_BODY": curl_body,
                "STUB_GIT_AMBIGUOUS": "1" if ambiguous_git_ref else "0",
                "STUB_GIT_FAIL_FETCH": "1" if fail_git_fetch else "0",
            }
        )
        if extra:
            environment.update(extra)
        return environment, command_log

    def _run_installer_functions(
        self,
        root: Path,
        body: str,
        **environment_options: object,
    ) -> tuple[subprocess.CompletedProcess[str], list[dict[str, object]]]:
        environment, command_log = self._installer_stub_environment(
            root, **environment_options
        )
        script = (
            'source "$INSTALLER_UNDER_TEST"\n'
            'case "$-" in *e*u*) ;; *) exit 91 ;; esac\n'
            "[[ $(set -o | awk '$1 == \"pipefail\" {print $2}') == on ]]\n"
            + body
        )
        result = subprocess.run(
            ["bash", "-c", script],
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        calls: list[dict[str, object]] = []
        if command_log.exists():
            calls = [
                json.loads(line)
                for line in command_log.read_text(encoding="utf-8").splitlines()
            ]
        return result, calls

    def _assert_data_path_initialization_wired(
        self, installer: str
    ) -> re.Match[str]:
        calls = list(
            re.finditer(r"(?m)^[ \t]*initialize_data_paths[ \t]*$", installer)
        )
        self.assertEqual(
            len(calls),
            1,
            "installer must contain exactly one executable standalone "
            "initialize_data_paths call",
        )
        call = calls[0]

        source_only = installer.index(
            'if [[ "${SHARDLURE_INSTALL_SOURCE_ONLY:-0}" == "1" ]]'
        )
        parse_start = installer.index("# -- parse CLI overrides", source_only)
        parse_end = installer.index("\ndone\n", parse_start) + len("\ndone\n")
        self.assertGreater(call.start(), source_only)
        self.assertGreater(call.start(), parse_end)

        config_marker = "# -- config ----------------------------------------------------------------\n"
        self.assertEqual(installer.count(config_marker), 1)
        config_call_start = installer.index(config_marker, parse_end) + len(
            config_marker
        )
        self.assertEqual(
            call.start(),
            config_call_start,
            "initialize_data_paths must be a top-level call immediately after "
            "the config section marker",
        )
        self.assertEqual(
            call.group(),
            "initialize_data_paths",
            "initialize_data_paths must be an unindented top-level call",
        )

        first_derivative = re.search(
            r"\$(?:\{)?(?:DATA_DIR|COWRIE_HOME|COWRIE_LOG)\b",
            installer[parse_end:],
        )
        self.assertIsNotNone(first_derivative)
        assert first_derivative is not None
        self.assertLess(call.start(), parse_end + first_derivative.start())
        return call

    def _release_repository(
        self,
        root: Path,
        tag_kind: str = "annotated",
        tag_on_main: bool = True,
    ) -> tuple[Path, Path]:
        origin = root / "origin.git"
        self._git(root, "init", "--bare", "--quiet", str(origin))

        source = root / "source"
        source.mkdir()
        self._git(source, "init", "--quiet")
        self._git(source, "config", "user.name", "Release Test")
        self._git(source, "config", "user.email", "release@example.test")
        (source / "tracked.txt").write_text("release\n", encoding="utf-8")
        self._git(source, "add", "tracked.txt")
        self._git(source, "commit", "--quiet", "-m", "release")
        self._git(source, "branch", "-M", "main")
        if not tag_on_main:
            self._git(source, "switch", "--quiet", "-c", "release-source")
            (source / "tracked.txt").write_text("release branch\n", encoding="utf-8")
            self._git(source, "commit", "--quiet", "-am", "release branch")
        if tag_kind == "annotated":
            self._git(source, "tag", "-a", "v2.0.0", "-m", "ShardLure v2.0.0")
        elif tag_kind == "lightweight":
            self._git(source, "tag", "v2.0.0")
        else:
            self.fail(f"unknown tag kind: {tag_kind}")
        if not tag_on_main:
            self._git(source, "switch", "--quiet", "main")
            (source / "tracked.txt").write_text("main branch\n", encoding="utf-8")
            self._git(source, "commit", "--quiet", "-am", "main branch")

        self._git(source, "remote", "add", "origin", str(origin))
        self._git(source, "push", "--quiet", "origin", "main")
        self._git(source, "push", "--quiet", "origin", "refs/tags/v2.0.0")

        repository = root / "repository"
        self._git(
            root,
            "clone",
            "--quiet",
            "--branch",
            "main",
            str(origin),
            str(repository),
        )
        self._git(repository, "config", "user.name", "Release Test")
        self._git(repository, "config", "user.email", "release@example.test")
        release_dir = repository / "release"
        release_dir.mkdir()
        (release_dir / "shardlure-linux-amd64").write_bytes(b"binary")
        return repository, origin

    def _change_remote_tag(
        self, repository: Path, root: Path, remote_tag_state: str
    ) -> None:
        if remote_tag_state == "matching":
            return
        if remote_tag_state == "deleted":
            self._git(repository, "push", "--quiet", "origin", ":refs/tags/v2.0.0")
            return
        if remote_tag_state == "lightweight":
            self._git(
                repository,
                "push",
                "--quiet",
                "--force",
                "origin",
                "HEAD:refs/tags/v2.0.0",
            )
            return
        if remote_tag_state == "replaced":
            self._git(
                repository,
                "tag",
                "-a",
                "remote-replacement",
                "-m",
                "replacement annotation",
                "v2.0.0^{}",
            )
            self._git(
                repository,
                "push",
                "--quiet",
                "--force",
                "origin",
                "refs/tags/remote-replacement:refs/tags/v2.0.0",
            )
            return
        if remote_tag_state == "moved":
            (repository / "tracked.txt").write_text("remote move\n", encoding="utf-8")
            self._git(repository, "commit", "--quiet", "-am", "remote move")
            self._git(
                repository,
                "tag",
                "-a",
                "remote-move",
                "-m",
                "moved tag",
            )
            self._git(
                repository,
                "push",
                "--quiet",
                "--force",
                "origin",
                "refs/tags/remote-move:refs/tags/v2.0.0",
            )
            return
        if remote_tag_state == "unavailable":
            self._git(
                repository,
                "remote",
                "set-url",
                "origin",
                str(root / "missing-origin.git"),
            )
            return
        self.fail(f"unknown remote tag state: {remote_tag_state}")

    def _stub_gh(self, root: Path) -> Path:
        bin_dir = root / "bin"
        bin_dir.mkdir()
        stub = bin_dir / "gh"
        stub.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, subprocess, sys\n"
            "def delete_remote_tag():\n"
            "    subprocess.run(\n"
            "        ['git', '--git-dir', os.environ['GH_REMOTE'], 'update-ref',\n"
            "         '-d', 'refs/tags/v2.0.0'], check=True\n"
            "    )\n"
            "args = sys.argv[1:]\n"
            "with open(os.environ['GH_LOG'], 'a', encoding='utf-8') as log:\n"
            "    log.write(json.dumps(args) + '\\n')\n"
            "if args[:2] == ['release', 'view']:\n"
            "    scenario = os.environ['GH_SCENARIO']\n"
            "    with open(os.environ['GH_LOG'], encoding='utf-8') as log:\n"
            "        view_count = sum(\n"
            "            json.loads(line)[:2] == ['release', 'view'] for line in log\n"
            "        )\n"
            "    if scenario in ('missing', 'missing_remote_deleted_before_create') "
            "and view_count == 1:\n"
            "        if scenario == 'missing_remote_deleted_before_create':\n"
            "            delete_remote_tag()\n"
            "        print('release not found', file=sys.stderr)\n"
            "        raise SystemExit(1)\n"
            "    if (scenario == 'draft_remote_deleted_before_upload' and "
            "view_count == 2):\n"
            "        delete_remote_tag()\n"
            "    if scenario in (\n"
            "        'missing', 'draft', 'upload_error',\n"
            "        'draft_remote_deleted_before_upload',\n"
            "        'draft_remote_deleted_before_publish',\n"
            "    ):\n"
            "        print('true')\n"
            "        raise SystemExit(0)\n"
            "    if scenario == 'draft_then_published':\n"
            "        print('true' if view_count == 1 else 'false')\n"
            "        raise SystemExit(0)\n"
            "    if scenario == 'draft_published_after_upload':\n"
            "        print('false' if os.path.exists(os.environ['GH_STATE']) else 'true')\n"
            "        raise SystemExit(0)\n"
            "    if scenario == 'published':\n"
            "        print('false')\n"
            "        raise SystemExit(0)\n"
            "    print('failed to connect to api.github.com', file=sys.stderr)\n"
            "    raise SystemExit(1)\n"
            "if args[:2] == ['release', 'upload'] and "
            "os.environ['GH_SCENARIO'] == 'upload_error':\n"
            "    print('upload failed', file=sys.stderr)\n"
            "    raise SystemExit(1)\n"
            "if args[:2] == ['release', 'upload'] and "
            "os.environ['GH_SCENARIO'] == 'draft_remote_deleted_before_publish':\n"
            "    delete_remote_tag()\n"
            "if args[:2] == ['release', 'upload'] and "
            "os.environ['GH_SCENARIO'] == 'draft_published_after_upload':\n"
            "    with open(os.environ['GH_STATE'], 'w', encoding='utf-8') as state:\n"
            "        state.write('published\\n')\n"
            "raise SystemExit(0)\n",
            encoding="utf-8",
        )
        stub.chmod(0o755)
        return bin_dir

    def _run_release(
        self,
        scenario: str,
        tag_kind: str = "annotated",
        tag_on_main: bool = True,
        remote_tag_state: str = "matching",
    ) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository, origin = self._release_repository(
                root, tag_kind=tag_kind, tag_on_main=tag_on_main
            )
            self._change_remote_tag(repository, root, remote_tag_state)
            bin_dir = self._stub_gh(root)
            log_path = root / "gh.log"
            environment = os.environ.copy()
            environment.update(
                {
                    "GH_LOG": str(log_path),
                    "GH_REMOTE": str(origin),
                    "GH_SCENARIO": scenario,
                    "GH_STATE": str(root / "release-state"),
                    "GH_TOKEN": "test-token",
                    "GITHUB_REF_NAME": "v2.0.0",
                    "GITHUB_REPOSITORY": "networkshard/shardlure",
                    "PATH": str(bin_dir) + os.pathsep + environment["PATH"],
                }
            )
            result = subprocess.run(
                ["bash", str(RELEASE_SCRIPT_PATH)],
                cwd=repository,
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            calls = []
            if log_path.exists():
                calls = [
                    json.loads(line)
                    for line in log_path.read_text(encoding="utf-8").splitlines()
                ]
            return result, calls

    def _release_actions(self, calls: list[list[str]]) -> list[str]:
        return [call[1] for call in calls if call[:1] == ["release"]]

    def _assert_release_call_contracts(self, calls: list[list[str]]) -> None:
        for call in calls:
            if len(call) < 2 or call[0] != "release":
                continue
            action = call[1]
            if action not in {"view", "create", "upload", "edit"}:
                continue
            with self.subTest(action=action, call=call):
                self.assertIn("--repo", call)
                repo_index = call.index("--repo")
                self.assertLess(repo_index + 1, len(call))
                self.assertEqual(call[repo_index + 1], "networkshard/shardlure")
                if action in {"create", "edit"}:
                    latest_flags = [
                        argument
                        for argument in call
                        if argument == "--latest" or argument.startswith("--latest=")
                    ]
                    self.assertEqual(latest_flags, [])

    def test_workflow_delegates_release_transaction_to_script(self) -> None:
        self.assertTrue(
            RELEASE_SCRIPT_PATH.is_file(), "scripts/publish-release.sh must exist"
        )
        workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertIn("bash scripts/publish-release.sh", workflow)

    def test_ci_runs_release_contract_tests(self) -> None:
        workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
        test_job = workflow[workflow.index("  test:\n") : workflow.index("  cross-build:\n")]

        self.assertIn(
            "python3 -m unittest scripts/test_release_contracts.py -v", test_job
        )

    def test_ci_fails_on_unformatted_tracked_go_files(self) -> None:
        workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
        test_job = workflow[workflow.index("  test:\n") : workflow.index("  cross-build:\n")]
        step_marker = "      - name: Check Go formatting\n"
        self.assertIn(step_marker, test_job)
        step_start = test_job.index(step_marker)
        step_end = test_job.find("      - name:", step_start + 1)
        formatting_step = test_job[step_start:step_end]

        self.assertIn("git ls-files -z -- '*.go'", formatting_step)
        self.assertIn("xargs -0 -r gofmt -l", formatting_step)
        self.assertIn('if [[ -n "$unformatted" ]]', formatting_step)
        self.assertIn('printf \'%s\\n\' "$unformatted"', formatting_step)
        self.assertIn("exit 1", formatting_step)
        self.assertNotIn("gofmt -l .", formatting_step)

    def test_installer_maps_only_supported_armv7_uname_values(self) -> None:
        installer = INSTALLER_PATH.read_text(encoding="utf-8")

        for architecture in ("armv7l", "armhf"):
            with self.subTest(architecture=architecture):
                self.assertIn(
                    f"ARCH_MAP[{architecture}]=shardlure-linux-armv7", installer
                )
        self.assertNotIn("ARCH_MAP[armv7]=", installer)

        unsupported = installer[
            installer.index('if [[ -z "$BIN_NAME" ]]') : installer.index(
                'log "detected architecture:',
            )
        ]
        self.assertIn(
            "supported: x86_64, amd64, aarch64, arm64, armv7l, armhf",
            unsupported,
        )

    def test_installer_default_cowrie_checkout_uses_matching_release_pin(self) -> None:
        pin = COWRIE_PIN_PATH.read_text(encoding="utf-8")
        self.assertEqual(len(pin), 41)
        self.assertRegex(pin, r"\A[0-9a-f]{40}\n\Z")

        installer = INSTALLER_PATH.read_text(encoding="utf-8")
        self.assertIn('DL_COWRIE_PIN="$COWRIE_BUNDLE_DIR/install/cowrie.commit"', installer)
        self.assertIn("^[0-9a-f]{40}$", installer)
        self.assertIn('wc -l < "$DL_COWRIE_PIN"', installer)
        self.assertIn('wc -c < "$DL_COWRIE_PIN"', installer)
        self.assertIn(
            'git -C "$cowrie_staging" fetch --depth 1 origin "$COWRIE_COMMIT"',
            installer,
        )
        self.assertIn(
            'git -C "$cowrie_staging" checkout --detach "$COWRIE_COMMIT"',
            installer,
        )

    def test_installer_never_uses_a_moving_default_cowrie_checkout(self) -> None:
        installer = INSTALLER_PATH.read_text(encoding="utf-8")

        for moving_default in (
            "git clone",
            "ls-remote --symref",
            "CANDIDATES",
            "CANDIDATES+=(main master)",
        ):
            with self.subTest(moving_default=moving_default):
                self.assertNotIn(moving_default, installer)

    def test_installer_override_resolves_once_to_one_immutable_commit(self) -> None:
        installer = INSTALLER_PATH.read_text(encoding="utf-8")

        self.assertIn("--cowrie-branch", installer)
        self.assertIn(
            'git ls-remote "$COWRIE_REPO" "$COWRIE_BRANCH" '
            '"${COWRIE_BRANCH}^{}"',
            installer,
        )
        self.assertIn("must resolve to exactly one commit", installer)
        self.assertIn('COWRIE_COMMIT="$COWRIE_OVERRIDE_COMMIT"', installer)
        self.assertIn(
            'COWRIE_CHECKED_OUT_COMMIT=$(git -C "$cowrie_staging" '
            'rev-parse --verify HEAD)',
            installer,
        )
        self.assertIn(
            'if [[ "$COWRIE_CHECKED_OUT_COMMIT" != "$COWRIE_COMMIT" ]]',
            installer,
        )

    def test_installer_resolves_pin_or_override_before_existing_checkout(self) -> None:
        installer = INSTALLER_PATH.read_text(encoding="utf-8")
        production = installer[installer.index("# -- cowrie installation") :]
        self.assertIn(
            '  resolve_cowrie_commit\n\n  if [[ -d "$COWRIE_HOME/.git" ]]',
            production,
        )
        for resolution_step in (
            'COWRIE_REPO="${COWRIE_REPO:-https://github.com/cowrie/cowrie.git}"',
            'DL_COWRIE_PIN="$COWRIE_BUNDLE_DIR/install/cowrie.commit"',
            'git ls-remote "$COWRIE_REPO" "$COWRIE_BRANCH" '
            '"${COWRIE_BRANCH}^{}"',
            'COWRIE_COMMIT="$COWRIE_OVERRIDE_COMMIT"',
        ):
            with self.subTest(resolution_step=resolution_step):
                self.assertIn(resolution_step, installer)

    def test_installer_existing_checkout_requires_exact_commit(self) -> None:
        installer = INSTALLER_PATH.read_text(encoding="utf-8")
        function_start = installer.index("validate_existing_cowrie_checkout() {")
        function_end = installer.index("\n}\n", function_start) + 2
        existing = installer[function_start:function_end]
        production = installer[installer.index("# -- cowrie installation") :]

        self.assertIn("    validate_existing_cowrie_checkout", production)
        self.assertIn(
            'COWRIE_EXISTING_COMMIT=$(git -c safe.directory="$cowrie_safe_directory" '
            '-C "$cowrie_safe_directory" '
            'rev-parse --verify HEAD 2>/dev/null)',
            existing,
        )
        self.assertIn(
            'if [[ "$COWRIE_EXISTING_COMMIT" != "$COWRIE_COMMIT" ]]', existing
        )
        self.assertIn('COWRIE_HOME="$cowrie_safe_directory"', existing)
        self.assertIn("does not match required commit", existing)
        self.assertIn("preserving existing checkout and dirty files", existing)

    def test_installer_existing_mismatch_fails_without_mutation(self) -> None:
        installer = INSTALLER_PATH.read_text(encoding="utf-8")
        function_start = installer.index("validate_existing_cowrie_checkout() {")
        function_end = installer.index("\n}\n", function_start) + 2
        existing = installer[function_start:function_end]

        self.assertIn('err "could not read Cowrie HEAD', existing)
        self.assertIn('err "existing Cowrie commit', existing)
        for mutation in (
            'git -C "$COWRIE_HOME" fetch',
            'git -C "$COWRIE_HOME" reset',
            'git -C "$COWRIE_HOME" checkout',
            'git -C "$COWRIE_HOME" clean',
            "rm -",
        ):
            with self.subTest(mutation=mutation):
                self.assertNotIn(mutation, existing)

    def test_installer_production_calls_symlink_safe_fresh_checkout_function(self) -> None:
        installer = INSTALLER_PATH.read_text(encoding="utf-8")
        production = installer[installer.index("# -- cowrie installation") :]
        function_start = installer.index("checkout_fresh_cowrie() {")
        function_end = installer.index("\n}\n", function_start) + 2
        fresh_checkout = installer[function_start:function_end]

        self.assertIn("    checkout_fresh_cowrie", production)
        self.assertIn(
            'if [[ -e "$cowrie_final_path" || -L "$cowrie_final_path" ]]',
            fresh_checkout,
        )
        self.assertIn(
            'cowrie_staging=$(mktemp -d -- '
            '"$cowrie_parent_physical/.cowrie-install.XXXXXXXXXX")',
            fresh_checkout,
        )
        self.assertIn('git -C "$cowrie_staging" init -q', fresh_checkout)
        self.assertIn(
            'mv -T --no-clobber -- "$cowrie_staging" "$cowrie_final_path"',
            fresh_checkout,
        )
        self.assertIn('COWRIE_HOME="$cowrie_final_path"', fresh_checkout)
        self.assertNotIn("COWRIE_TARGET_CREATED", fresh_checkout)
        self.assertNotIn("rm -rf", fresh_checkout)
        seam = 'if [[ "${SHARDLURE_INSTALL_SOURCE_ONLY:-0}" == "1" ]]'
        self.assertIn(seam, installer)
        self.assertLess(installer.index(seam), installer.index("# -- parse CLI overrides"))

    def test_installer_initializes_physical_data_paths_before_rendering(self) -> None:
        installer = INSTALLER_PATH.read_text(encoding="utf-8")
        self.assertIn("initialize_data_paths() {", installer)
        helper_start = installer.index("initialize_data_paths() {")
        helper_end = installer.index("\n}\n", helper_start) + 2
        helper = installer[helper_start:helper_end]
        config_start = installer.index("# -- config")
        initialization = self._assert_data_path_initialization_wired(installer)

        self.assertIn('DATA_DIR="$data_dir_physical"', helper)
        self.assertIn('COWRIE_HOME="$DATA_DIR/cowrie"', helper)
        self.assertIn(
            'COWRIE_LOG="$COWRIE_HOME/var/log/cowrie/cowrie.json"', helper
        )
        for derivative in (
            'cat > "$DL_CONFIG"',
            'render_live_service > "$DL_LIVE_UNIT"',
            "# -- cowrie installation",
        ):
            with self.subTest(derivative=derivative):
                self.assertLess(
                    initialization.start(), installer.index(derivative, config_start)
                )
        self.assertEqual(installer.count('COWRIE_HOME="$DATA_DIR/cowrie"'), 1)
        self.assertEqual(
            installer.count(
                'COWRIE_LOG="$COWRIE_HOME/var/log/cowrie/cowrie.json"'
            ),
            1,
        )

    def test_installer_data_path_wiring_rejects_commented_call(self) -> None:
        installer = INSTALLER_PATH.read_text(encoding="utf-8")
        initialization = self._assert_data_path_initialization_wired(installer)
        mutated = (
            installer[: initialization.start()]
            + "# initialize_data_paths"
            + installer[initialization.end() :]
        )

        with self.assertRaisesRegex(AssertionError, "exactly one executable"):
            self._assert_data_path_initialization_wired(mutated)

    def test_installer_data_path_wiring_rejects_unreachable_wrapped_call(
        self,
    ) -> None:
        installer = INSTALLER_PATH.read_text(encoding="utf-8")
        initialization = self._assert_data_path_initialization_wired(installer)
        mutated = (
            installer[: initialization.start()]
            + "if false; then\n  initialize_data_paths\nfi"
            + installer[initialization.end() :]
        )

        with self.assertRaisesRegex(AssertionError, "top-level call immediately"):
            self._assert_data_path_initialization_wired(mutated)

    def test_installer_refuses_data_symlink_before_initialization(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            physical_data = root / "physical-data"
            physical_data.mkdir()
            swapped_data = root / "swapped-data"
            swapped_data.mkdir()
            data_link = root / "data"
            data_link.symlink_to(physical_data, target_is_directory=True)

            result, _ = self._run_installer_functions(
                root,
                """
DATA_DIR="$TEST_DATA_DIR"
initialize_data_paths
command rm -- "$TEST_DATA_DIR"
command ln -s -- "$TEST_SWAPPED_DATA_DIR" "$TEST_DATA_DIR"
mkdir -p -- "$COWRIE_HOME/var/log/cowrie"
printf 'config\n' > "$DATA_DIR/shardlure.yaml"
printf 'event\n' > "$COWRIE_LOG"
LIVE_UNIT="ExecStart=/usr/local/bin/shardlure -config $DATA_DIR/shardlure.yaml live --cowrie=$COWRIE_LOG"
printf '%s\n' "$LIVE_UNIT"
""",
                extra={
                    **self._safety_fixture(root),
                    "TEST_DATA": str(data_link),
                    "TEST_DATA_DIR": str(data_link),
                    "TEST_SWAPPED_DATA_DIR": str(swapped_data),
                },
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((physical_data / "shardlure.yaml").exists())
            self.assertFalse((physical_data / "cowrie").exists())
            self.assertFalse((swapped_data / "shardlure.yaml").exists())
            self.assertFalse((swapped_data / "cowrie").exists())
            self.assertTrue(data_link.is_symlink())
            self.assertEqual(data_link.readlink(), physical_data)

    def test_installer_functions_read_release_pin_and_detach_exact_commit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, pinned_commit, _ = self._cowrie_repository(root)
            target = root / "data" / "cowrie"
            target.parent.mkdir()
            pin_file = root / "bundled-cowrie.commit"
            pin_file.write_text(pinned_commit + "\n")
            result, calls = self._run_installer_functions(
                root,
                """
REPO="example/shardlure"
TAG="v9.9.9"
COWRIE_BRANCH=""
COWRIE_REPO="$TEST_COWRIE_REPOSITORY"
DL_COWRIE_PIN="$TEST_PIN_FILE"
COWRIE_HOME="$TEST_COWRIE_HOME"
resolve_cowrie_commit
checkout_fresh_cowrie
""",
                extra={
                    "TEST_COWRIE_HOME": str(target),
                    "TEST_COWRIE_REPOSITORY": source.resolve().as_uri(),
                    "TEST_PIN_FILE": str(pin_file),
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self._git_stdout(target, "rev-parse", "HEAD"), pinned_commit)
            detached = subprocess.run(
                ["git", "-C", str(target), "symbolic-ref", "-q", "HEAD"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertNotEqual(detached.returncode, 0)
            self.assertFalse(any(call["command"] == "id" for call in calls), calls)
            self.assertFalse(any(call["command"] == "curl" for call in calls), calls)
            git_calls = [call["args"] for call in calls if call["command"] == "git"]
            checkout_paths = {
                call[1] for call in git_calls if call[:1] == ["-C"]
            }
            self.assertEqual(len(checkout_paths), 1, git_calls)
            staging = checkout_paths.pop()
            self.assertEqual(Path(staging).parent, target.parent.resolve())
            self.assertRegex(Path(staging).name, r"\A\.cowrie-install\.[A-Za-z0-9]{10}\Z")
            self.assertNotEqual(staging, str(target))
            self.assertIn(
                ["-C", staging, "fetch", "--depth", "1", "origin", pinned_commit],
                git_calls,
            )
            self.assertIn(
                ["-C", staging, "checkout", "--detach", pinned_commit],
                git_calls,
            )
            self.assertFalse(Path(staging).exists())

    def test_existing_incomplete_tree_is_not_used_to_publish_a_cowrie_unit(self):
        # Run the same pre-unit guard for a preserved checkout with a real
        # launcher but no generated module or config from an interrupted install.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "cowrie"
            (home / "venv/bin").mkdir(parents=True)
            for exe in ("python", "twistd"):
                f = home / "venv/bin" / exe
                f.write_text("#!/bin/sh\nexit 99\n")  # must never execute the service here
                f.chmod(0o755)
            installer = INSTALLER_PATH.read_text()
            begin = installer.index('# -- write cowrie.service now')
            self.assertIn('\n  require_cowrie_runtime_files\n',
                          installer[begin:installer.index('  COWRIE_EXEC=', begin)])
            for name in ("no_version", "no_config", "complete"):
                with self.subTest(name=name), tempfile.TemporaryDirectory() as cmds:
                    if name == "no_config":
                        (home / "src/cowrie").mkdir(parents=True)
                        (home / "src/cowrie/_version.py").write_text("# generated\n")
                    if name == "complete":
                        (home / "etc").mkdir()
                        (home / "etc/cowrie.cfg").write_text("[ssh]\n")
                    result, _ = self._run_installer_functions(
                        Path(cmds), 'require_cowrie_runtime_files', extra={"COWRIE_HOME": str(home)})
                    self.assertEqual(result.returncode == 0, name == "complete", result.stderr)

    def test_fresh_cowrie_install_requires_working_package_not_just_dependencies(self):
        for mode in ("build_failed", "missing_module", "ok"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "cowrie"
                (home / "src/cowrie").mkdir(parents=True)
                (home / "venv/bin").mkdir(parents=True)
                (home / "pyproject.toml").touch()
                (home / "requirements.txt").touch()
                py = home / "venv/bin/python"
                py.write_text(
                    '#!/bin/sh\nprintf "%s\\n" "$*" >> "$PIP_CALLS"\n'
                    'case " $* " in *" -e "*)\n'
                    '  case "$MODE" in build_failed) exit 1;; '
                    'ok) echo "# generated" > "$COWRIE_HOME/src/cowrie/_version.py";; esac;; esac\n'
                )
                py.chmod(0o755)
                calls = root / "pip-calls"
                result, _ = self._run_installer_functions(
                    root, "install_cowrie_package", extra={"COWRIE_HOME": str(home),
                        "MODE": mode, "PIP_CALLS": str(calls)})
                self.assertEqual(result.returncode == 0, mode == "ok", result.stderr)
                self.assertIn(" -e ", calls.read_text())
                self.assertNotIn(" -r ", calls.read_text())
        self.assertRegex(INSTALLER_PATH.read_text(), r"(?m)^    install_cowrie_package$")

    def test_fresh_release_does_not_publish_a_checkout_when_staged_patching_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, pin, _ = self._cowrie_repository(root)
            target = root / "cowrie"
            bundled = root / "bundle" / "install" / "persona"
            bundled.mkdir(parents=True)
            (bundled / "apply-patches.py").write_text("raise SystemExit('fixture does not match patch manifest')\n")
            result, _ = self._run_installer_functions(
                root, 'checkout_fresh_cowrie apply_cowrie_release_patches',
                extra={"COWRIE_HOME": str(target), "COWRIE_REPO": source.as_uri(), "COWRIE_COMMIT": pin,
                       "COWRIE_BUNDLE_DIR": str(root / "bundle")},
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("fixture does not match patch manifest", result.stderr)
            self.assertFalse(target.exists())
            self.assertEqual(len(list(root.glob(".cowrie-install.*"))), 1)

    def test_installer_function_preserves_matching_dirty_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target, _, required_commit = self._cowrie_repository(root)
            tracked = target / "tracked.txt"
            tracked.write_text("operator patch\n", encoding="utf-8")
            untracked = target / "operator-note.txt"
            untracked.write_text("keep me\n", encoding="utf-8")
            before_status = self._git_stdout(target, "status", "--porcelain")

            result, calls = self._run_installer_functions(
                root,
                """
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
validate_existing_cowrie_checkout
""",
                extra={
                    "TEST_COWRIE_HOME": str(target),
                    "TEST_COWRIE_COMMIT": required_commit,
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("preserving existing checkout and dirty files", result.stdout)
            self.assertIn("installer-managed cowrie.cfg may still be updated", result.stdout)
            self.assertEqual(self._git_stdout(target, "rev-parse", "HEAD"), required_commit)
            self.assertEqual(self._git_stdout(target, "status", "--porcelain"), before_status)
            self.assertEqual(tracked.read_text(encoding="utf-8"), "operator patch\n")
            self.assertEqual(untracked.read_text(encoding="utf-8"), "keep me\n")
            mutating = {"fetch", "reset", "checkout", "clean"}
            for call in calls:
                if call["command"] == "git":
                    self.assertTrue(mutating.isdisjoint(call["args"]), call)

    def test_installer_function_validates_relative_checkout_with_canonical_safe_directory(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target, _, required_commit = self._cowrie_repository(root)
            relative_target = target.name

            result, calls = self._run_installer_functions(
                root,
                """
cd "$TEST_COWRIE_PARENT"
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
validate_existing_cowrie_checkout
""",
                extra={
                    "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
                    "TEST_COWRIE_PARENT": str(target.parent),
                    "TEST_COWRIE_HOME": relative_target,
                    "TEST_COWRIE_COMMIT": required_commit,
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            git_calls = [call["args"] for call in calls if call["command"] == "git"]
            self.assertEqual(
                git_calls,
                [
                    [
                        "-c",
                        f"safe.directory={target.resolve()}",
                        "-C",
                        str(target.resolve()),
                        "rev-parse",
                        "--verify",
                        "HEAD",
                    ]
                ],
            )

    def test_installer_function_validates_symlink_parent_with_canonical_safe_directory(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target, _, required_commit = self._cowrie_repository(root)
            linked_parent = root / "linked-parent"
            linked_parent.symlink_to(target.parent, target_is_directory=True)
            spelled_target = linked_parent / target.name

            result, calls = self._run_installer_functions(
                root,
                """
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
validate_existing_cowrie_checkout
""",
                extra={
                    "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
                    "TEST_COWRIE_HOME": str(spelled_target),
                    "TEST_COWRIE_COMMIT": required_commit,
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            git_calls = [call["args"] for call in calls if call["command"] == "git"]
            self.assertEqual(
                git_calls,
                [
                    [
                        "-c",
                        f"safe.directory={target.resolve()}",
                        "-C",
                        str(target.resolve()),
                        "rev-parse",
                        "--verify",
                        "HEAD",
                    ]
                ],
            )

    def test_installer_function_validates_dotdot_checkout_with_canonical_safe_directory(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository, _, required_commit = self._cowrie_repository(root)
            target = repository.rename(root / "cowrie")
            (root / "nested").mkdir()
            spelled_target = "nested/../cowrie"

            result, calls = self._run_installer_functions(
                root,
                """
cd "$TEST_COWRIE_PARENT"
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
validate_existing_cowrie_checkout
""",
                extra={
                    "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
                    "TEST_COWRIE_PARENT": str(root),
                    "TEST_COWRIE_HOME": spelled_target,
                    "TEST_COWRIE_COMMIT": required_commit,
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            git_calls = [call["args"] for call in calls if call["command"] == "git"]
            self.assertEqual(
                git_calls,
                [
                    [
                        "-c",
                        f"safe.directory={target.resolve()}",
                        "-C",
                        str(target.resolve()),
                        "rev-parse",
                        "--verify",
                        "HEAD",
                    ]
                ],
            )

    def test_installer_function_validates_resolved_checkout_when_parent_repoints_before_git(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original_parent = root / "original-data"
            original_parent.mkdir()
            original_repository, _, original_commit = self._cowrie_repository(
                original_parent
            )
            original_target = original_repository.rename(original_parent / "cowrie")

            replacement_parent = root / "replacement-data"
            replacement_parent.mkdir()
            replacement_repository, _, _ = self._cowrie_repository(replacement_parent)
            replacement_target = replacement_repository.rename(
                replacement_parent / "cowrie"
            )
            replacement_only = replacement_target / "replacement-only.txt"
            replacement_only.write_text("replacement\n", encoding="utf-8")
            self._git(replacement_target, "add", replacement_only.name)
            self._git(replacement_target, "commit", "--quiet", "-m", "replacement")
            required_commit = self._git_stdout(replacement_target, "rev-parse", "HEAD")
            self.assertNotEqual(original_commit, required_commit)

            parent_link = root / "data"
            parent_link.symlink_to(original_parent, target_is_directory=True)
            raw_target = parent_link / "cowrie"

            result, calls = self._run_installer_functions(
                root,
                """
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
validate_existing_cowrie_checkout
""",
                extra={
                    "STUB_GIT_REPOINT_PARENT_ON_VERIFY": "1",
                    "STUB_GIT_PARENT_LINK": str(parent_link),
                    "STUB_GIT_REPLACEMENT_PARENT": str(replacement_parent),
                    "TEST_COWRIE_HOME": str(raw_target),
                    "TEST_COWRIE_COMMIT": required_commit,
                },
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                f"existing Cowrie commit {original_commit} does not match required commit "
                f"{required_commit}",
                result.stderr,
            )
            git_calls = [call["args"] for call in calls if call["command"] == "git"]
            self.assertEqual(
                git_calls,
                [
                    [
                        "-c",
                        f"safe.directory={original_target.resolve()}",
                        "-C",
                        str(original_target.resolve()),
                        "rev-parse",
                        "--verify",
                        "HEAD",
                    ]
                ],
            )

    def test_installer_function_refuses_mismatched_existing_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target, checked_out_commit, required_commit = self._cowrie_repository(root)
            self._git(target, "checkout", "--quiet", checked_out_commit)
            tracked = target / "tracked.txt"
            tracked.write_text("dirty but precious\n", encoding="utf-8")
            before_status = self._git_stdout(target, "status", "--porcelain")

            result, calls = self._run_installer_functions(
                root,
                """
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
validate_existing_cowrie_checkout
""",
                extra={
                    "TEST_COWRIE_HOME": str(target),
                    "TEST_COWRIE_COMMIT": required_commit,
                },
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match required commit", result.stderr)
            self.assertEqual(self._git_stdout(target, "rev-parse", "HEAD"), checked_out_commit)
            self.assertEqual(self._git_stdout(target, "status", "--porcelain"), before_status)
            self.assertEqual(tracked.read_text(encoding="utf-8"), "dirty but precious\n")
            mutating = {"fetch", "reset", "checkout", "clean"}
            for call in calls:
                if call["command"] == "git":
                    self.assertTrue(mutating.isdisjoint(call["args"]), call)

    def test_installer_function_refuses_ambiguous_override(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result, calls = self._run_installer_functions(
                root,
                """
COWRIE_REPO="https://example.invalid/cowrie.git"
COWRIE_BRANCH="shared"
DL_COWRIE_PIN="$TEST_PIN_FILE"
resolve_cowrie_commit
""",
                ambiguous_git_ref=True,
                extra={"TEST_PIN_FILE": str(root / "unused-pin")},
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must resolve to exactly one commit", result.stderr)
            git_calls = [call["args"] for call in calls if call["command"] == "git"]
            self.assertEqual(len(git_calls), 1, calls)
            self.assertEqual(git_calls[0][0], "ls-remote")

    def test_installer_function_refuses_and_preserves_dangling_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "cowrie"
            link_destination = root / "missing-cowrie"
            target.symlink_to(link_destination)

            result, calls = self._run_installer_functions(
                root,
                """
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_REPO="https://example.invalid/cowrie.git"
COWRIE_COMMIT="1111111111111111111111111111111111111111"
checkout_fresh_cowrie
""",
                extra={"TEST_COWRIE_HOME": str(target)},
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("exists or is a symlink", result.stderr)
            self.assertTrue(target.is_symlink())
            self.assertEqual(os.readlink(target), str(link_destination))
            self.assertFalse(any(call["command"] == "git" for call in calls), calls)

    def test_installer_function_refuses_symlink_to_existing_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, _, required_commit = self._cowrie_repository(root)
            target = root / "cowrie-link"
            target.symlink_to(source, target_is_directory=True)

            result, calls = self._run_installer_functions(
                root,
                """
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
validate_existing_cowrie_checkout
""",
                extra={
                    "TEST_COWRIE_HOME": str(target),
                    "TEST_COWRIE_COMMIT": required_commit,
                },
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must not be a symlink", result.stderr)
            self.assertTrue(target.is_symlink())
            self.assertEqual(os.readlink(target), str(source))
            self.assertFalse(any(call["command"] == "git" for call in calls), calls)

    def test_installer_function_rejects_parent_drift_after_atomic_publish(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, pinned_commit, _ = self._cowrie_repository(root)
            physical_parent = root / "physical-data"
            physical_parent.mkdir()
            swapped_parent = root / "swapped-data"
            swapped_parent.mkdir()
            swapped_target = swapped_parent / "cowrie"
            swapped_target.mkdir()
            swapped_sentinel = swapped_target / "operator-data.txt"
            swapped_sentinel.write_text("keep me\n", encoding="utf-8")
            parent_link = root / "data"
            parent_link.symlink_to(physical_parent, target_is_directory=True)
            raw_target = parent_link / "cowrie"
            physical_target = physical_parent / "cowrie"

            result, _ = self._run_installer_functions(
                root,
                """
mv() {
  command mv "$@"
  command rm -- "$TEST_COWRIE_PARENT_LINK"
  command ln -s -- "$TEST_SWAPPED_PARENT" "$TEST_COWRIE_PARENT_LINK"
}
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_REPO="$TEST_COWRIE_REPOSITORY"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
checkout_fresh_cowrie
printf 'later operation\n' > "$COWRIE_HOME/later-operation.txt"
""",
                extra={
                    "TEST_COWRIE_PARENT_LINK": str(parent_link),
                    "TEST_SWAPPED_PARENT": str(swapped_parent),
                    "TEST_COWRIE_HOME": str(raw_target),
                    "TEST_COWRIE_REPOSITORY": source.resolve().as_uri(),
                    "TEST_COWRIE_COMMIT": pinned_commit,
                },
            )

            self.assertFalse((swapped_target / "later-operation.txt").exists())
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("target parent changed after publication", result.stderr)
            self.assertEqual(swapped_sentinel.read_text(encoding="utf-8"), "keep me\n")
            self.assertEqual(
                self._git_stdout(physical_target, "rev-parse", "HEAD"), pinned_commit
            )

    def test_installer_function_pins_symlink_parent_after_fresh_publish(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, pinned_commit, _ = self._cowrie_repository(root)
            physical_parent = root / "physical-data"
            physical_parent.mkdir()
            swapped_parent = root / "swapped-data"
            swapped_parent.mkdir()
            swapped_target = swapped_parent / "cowrie"
            swapped_target.mkdir()
            parent_link = root / "data"
            parent_link.symlink_to(physical_parent, target_is_directory=True)
            raw_target = parent_link / "cowrie"
            physical_target = physical_parent / "cowrie"

            result, _ = self._run_installer_functions(
                root,
                """
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_REPO="$TEST_COWRIE_REPOSITORY"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
checkout_fresh_cowrie
command rm -- "$TEST_COWRIE_PARENT_LINK"
command ln -s -- "$TEST_SWAPPED_PARENT" "$TEST_COWRIE_PARENT_LINK"
printf 'later operation\n' > "$COWRIE_HOME/later-operation.txt"
""",
                extra={
                    "TEST_COWRIE_PARENT_LINK": str(parent_link),
                    "TEST_SWAPPED_PARENT": str(swapped_parent),
                    "TEST_COWRIE_HOME": str(raw_target),
                    "TEST_COWRIE_REPOSITORY": source.resolve().as_uri(),
                    "TEST_COWRIE_COMMIT": pinned_commit,
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((physical_target / "later-operation.txt").is_file())
            self.assertEqual(
                (physical_target / "later-operation.txt").read_text(encoding="utf-8"),
                "later operation\n",
            )
            self.assertFalse((swapped_target / "later-operation.txt").exists())

    def test_installer_function_pins_symlink_parent_for_existing_checkout(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            physical_parent = root / "physical-data"
            physical_parent.mkdir()
            repository, _, required_commit = self._cowrie_repository(physical_parent)
            physical_target = repository.rename(physical_parent / "cowrie")
            swapped_parent = root / "swapped-data"
            swapped_parent.mkdir()
            swapped_target = swapped_parent / "cowrie"
            swapped_target.mkdir()
            parent_link = root / "data"
            parent_link.symlink_to(physical_parent, target_is_directory=True)
            raw_target = parent_link / "cowrie"

            result, _ = self._run_installer_functions(
                root,
                """
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
validate_existing_cowrie_checkout
command rm -- "$TEST_COWRIE_PARENT_LINK"
command ln -s -- "$TEST_SWAPPED_PARENT" "$TEST_COWRIE_PARENT_LINK"
printf 'later validation operation\n' > "$COWRIE_HOME/post-validation.txt"
""",
                extra={
                    "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
                    "TEST_COWRIE_PARENT_LINK": str(parent_link),
                    "TEST_SWAPPED_PARENT": str(swapped_parent),
                    "TEST_COWRIE_HOME": str(raw_target),
                    "TEST_COWRIE_COMMIT": required_commit,
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((physical_target / "post-validation.txt").is_file())
            self.assertEqual(
                (physical_target / "post-validation.txt").read_text(encoding="utf-8"),
                "later validation operation\n",
            )
            self.assertFalse((swapped_target / "post-validation.txt").exists())

    def test_installer_function_preserves_concurrent_directory_on_publish_failure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, pinned_commit, _ = self._cowrie_repository(root)
            target = root / "data" / "cowrie"
            target.parent.mkdir()
            replacement = root / "operator-cowrie"
            replacement.mkdir()
            operator_file = replacement / "operator-data.txt"
            operator_file.write_text("keep me\n", encoding="utf-8")

            result, _ = self._run_installer_functions(
                root,
                """
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_REPO="$TEST_COWRIE_REPOSITORY"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
checkout_fresh_cowrie
""",
                extra={
                    "STUB_GIT_SWAP_ON_VERIFY": "1",
                    "STUB_GIT_SWAP_TARGET": str(target),
                    "STUB_GIT_SWAP_SOURCE": str(replacement),
                    "STUB_GIT_SWAP_ASIDE": str(root / "installer-owned-aside"),
                    "TEST_COWRIE_HOME": str(target),
                    "TEST_COWRIE_REPOSITORY": source.resolve().as_uri(),
                    "TEST_COWRIE_COMMIT": pinned_commit,
                },
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(target.is_dir())
            self.assertFalse(target.is_symlink())
            self.assertEqual(
                (target / operator_file.name).read_text(encoding="utf-8"),
                "keep me\n",
            )
            self.assertIn("refusing to overwrite", result.stderr)

    def test_installer_function_preserves_concurrent_dangling_symlink_on_publish_failure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, pinned_commit, _ = self._cowrie_repository(root)
            target = root / "data" / "cowrie"
            target.parent.mkdir()
            link_destination = root / "missing-operator-cowrie"
            replacement = root / "operator-cowrie-link"
            replacement.symlink_to(link_destination)

            result, _ = self._run_installer_functions(
                root,
                """
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_REPO="$TEST_COWRIE_REPOSITORY"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
checkout_fresh_cowrie
""",
                extra={
                    "STUB_GIT_SWAP_ON_VERIFY": "1",
                    "STUB_GIT_SWAP_TARGET": str(target),
                    "STUB_GIT_SWAP_SOURCE": str(replacement),
                    "STUB_GIT_SWAP_ASIDE": str(root / "installer-owned-aside"),
                    "TEST_COWRIE_HOME": str(target),
                    "TEST_COWRIE_REPOSITORY": source.resolve().as_uri(),
                    "TEST_COWRIE_COMMIT": pinned_commit,
                },
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(target.is_symlink())
            self.assertEqual(os.readlink(target), str(link_destination))
            self.assertIn("refusing to overwrite", result.stderr)

    def test_installer_function_leaves_final_target_absent_when_staging_fetch_fails(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, pinned_commit, _ = self._cowrie_repository(root)
            target = root / "data" / "cowrie"
            target.parent.mkdir()

            result, _ = self._run_installer_functions(
                root,
                """
COWRIE_HOME="$TEST_COWRIE_HOME"
COWRIE_REPO="$TEST_COWRIE_REPOSITORY"
COWRIE_COMMIT="$TEST_COWRIE_COMMIT"
checkout_fresh_cowrie
""",
                fail_git_fetch=True,
                extra={
                    "TEST_COWRIE_HOME": str(target),
                    "TEST_COWRIE_REPOSITORY": source.resolve().as_uri(),
                    "TEST_COWRIE_COMMIT": pinned_commit,
                },
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("could not fetch and check out pinned Cowrie commit", result.stderr)
            self.assertFalse(target.exists())
            self.assertFalse(target.is_symlink())
            staging = list(target.parent.glob(".cowrie-install.*"))
            self.assertEqual(len(staging), 1, staging)
            self.assertIn(f"staging checkout left at {staging[0]}", result.stderr)

    def test_example_config_documents_cowrie_unit_and_retention_defaults(self) -> None:
        example = EXAMPLE_CONFIG_PATH.read_text(encoding="utf-8")

        cowrie = example[example.index("cowrie:\n") : example.index("\ncapture:\n")]
        self.assertIn("  unit: cowrie", cowrie)
        self.assertIn("read-only", cowrie)
        self.assertIn("dashboard uptime", cowrie)
        self.assertIn("retention_days: 90", example.splitlines())
        self.assertIn("events, enrichment cache entries, artifacts, and TTY transcripts", example)
        self.assertIn("Set to 0 to disable periodic purging", example)

    def test_docs_keep_home_coordinates_in_yaml_and_name_current_themes(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        product = PRODUCT_PATH.read_text(encoding="utf-8")

        self.assertNotIn("theme, home location", readme)
        self.assertNotIn("theme, home location —", readme)
        self.assertIn("Home coordinates remain in YAML", readme)
        # "Signal" stays a plain word there ("Signal over chrome"), so only the
        # other retired theme names are checked for absence.
        for retired in ("Dragon", "Meridian", "Sprite"):
            with self.subTest(retired=retired):
                self.assertNotIn(retired, product)
        for theme in ("Obsidian", "Kiln"):
            with self.subTest(theme=theme):
                self.assertIn(theme, product)

    def test_release_checkout_restores_annotated_tag_and_main_history(self) -> None:
        workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
        release_job = workflow[workflow.index("  release:\n") :]
        # Slice ends at the artifact download, so anything asserted below is also
        # asserted to run BEFORE it: an unannotated tag must abort cheaply.
        checkout = release_job[
            release_job.index("      - name: Checkout\n") : release_job.index(
                "      - name: Download all artifacts\n"
            )
        ]

        # publish-release.sh needs origin/main present for its ancestry check.
        self.assertIn("fetch-depth: 0", checkout)
        self.assertIn("fetch-tags: true", checkout)

        # The load-bearing part. actions/checkout force-updates the TRIGGERING
        # tag ref to the resolved commit sha, so refs/tags/vX is a commit object
        # inside CI and publish-release.sh's annotated-tag guard rejects a
        # correctly annotated release. fetch-tags does NOT prevent it. Only an
        # explicit forced refspec for that one ref restores the tag object, so
        # assert the refspec and its verification, not just fetch-tags.
        self.assertIn("- name: Restore annotated tag object", checkout)
        self.assertIn(
            '"+refs/tags/${GITHUB_REF_NAME}:refs/tags/${GITHUB_REF_NAME}"', checkout
        )
        self.assertIn(
            'test "$(git cat-file -t "refs/tags/${GITHUB_REF_NAME}")" = tag', checkout
        )

    def test_release_job_serializes_same_tag(self) -> None:
        workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
        release_job = workflow[workflow.index("  release:\n") :]

        self.assertIn(
            "group: release-${{ github.repository }}-${{ github.ref }}", release_job
        )
        self.assertIn("cancel-in-progress: false", release_job)

    def test_releasing_guide_delegates_release_creation_to_ci(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        guide = readme[readme.index("### Releasing\n") : readme.index("## Configuration\n")]

        self.assertIn("git tag -a v2.0.0", guide)
        self.assertIn("git push origin refs/tags/v2.0.0", guide)
        self.assertNotIn("gh release create", guide)

    def test_readme_never_uses_fixed_tmp_binary(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        self.assertNotIn("sudo cp /tmp/shardlure", readme)
        self.assertNotIn("BUILD_BIN", readme)

        deployment = readme[
            readme.index("## Deployment\n") : readme.index(
                "### Manual Journal Export\n"
            )
        ]
        self.assertNotIn("/tmp/shardlure", deployment)
        tokens = (
            "bash scripts/fix-go-sources.sh",
            "Run the exact `sudo install ...` command printed by "
            "`scripts/fix-go-sources.sh`",
            "sudo python3 scripts/shardlure.py finish",
        )
        offsets = [deployment.index(token) for token in tokens]
        self.assertEqual(offsets, sorted(offsets))

    def test_missing_release_creates_then_uploads_and_publishes(self) -> None:
        result, calls = self._run_release("missing")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self._release_actions(calls),
            ["view", "create", "view", "upload", "view", "edit"],
        )
        self._assert_release_call_contracts(calls)
        self.assertIn("--verify-tag", calls[1])
        self.assertIn("--draft", calls[1])
        self.assertIn("--generate-notes", calls[1])
        self.assertIn("--clobber", calls[3])
        self.assertIn("--draft=false", calls[5])

    def test_existing_draft_uploads_without_creating(self) -> None:
        result, calls = self._run_release("draft")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self._release_actions(calls),
            ["view", "view", "upload", "view", "edit"],
        )
        self._assert_release_call_contracts(calls)
        self.assertIn("--clobber", calls[2])
        self.assertIn("--draft=false", calls[4])

    def test_published_release_fails_without_mutation(self) -> None:
        result, calls = self._run_release("published")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._release_actions(calls), ["view"])

    def test_release_view_error_fails_without_mutation(self) -> None:
        result, calls = self._run_release("error")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._release_actions(calls), ["view"])

    def test_publish_does_not_force_latest(self) -> None:
        result, calls = self._run_release("draft")

        self.assertEqual(result.returncode, 0, result.stderr)
        edit_call = next(call for call in calls if call[:2] == ["release", "edit"])
        self.assertIn("--draft=false", edit_call)
        self.assertFalse(
            any(
                argument == "--latest" or argument.startswith("--latest=")
                for argument in edit_call
            )
        )

    def test_release_is_rechecked_before_asset_mutation(self) -> None:
        result, calls = self._run_release("draft_then_published")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._release_actions(calls), ["view", "view"])

    def test_upload_failure_leaves_draft_unpublished(self) -> None:
        result, calls = self._run_release("upload_error")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._release_actions(calls), ["view", "view", "upload"])

    def test_release_published_during_upload_is_not_edited(self) -> None:
        result, calls = self._run_release("draft_published_after_upload")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(
            self._release_actions(calls), ["view", "view", "upload", "view"]
        )

    def test_lightweight_tag_is_rejected_before_github_calls(self) -> None:
        result, calls = self._run_release("missing", tag_kind="lightweight")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("annotated tag", result.stderr)
        self.assertEqual(calls, [])

    def test_tag_commit_must_be_on_origin_main(self) -> None:
        result, calls = self._run_release("missing", tag_on_main=False)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("origin/main", result.stderr)
        self.assertEqual(calls, [])

    def test_remote_annotated_tag_replacement_is_rejected_before_github(self) -> None:
        result, calls = self._run_release("draft", remote_tag_state="replaced")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_remote_annotated_tag_move_is_rejected_before_github(self) -> None:
        result, calls = self._run_release("draft", remote_tag_state="moved")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_remote_tag_deletion_is_rejected_before_github(self) -> None:
        result, calls = self._run_release("draft", remote_tag_state="deleted")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_remote_lightweight_tag_is_rejected_before_github(self) -> None:
        result, calls = self._run_release("draft", remote_tag_state="lightweight")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_remote_lookup_error_is_propagated_before_github(self) -> None:
        result, calls = self._run_release("draft", remote_tag_state="unavailable")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("fatal:", result.stderr)
        self.assertEqual(calls, [])

    def test_remote_tag_is_revalidated_before_create(self) -> None:
        result, calls = self._run_release("missing_remote_deleted_before_create")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._release_actions(calls), ["view"])

    def test_remote_tag_is_revalidated_before_upload(self) -> None:
        result, calls = self._run_release("draft_remote_deleted_before_upload")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._release_actions(calls), ["view", "view"])

    def test_remote_tag_is_revalidated_before_publish(self) -> None:
        result, calls = self._run_release("draft_remote_deleted_before_publish")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._release_actions(calls), ["view", "view", "upload"])


if __name__ == "__main__":
    unittest.main()
