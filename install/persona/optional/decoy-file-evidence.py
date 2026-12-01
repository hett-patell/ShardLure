#!/usr/bin/env python3
"""Opt-in Cowrie instrumentation for ShardLure synthetic decoy-file evidence.

This is deliberately NOT in apply-patches.py's PATCHES tuple: it is a separate
operator action, not part of the default persona/stealth set, and it must not
change command output, credentials, timing, or the Cowrie pin.

Apply after the standard persona patch set, not before it:
  python3 decoy-file-evidence.py COWRIE_HOME
Check:  python3 decoy-file-evidence.py COWRIE_HOME --check
Revert: python3 decoy-file-evidence.py COWRIE_HOME --revert
Revert before a Cowrie upgrade, re-apply after the new pin is patched. It is
not part of apply-patches.py and does not change install/cowrie.commit.

Emission (passive JSON log only):
  eventid      cowrie.shardlure.decoy_file
  decoy_asset  one of the 11 stable IDs for install/persona/bait
  decoy_mode   read     = emulated file_contents success
               denied   = FileNotFound/IsADirectoryError for a declared asset
               transfer = first non-empty SFTP readChunk for a declared asset
Cowrie's EventLog adds timestamp, src_ip, session, sensor and uuid. No path,
command text, file contents, credentials, byte count, or payload is emitted.
"""
from __future__ import annotations

import sys
from pathlib import Path


HELPER_OLD = r'''SPECIAL_PATHS: list[str] = ["/sys", "/proc", "/dev/pts"]


class _statobj:
'''

HELPER_NEW = r'''SPECIAL_PATHS: list[str] = ["/sys", "/proc", "/dev/pts"]


# ShardLure opt-in decoy-file instrumentation. Only these synthetic bait paths
# are reported, and the event carries a stable asset id -- never command text, a
# path body, file contents, credentials, or bytes. A command that names a path
# is a reference, not an access; only the filesystem boundary reports.
_SHARDLURE_DECOY_ASSETS: dict[str, str] = {
    "/etc/nginx/sites-available/api.conf": "etc_nginx_sites_available_api_conf",
    "/home/deploy/.ssh/id_rsa": "home_deploy_ssh_id_rsa",
    "/home/ubuntu/.aws/config": "home_ubuntu_aws_config",
    "/home/ubuntu/.aws/credentials": "home_ubuntu_aws_credentials",
    "/opt/app/.env": "opt_app_env",
    "/opt/app/config/database.yml": "opt_app_config_database_yml",
    "/opt/app/docker-compose.yml": "opt_app_docker_compose_yml",
    "/opt/app/secrets/stripe.env": "opt_app_secrets_stripe_env",
    "/root/.bash_history": "root_bash_history",
    "/var/backups/nightly/README.txt": "var_backups_nightly_readme_txt",
    "/var/backups/nightly/db_credentials.txt": "var_backups_nightly_db_credentials_txt",
}


def _shardlure_decoy_emit(events: Any, asset: str, mode: str) -> None:
    """Emit one passive event; never alter emulation behavior or output."""
    if events is None or not asset:
        return
    try:
        events.dispatch(
            "cowrie.shardlure.decoy_file",
            "Synthetic asset %(decoy_asset)s %(decoy_mode)s",
            decoy_asset=asset,
            decoy_mode=mode,
        )
    except Exception:
        return


class _statobj:
'''

CONTENTS_OLD = r'''    def file_contents(self, target: str) -> bytes:
        """
        Retrieve the content of a file in the honeyfs
        It follows links.
        It retrieves the content in this order
        1) if there's honeyfs, (A_REALFILE)
        2) built-in contents (A_CONTENTS) from the pickle file
        3) a generic binary header
        """
        path: str = self.resolve_path(target, posixpath.dirname(target))
        if not path or not self.exists(path):
'''

CONTENTS_NEW = r'''    def file_contents(self, target: str) -> bytes:
        """Retrieve file contents at the emulation boundary.

        The optional ShardLure instrumentation reports only declared synthetic
        assets; a path named in a command is never treated as an access.
        """
        path: str = self.resolve_path(target, posixpath.dirname(target))
        asset: str = _SHARDLURE_DECOY_ASSETS.get(path, "")
        try:
            data: bytes = self._file_contents(path)
        except (FileNotFound, IsADirectoryError):
            _shardlure_decoy_emit(getattr(self, "events", None), asset, "denied")
            raise
        _shardlure_decoy_emit(getattr(self, "events", None), asset, "read")
        return data

    def _file_contents(self, path: str) -> bytes:
        """
        Retrieve the content of a file in the honeyfs
        It follows links.
        It retrieves the content in this order
        1) if there's honeyfs, (A_REALFILE)
        2) built-in contents (A_CONTENTS) from the pickle file
        3) a generic binary header
        """
        if not path or not self.exists(path):
'''

PROTOCOL_OLD = r'''        self.events = pt.events
        self.sessionno = pt.transport.sessionno
'''

PROTOCOL_NEW = r'''        self.events = pt.events
        # ShardLure opt-in decoy instrumentation: shell reads reach the
        # filesystem through this session's own emitter. SFTP binds its own in
        # filetransfer.py. No output or timing behavior changes.
        try:
            self.fs.events = self.events
        except Exception:
            pass
        self.sessionno = pt.transport.sessionno
'''

IMPORT_OLD = r'''from cowrie.shell.fs import FileNotFound, PermissionDenied
'''

IMPORT_NEW = r'''from cowrie.shell.fs import (
    FileNotFound,
    PermissionDenied,
    _SHARDLURE_DECOY_ASSETS,
    _shardlure_decoy_emit,
)
'''

ATTR_OLD = r'''    contents: bytes
    bytesReceivedLimit: int = CowrieConfig.getint(
'''

ATTR_NEW = r'''    contents: bytes
    _shardlure_decoy_reported: bool = False
    bytesReceivedLimit: int = CowrieConfig.getint(
'''

READCHUNK_OLD = r'''    def readChunk(self, offset: int, length: int) -> bytes:
        return self.contents[offset : offset + length]
'''

READCHUNK_NEW = r'''    def readChunk(self, offset: int, length: int) -> bytes:
        data: bytes = self.contents[offset : offset + length]
        # ShardLure opt-in decoy evidence: bytes actually delivered through the
        # SFTP read path, reported once per opened synthetic asset. No contents
        # or byte count leave the sensor.
        if data and not self._shardlure_decoy_reported:
            self._shardlure_decoy_reported = True
            asset: str = _SHARDLURE_DECOY_ASSETS.get(self.filename, "")
            _shardlure_decoy_emit(
                getattr(self.sftpserver.fs, "events", None), asset, "transfer"
            )
        return data
'''

# (relative source path, replacement pairs in application order)
PATCHES = (
    ("src/cowrie/shell/fs.py", ((HELPER_OLD, HELPER_NEW), (CONTENTS_OLD, CONTENTS_NEW))),
    ("src/cowrie/shell/protocol.py", ((PROTOCOL_OLD, PROTOCOL_NEW),)),
    (
        "src/cowrie/shell/filetransfer.py",
        ((IMPORT_OLD, IMPORT_NEW), (ATTR_OLD, ATTR_NEW), (READCHUNK_OLD, READCHUNK_NEW)),
    ),
)


def _state(content: str, old: str, new: str) -> str:
    if content.count(new) == 1:
        return "new"
    if content.count(old) == 1:
        return "old"
    return "partial"


def main() -> int:
    args = sys.argv[1:]
    if (
        len(args) not in (1, 2)
        or not args[0]
        or args[0] in ("--check", "--revert")
        or (len(args) == 2 and args[1] not in ("--check", "--revert"))
    ):
        print(
            f"usage: {Path(sys.argv[0]).name} COWRIE_HOME [--check|--revert]",
            file=sys.stderr,
        )
        return 2

    cowrie_home = Path(args[0])
    mode = args[1] if len(args) == 2 else "--apply"

    contents: dict[Path, str] = {}
    states: list[str] = []
    for rel, blocks in PATCHES:
        path = cowrie_home / rel
        try:
            content = path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"  [FAIL] {path}: {exc}", file=sys.stderr)
            return 1
        contents[path] = content
        for old, new in blocks:
            state = _state(content, old, new)
            if state == "partial":
                print(
                    f"  [FAIL] {path}: target is neither pristine nor fully "
                    "instrumented - upstream code changed or an earlier apply "
                    "was interrupted",
                    file=sys.stderr,
                )
                return 1
            states.append(state)

    all_new = all(state == "new" for state in states)
    all_old = all(state == "old" for state in states)
    if not (all_new or all_old):
        print(
            "  [FAIL] decoy instrumentation is split across files; "
            "revert or reapply before changing it",
            file=sys.stderr,
        )
        return 1

    if mode == "--check":
        state = "instrumented" if all_new else "pristine"
        print(f"[decoy-file-evidence] compatible ({state})")
        return 0

    if mode == "--revert":
        if all_old:
            print("[decoy-file-evidence] already pristine")
            return 0
        for path, blocks in reversed([(p, PATCHES[i][1]) for i, p in enumerate(contents)]):
            content = contents[path]
            for old, new in reversed(blocks):
                if content.count(new) != 1:
                    print(f"  [FAIL] {path}: cannot revert a partial target", file=sys.stderr)
                    return 1
                content = content.replace(new, old, 1)
            contents[path] = content
    else:
        if all_new:
            print("[decoy-file-evidence] already instrumented")
            return 0
        for path, blocks in zip(contents, (blocks for _, blocks in PATCHES)):
            content = contents[path]
            for old, new in blocks:
                if content.count(old) != 1:
                    print(f"  [FAIL] {path}: cannot apply a partial target", file=sys.stderr)
                    return 1
                content = content.replace(old, new, 1)
            contents[path] = content

    # Preflight passed for every file: write only now, so a partial failure
    # never leaves Cowrie half-instrumented.
    for path, content in contents.items():
        path.write_text(content, encoding="utf-8")

    if mode == "--revert":
        print("[decoy-file-evidence] reverted; a Cowrie restart is required")
    else:
        print("[decoy-file-evidence] applied; a Cowrie restart is required")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
