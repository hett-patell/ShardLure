#!/usr/bin/env python3
"""Exercise the checked-out Cowrie redirection backing choice with inert files.

Run Cowrie's PipeProtocol and HoneyPotFilesystem.writes_in_place without
Twisted. The connection owns a redirection until logout. Only its unshared
backings can change in place: an in-flight SFTP upload, a finished capture
and a file shared by cp must stay byte for byte untouched.
"""

import ast
import hashlib
import os
import stat
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_DIR, T_FILE = 1, 2


class FileNotFound(Exception):
    pass


class PermissionDenied(Exception):
    pass


class FakeFS:
    """The HoneyPotFilesystem calls pipe.py makes, over a dict of nodes."""

    def __init__(self):
        self.nodes = {}
        self.backing_files = {}
        self.shared_backing_files = set()

    def resolve_path(self, path, cwd):
        return os.path.normpath(os.path.join(cwd, path))

    def getfile(self, path):
        return self.nodes.get(path)

    def mkfile(self, path, uid, gid, size, mode):
        self.nodes[path] = [os.path.basename(path), T_FILE, uid, gid, size, mode, 0, [], None, None]
        return True

    def update_realfile(self, node, realfile):
        if node is not None and not node[A_REALFILE]:
            node[A_REALFILE] = realfile

    def update_size(self, path, size):
        self.nodes[path][A_SIZE] = size

    def file_contents(self, path):
        return Path(self.nodes[path][A_REALFILE]).read_bytes()


class SharedFsBackingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        shell = COWRIE_HOME / "src/cowrie/shell"
        cls.source = (shell / "pipe.py").read_text()
        tree = ast.parse((shell / "fs.py").read_text())
        fs = next(node for node in tree.body
                  if isinstance(node, ast.ClassDef) and node.name == "HoneyPotFilesystem")
        choice = next(node for node in fs.body
                      if isinstance(node, ast.FunctionDef) and node.name == "writes_in_place")
        scope = {}
        exec(compile(ast.Module(body=[choice], type_ignores=[]), "cowrie_fs", "exec"), scope)
        FakeFS.writes_in_place = scope["writes_in_place"]

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.downloads = Path(directory.name)
        tree = ast.parse(self.source)
        helpers = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
        cls = next(node for node in tree.body
                   if isinstance(node, ast.ClassDef) and node.name == "PipeProtocol")
        methods = [node for node in cls.body if isinstance(node, ast.FunctionDef)
                   and node.name in ("_prepare_output_file", "_needs_new_backing",
                                     "_create_redirect_target", "_reuse_existing_backing",
                                     "_existing_contents", "_emit_redirection_error")]
        fs = SimpleNamespace(FileNotFound=FileNotFound, PermissionDenied=PermissionDenied,
                             T_DIR=T_DIR, T_FILE=T_FILE, A_TYPE=A_TYPE, A_CONTENTS=A_CONTENTS,
                             A_UID=A_UID, A_GID=A_GID, A_SIZE=A_SIZE, A_MODE=A_MODE,
                             A_REALFILE=A_REALFILE)
        scope = dict(
            stat=stat, fs=fs, Any=object,
            temp_download_path=lambda prefix: str(
                self.downloads / f"{prefix}_{uuid.uuid4().hex}"),
        )
        exec(compile(ast.Module(body=helpers + methods, type_ignores=[]), "cowrie_pipe",
                     "exec"), scope)
        self.scope = scope
        self.fs = FakeFS()

    def pipe(self):
        pp = SimpleNamespace(
            protocol=SimpleNamespace(fs=self.fs),
            user={"uid": 0, "gid": 0}, cwd="/root", error_prefix="bash: ",
            redirection_error=False,
            _log=SimpleNamespace(info=lambda *a, **k: None),
            write=lambda data: None, errorWrite=lambda data: None,
        )
        for name in ("_prepare_output_file", "_needs_new_backing", "_create_redirect_target",
                     "_reuse_existing_backing", "_existing_contents", "_emit_redirection_error"):
            setattr(pp, name, self.scope[name].__get__(pp))
        return pp

    def backed(self, path, name, data, mode=0o755):
        real = self.downloads / name
        real.write_bytes(data)
        self.fs.mkfile(path, 0, 0, len(data), stat.S_IFREG | mode)
        self.fs.nodes[path][A_REALFILE] = str(real)
        return real

    def redirect(self, path, append=False):
        return self.pipe()._prepare_output_file(path, append)

    def test_inflight_sftp_temp_is_never_written_or_registered(self):
        data = b"\x7fELF half of the upload"
        for append in (False, True):
            with self.subTest(append=append):
                temp = self.backed("/tmp/up", f"sftp_{uuid.uuid4().hex}", data)
                info = self.redirect("/tmp/up", append)
                self.assertEqual(temp.read_bytes(), data)
                self.assertNotIn(str(temp), self.fs.backing_files)
                self.assertEqual(Path(info["real"]).read_bytes(), data if append else b"")
                self.assertTrue(os.path.basename(info["real"]).startswith("redir_"))
                self.assertEqual(self.fs.nodes["/tmp/up"][A_REALFILE], info["real"])

    def test_finished_capture_is_copied_on_write_keeping_mode(self):
        data = b"\x7fELF captured payload"
        capture = self.backed("/tmp/x", hashlib.sha256(data).hexdigest(), data)
        info = self.redirect("/tmp/x", append=True)
        self.assertEqual(capture.read_bytes(), data)
        self.assertEqual(Path(info["real"]).read_bytes(), data)
        self.assertEqual(info["written"], len(data))
        self.assertEqual(stat.S_IMODE(self.fs.nodes["/tmp/x"][A_MODE]), 0o755)
        info = self.redirect("/tmp/x", append=False)
        self.assertEqual(capture.read_bytes(), data)
        self.assertEqual(info["written"], 0)

    def test_channels_of_one_connection_append_to_one_backing(self):
        first = self.redirect("/root/f")
        Path(first["real"]).write_bytes(b"a\n")
        self.fs.update_size("/root/f", 2)
        second = self.redirect("/root/f", append=True)
        self.assertEqual(self.fs.backing_files, {first["real"]: "/root/f"})
        self.assertEqual(second["real"], first["real"])
        self.assertEqual(second["written"], 2)

    def test_foreign_or_copied_redirection_temp_is_copied_on_write(self):
        for copied in (False, True):
            with self.subTest(copied=copied):
                other = self.backed("/root/f", f"redir_{uuid.uuid4().hex}", b"theirs\n", mode=0o644)
                if copied:
                    self.fs.backing_files[str(other)] = "/root/original"
                    self.fs.shared_backing_files.add(str(other))
                info = self.redirect("/root/f", append=True)
                self.assertNotEqual(info["real"], str(other))
                self.assertEqual(other.read_bytes(), b"theirs\n")
                self.assertEqual(Path(info["real"]).read_bytes(), b"theirs\n")

    def test_new_file_gets_a_redirection_temp(self):
        info = self.redirect("/root/new")
        self.assertTrue(os.path.basename(info["real"]).startswith("redir_"))
        self.assertEqual(info["written"], 0)


if __name__ == "__main__":
    COWRIE_HOME = Path(sys.argv.pop(1))
    unittest.main()
