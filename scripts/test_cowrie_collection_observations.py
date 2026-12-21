#!/usr/bin/env python3
"""Exercise pinned collection hooks with inert SSH and filesystem fixtures."""
import ast
import errno
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import posixpath
import stat
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest


COWRIE_HOME = None


def load_class(path, name, *, members=None, **scope):
    file = COWRIE_HOME / "src/cowrie" / path
    tree = ast.parse(file.read_text(encoding="utf-8"), filename=str(file))
    node = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name)
    if members is not None:
        node.bases = []
        node.body = [member for member in node.body
                     if (member.name if isinstance(member, ast.FunctionDef)
                         else member.target.id if isinstance(member, ast.AnnAssign) else None) in members]
    future = ast.parse("from __future__ import annotations").body
    exec(compile(ast.Module(body=[*future, node], type_ignores=[]), str(file), "exec"), scope)
    return scope[name]


def get_ns(wire):
    length, = struct.unpack_from("!I", wire)
    return wire[4:4 + length], wire[4 + length:]


class BaseSession:
    def __init__(self, conn):
        self.conn = conn
        self.accepted = 1
        self.requests = []

    def request(self, data):
        self.requests.append(data)
        return self.accepted

    request_exec = request_shell = request_subsystem = request


class SFTPError(Exception):
    pass


READ, WRITE, APPEND, CREAT, TRUNC, EXCL = (1 << n for n in range(6))
GLOBAL_REQUEST, CHANNEL_OPEN, WINDOW_ADJUST, CHANNEL_DATA, CHANNEL_FAILURE = 80, 90, 93, 94, 100


@unittest.skipUnless(__name__ == "__main__", "run with the patched Cowrie checkout path")
class CollectionObservations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.channel = load_class(
            "ssh/session.py", "HoneyPotSSHSession",
            session=SimpleNamespace(SSHSession=BaseSession), getNS=get_ns, Logger=object,
        )
        cls.sftp_file = load_class(
            "shell/filetransfer.py", "CowrieSFTPFile", os=os,
            implementer=lambda _: lambda cls: cls, ISFTPFile=object(),
            CowrieConfig=SimpleNamespace(getint=lambda *_a, fallback: fallback),
            FXF_READ=READ, FXF_WRITE=WRITE, FXF_APPEND=APPEND, FXF_CREAT=CREAT,
            FXF_TRUNC=TRUNC, FXF_EXCL=EXCL,
            filetransfer=SimpleNamespace(SFTPError=SFTPError, FX_FAILURE=4),
        )
        cls.event_log = load_class("core/events.py", "EventLog")
        cls.json_output = load_class("output/jsonlog.py", "Output", members={"write"}, json=json)
        cls.clock = SimpleNamespace(now=0.0)
        cls.transport_class = load_class(
            "ssh/transport.py", "HoneyPotSSHTransport",
            members={"_logged_in", "dispatchMessage", "_sftp_uploads", "_sftp_upload_deadline",
                     "begin_sftp_upload", "end_sftp_upload", "_sftp_upload_last_progress",
                     "_sftp_upload_has_opened", "_sftp_upload_initial_until",
                     "sftp_close_reason", "note_sftp_upload_progress", "timeoutConnection",
                     "setService", "connectionLost", "_emit_connect_pending", "startTime"},
            time=SimpleNamespace(monotonic=lambda: cls.clock.now, time=lambda: cls.clock.now),
            connectionDone=None, struct=struct,
            MSG_CHANNEL_OPEN=CHANNEL_OPEN, MSG_CHANNEL_FAILURE=CHANNEL_FAILURE,
            transport=SimpleNamespace(SSHServerTransport=SimpleNamespace(
                dispatchMessage=lambda *_: None,
                setService=lambda *_: None, connectionLost=lambda timer, _: timer.close_handles(),
            )),
        )

    def setUp(self):
        self.records = []
        self.progress = []
        self.log = self.event_log(SimpleNamespace(dispatch=self.records.append),
                                  session="owned", src_ip="127.0.0.1")

    def test_only_accepted_requests_report_mode_without_request_contents(self):
        channel = self.channel(SimpleNamespace(transport=SimpleNamespace(events=self.log)))
        cases = [(channel.request_exec, b"echo inert", "exec"),
                 (channel.request_shell, b"", "shell"),
                 (channel.request_subsystem, b"\x00\x00\x00\x04sftp", "sftp")]
        for method, data, _ in cases:
            self.assertEqual(method(data), 1)
        other = b"\x00\x00\x00\x05other"
        self.assertEqual(channel.request_subsystem(other), 1)
        channel.accepted = 0
        for method, data, _ in cases:
            self.assertEqual(method(data), 0)
        self.assertEqual(channel.requests, [row[1] for row in cases] + [other]
                         + [row[1] for row in cases])
        expected = [dict(eventid="cowrie.shardlure.ssh_request", request_mode=mode,
                         session="owned", src_ip="127.0.0.1") for _, _, mode in cases]
        self.assertEqual(self.fields(), expected)

    def fields(self):
        return [{key: value for key, value in record.items() if key != "format"}
                for record in self.records]

    def assert_outcome(self, outcome, **counts):
        self.assertEqual(self.fields(), [dict(
            eventid="cowrie.shardlure.transfer_outcome", session="owned", src_ip="127.0.0.1",
            transfer_protocol="sftp", transfer_outcome=outcome, **counts,
        )])

    def handle(self, *, flags=WRITE, limit=0, write=None, close=None):
        sizes, writes = [], []
        fd = object()
        result = object()
        fs = SimpleNamespace(
            events=self.log, open=lambda *_: fd, file_contents=lambda _: b"inert",
            lseek=lambda *_: None, update_size=lambda *args: sizes.append(args),
            write=write, close=close or (lambda *_: result),
        )
        if write is None:
            def write(fd_arg, data):
                self.assertIs(fd_arg, fd)
                writes.append(data)
                return len(data)
            fs.write = write
        transport = SimpleNamespace(sftp_close_reason="closed",
                                    begin_sftp_upload=lambda: None, end_sftp_upload=lambda: None,
                                    note_sftp_upload_progress=lambda: self.progress.append(len(writes)))
        server = SimpleNamespace(fs=fs, avatar=SimpleNamespace(conn=SimpleNamespace(transport=transport)))
        handle = self.sftp_file(server, "inert-filename", flags, {})
        handle.bytesReceivedLimit = limit
        return handle, sizes, writes, result

    def test_close_does_not_infer_length_from_sparse_or_overlapping_writes(self):
        handle, sizes, writes, result = self.handle()
        handle.writeChunk(4096, b"abc")
        handle.writeChunk(4096, b"de")
        self.assertIs(handle.close(), result)
        self.assertEqual(sizes, [("inert-filename", 4099)])
        self.assertEqual(self.progress, [1, 2])
        self.assertEqual(writes, [b"abc", b"de"])
        self.assertIs(handle.close(), result)
        self.assert_outcome("closed_unknown", received_bytes=5)

    def test_read_only_close_does_not_report_upload(self):
        handle, _, _, result = self.handle(flags=READ)
        self.assertIs(handle.close(), result)
        self.assertEqual(self.records, [])

    def test_quota_excludes_rejected_bytes_and_is_not_followed_by_close_outcome(self):
        handle, sizes, writes, result = self.handle(limit=3)
        handle.writeChunk(0, b"abc")
        for _ in range(2):
            with self.assertRaises(SFTPError):
                handle.writeChunk(3, b"no")
        self.assertIs(handle.close(), result)
        self.assertEqual(handle.bytesReceived, 7)
        self.assertEqual(sizes, [("inert-filename", 5)])
        self.assertEqual(writes, [b"abc"])
        self.assert_outcome("quota", received_bytes=3)
        self.assertEqual(self.progress, [1])  # rejected attempts do not extend the timer

    def test_write_error_propagates_without_claiming_failed_bytes(self):
        error = OSError(errno.ENOSPC, "inert write failure")

        def fail(*_):
            raise error

        handle, _, _, result = self.handle(write=fail)
        with self.assertRaises(OSError) as raised:
            handle.writeChunk(0, b"abc")
        self.assertIs(raised.exception, error)
        self.assertIs(handle.close(), result)
        self.assert_outcome("write_error")
        self.assertEqual(self.progress, [])

    def test_short_write_keeps_return_value_and_reports_only_written_bytes(self):
        handle, _, _, _ = self.handle(write=lambda *_: 1)
        self.assertIsNone(handle.writeChunk(0, b"abc"))
        handle.close()
        self.assert_outcome("write_error", received_bytes=1)
        self.assertEqual(self.progress, [])

    def test_close_error_propagates_without_claiming_stored_bytes(self):
        error = OSError(errno.EIO, "inert close failure")

        def fail(*_):
            raise error

        handle, _, _, _ = self.handle(close=fail)
        handle.writeChunk(0, b"abc")
        with self.assertRaises(OSError) as raised:
            handle.close()
        self.assertIs(raised.exception, error)
        self.assert_outcome("write_error")

    def test_empty_and_read_only_writes_do_not_buy_grace(self):
        handle, _, _, _ = self.handle()
        handle.writeChunk(0, b"")
        handle, _, _, _ = self.handle(flags=READ)
        handle.writeChunk(0, b"inert")
        self.assertEqual(self.progress, [])

    def upload_fs(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.downloads = Path(directory.name)
        sequence = itertools.count()
        # Only the virtual node operations are inert. Use the actual fd,
        # capture publication, EventLog and JSON writer from the pin.
        fs_class = load_class(
            "shell/fs.py", "HoneyPotFilesystem", members={"open", "write", "lseek", "close"},
            os=os, stat=stat, hashlib=hashlib, posixpath=posixpath, A_REALFILE=9,
            CowrieConfig=SimpleNamespace(get=lambda *_: directory.name),
            temp_download_path=lambda prefix: str(self.downloads / f"{prefix}_{next(sequence)}"),
        )
        fs = fs_class()
        fs.tempfiles, fs.filenames = {}, {}
        fs.events = self.log
        fs.mkfile = fs.update_size = fs.update_realfile = fs.getfile = lambda *_: None

        def close_unfinished():
            for fd in fs.tempfiles:
                os.close(fd)

        self.addCleanup(close_unfinished)
        return fs

    def open_upload(self, timer, name="fixture"):
        server = SimpleNamespace(fs=timer.fs, avatar=SimpleNamespace(conn=SimpleNamespace(transport=timer)))
        handle = self.sftp_file(server, "/tmp/" + name, WRITE | CREAT | TRUNC, {})
        timer.handles.append(handle)
        return handle

    def assert_uploads(self, *expected):
        output = self.json_output()
        output.epoch_timestamp = False
        output.outfile = io.StringIO()
        for record in self.records:
            output.write(record)
        uploads = []
        for line in output.outfile.getvalue().splitlines():
            row = json.loads(line)
            if row["eventid"] == "cowrie.session.file_upload":
                uploads.append((row["filename"], row["shasum"], row["sftp_close_reason"]))
                self.assertEqual(row["outfile"], str(self.downloads / row["shasum"]))
                self.assertEqual(row["session"], "owned")
            else:
                self.assertNotIn("sftp_close_reason", row)
        self.assertEqual(uploads, [(name, hashlib.sha256(data).hexdigest(), reason)
                                   for name, data, reason in expected])

    def transport_timer(self):
        timer = self.transport_class()
        self.clock.now = 0
        timer.interactive_timeout = 300
        timer.incomingCompressionType = timer.outgoingCompressionType = b"none"
        timer._log = SimpleNamespace(info=lambda _: None)
        timer.fs = self.upload_fs()
        timer.events = self.log
        timer.handles = []
        timer.closed = False

        def close_handles():
            timer.closed = True
            for handle in timer.handles:
                handle.close()

        # Immediate teardown makes setting the reason after either call too late.
        timer.close_handles = close_handles
        timer.transport = SimpleNamespace(loseConnection=timer.connectionLost)

        def set_timeout(delay):
            timer.timeOut = delay
            timer.alarm = None if delay is None else self.clock.now + delay

        timer.setTimeout = set_timeout
        timer.resetTimeout = lambda: set_timeout(timer.timeOut)
        service = SimpleNamespace(name=b"ssh-connection")
        timer.setService(service)

        def advance(at):
            while not timer.closed and timer.alarm <= at:
                self.clock.now = timer.alarm
                timer.timeoutConnection()
            self.clock.now = at

        return timer, service, advance

    def test_handle_close_and_transport_teardown_label_only_their_own_uploads(self):
        timer, _, _ = self.transport_timer()
        self.open_upload(timer, "first").writeChunk(0, b"same")
        self.open_upload(timer, "second").writeChunk(0, b"same")
        timer.handles.pop(0).close()
        # Even past a deadline, a transport loss without the timeout callback
        # is not evidence of a timeout. The two handles share a SHA and fs.
        self.clock.now = 901
        timer.connectionLost()
        self.assert_uploads(("first", b"same", "closed"),
                            ("second", b"same", "connection_lost"))

    def test_quota_outcome_survives_transport_teardown(self):
        timer, _, _ = self.transport_timer()
        handle = self.open_upload(timer)
        handle.bytesReceivedLimit = 3
        handle.writeChunk(0, b"abc")
        with self.assertRaises(SFTPError):
            handle.writeChunk(3, b"def")
        timer.connectionLost()
        self.assert_uploads(("fixture", b"abc", "connection_lost"))
        outcomes = [(row["transfer_outcome"], row["received_bytes"]) for row in self.records
                    if row["eventid"] == "cowrie.shardlure.transfer_outcome"]
        self.assertEqual(outcomes, [("quota", 3)])

    def test_shell_channel_traffic_resets_idle_but_keepalive_does_not(self):
        timer, _, advance = self.transport_timer()
        for at, message in ((250, CHANNEL_OPEN), (500, CHANNEL_DATA), (750, WINDOW_ADJUST)):
            advance(at)
            timer.dispatchMessage(message, b"")
        advance(1000)
        timer.dispatchMessage(GLOBAL_REQUEST, b"")
        advance(1049)
        self.assertFalse(timer.closed)
        advance(1050)
        self.assertTrue(timer.closed)

    def test_no_progress_keeps_the_original_deadline(self):
        timer, service, advance = self.transport_timer()
        advance(240)
        timer.dispatchMessage(CHANNEL_OPEN, b"")
        handle = self.open_upload(timer)
        advance(299)
        timer.dispatchMessage(CHANNEL_DATA, b"")
        handle.writeChunk(0, b"")
        timer.setService(service)
        self.assertFalse(timer.closed)
        advance(300)
        self.assertTrue(timer.closed)
        self.assert_uploads(("fixture", b"", "session_timeout"))

    def test_first_late_writable_open_allows_a_normal_first_write(self):
        timer, _, advance = self.transport_timer()
        advance(250)
        timer.dispatchMessage(CHANNEL_DATA, b"")
        advance(350)
        handle = self.open_upload(timer)
        advance(351)
        self.assertFalse(timer.closed)
        handle.writeChunk(0, b"ordinary contents")
        timer.handles.pop().close()
        self.assert_uploads(("fixture", b"ordinary contents", "closed"))

    def test_late_first_open_is_clamped_to_login_hard_deadline(self):
        timer, _, advance = self.transport_timer()
        for at in (250, 500, 750):
            advance(at)
            timer.dispatchMessage(CHANNEL_DATA, b"")
        advance(895)
        self.open_upload(timer, "first")
        advance(898)
        self.assertFalse(timer.closed)
        self.open_upload(timer, "parallel")
        advance(899)
        self.assertFalse(timer.closed)
        advance(900)
        self.assertTrue(timer.closed)
        self.assert_uploads(("first", b"", "hard_timeout"), ("parallel", b"", "hard_timeout"))

    def test_subsequent_upload_does_not_get_a_fresh_initial_grace(self):
        timer, _, advance = self.transport_timer()
        advance(250)
        timer.dispatchMessage(CHANNEL_DATA, b"")
        advance(350)
        self.open_upload(timer, "first")
        advance(355)
        self.assertFalse(timer.closed)
        timer.handles.pop().close()
        advance(360)
        self.open_upload(timer, "second")
        advance(360)
        self.assertTrue(timer.closed)
        self.assert_uploads(("first", b"", "closed"), ("second", b"", "session_timeout"))

    def test_quota_packets_cannot_extend_sftp_grace(self):
        timer, _, advance = self.transport_timer()
        handle = self.open_upload(timer)
        handle.bytesReceivedLimit = 5
        advance(295)
        timer.dispatchMessage(CHANNEL_DATA, b"")
        handle.writeChunk(0, b"inert")
        advance(300)
        self.assertFalse(timer.closed)
        advance(324)
        timer.dispatchMessage(CHANNEL_DATA, b"")
        with self.assertRaises(SFTPError):
            handle.writeChunk(5, b"more")
        self.assertFalse(timer.closed)
        advance(325)
        self.assertTrue(timer.closed)
        self.assert_uploads(("fixture", b"inert", "idle_timeout"))

    def test_one_handle_close_does_not_release_another_upload_deadline(self):
        timer, _, advance = self.transport_timer()
        self.open_upload(timer, "first")
        second = self.open_upload(timer, "second")
        advance(295)
        second.writeChunk(0, b"inert")
        advance(310)
        timer.handles.pop(0).close()
        timer.dispatchMessage(WINDOW_ADJUST, b"")
        advance(325)
        self.assertTrue(timer.closed)
        self.assert_uploads(("first", b"", "closed"), ("second", b"inert", "idle_timeout"))

    def test_shell_resumes_ordinary_idle_interval_after_last_upload(self):
        timer, _, advance = self.transport_timer()
        handle = self.open_upload(timer)
        advance(295)
        handle.writeChunk(0, b"inert")
        advance(310)
        timer.handles.pop().close()
        advance(600)
        timer.dispatchMessage(CHANNEL_DATA, b"")
        advance(899)
        self.assertFalse(timer.closed)
        advance(900)
        self.assertTrue(timer.closed)
        self.assert_uploads(("fixture", b"inert", "closed"))

    def test_delayed_idle_callback_does_not_become_a_hard_timeout(self):
        timer, _, advance = self.transport_timer()
        advance(295)
        self.open_upload(timer).writeChunk(0, b"inert")
        advance(300)
        self.clock.now = 901
        timer.timeoutConnection()
        self.assert_uploads(("fixture", b"inert", "idle_timeout"))

    def test_sftp_same_connection_hard_deadline_wins_over_progress(self):
        timer, service, advance = self.transport_timer()
        handle = self.open_upload(timer)
        for at in (*range(290, 891, 20), 899):
            advance(at)
            self.assertFalse(timer.closed)
            timer.dispatchMessage(CHANNEL_DATA, b"")
            handle.writeChunk(0, b"inert")
        timer.setService(service)
        advance(900)
        self.assertTrue(timer.closed)
        self.assert_uploads(("fixture", b"inert", "hard_timeout"))


if __name__ == "__main__":
    COWRIE_HOME = Path(sys.argv.pop(1))
    unittest.main()
