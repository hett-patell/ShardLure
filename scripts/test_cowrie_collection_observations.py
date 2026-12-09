#!/usr/bin/env python3
"""Exercise pinned collection hooks with inert SSH and filesystem fixtures."""
import ast
import errno
import os
from pathlib import Path
import struct
import sys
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
        cls.clock = SimpleNamespace(now=0.0)
        cls.transport_class = load_class(
            "ssh/transport.py", "HoneyPotSSHTransport",
            members={"_sftp_upload_hard_deadline", "_sftp_upload_last_progress",
                     "note_sftp_upload_progress", "timeoutConnection", "setService"},
            time=SimpleNamespace(monotonic=lambda: cls.clock.now),
            transport=SimpleNamespace(SSHServerTransport=SimpleNamespace(setService=lambda *_: None)),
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
            write=write or (lambda _: None), close=close or (lambda _: result),
        )
        if write is None:
            def write(fd_arg, data):
                self.assertIs(fd_arg, fd)
                writes.append(data)
                return len(data)
            fs.write = write
        transport = SimpleNamespace(note_sftp_upload_progress=lambda: self.progress.append(len(writes)))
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

    def transport_timer(self):
        timer = self.transport_class()
        self.clock.now = 0
        timer.interactive_timeout = 300
        timer.incomingCompressionType = timer.outgoingCompressionType = b"none"
        timer._log = SimpleNamespace(info=lambda _: None)
        timer.transport = SimpleNamespace(loseConnection=lambda: setattr(timer, "closed", True))
        timer.closed = False
        timer.setTimeout = lambda delay: setattr(timer, "alarm", self.clock.now + delay)
        service = SimpleNamespace(name=b"ssh-connection")
        timer.setService(service)

        def advance(at):
            while not timer.closed and timer.alarm <= at:
                self.clock.now = timer.alarm
                timer.timeoutConnection()
            self.clock.now = at

        return timer, service, advance

    def test_no_progress_keeps_the_original_deadline(self):
        timer, service, advance = self.transport_timer()
        advance(299)
        timer.setService(service)
        self.assertFalse(timer.closed)
        advance(300)
        self.assertTrue(timer.closed)

    def test_sftp_stall_expires_after_last_write(self):
        timer, _, advance = self.transport_timer()
        advance(295)
        timer.note_sftp_upload_progress()
        advance(300)
        self.assertFalse(timer.closed)
        advance(324)
        self.assertFalse(timer.closed)
        advance(325)
        self.assertTrue(timer.closed)

    def test_sftp_same_connection_hard_deadline_wins_over_progress(self):
        timer, service, advance = self.transport_timer()
        for at in (*range(290, 891, 20), 899):
            advance(at)
            self.assertFalse(timer.closed)
            timer.note_sftp_upload_progress()
        timer.setService(service)
        advance(900)
        self.assertTrue(timer.closed)


if __name__ == "__main__":
    COWRIE_HOME = Path(sys.argv.pop(1))
    unittest.main()
