#!/usr/bin/env python3
"""Bound progressing SFTP uploads (#25) and record why each handle closed."""
import sys
from pathlib import Path


OLD = '''\
    def timeoutConnection(self) -> None:
        """
        Make sure all sessions time out eventually: before the login after
        authentication_timeout, after it once no channel has seen traffic
        for interactive_timeout.
        """
        self._log.info("Timeout reached in HoneyPotSSHTransport")
        self.transport.loseConnection()
'''
LEGACY = '''\
    _sftp_uploads: int = 0
    _sftp_upload_deadline: float = 0.0
    _sftp_upload_last_progress: float | None = None
    sftp_close_reason: str = "closed"

    def begin_sftp_upload(self) -> None:
        # Channel setup may already have reset the ordinary idle timer.
        # While uploads are open, use the deadline measured from login.
        if not self._sftp_uploads:
            self.setTimeout(max(0, self._sftp_upload_deadline - time.monotonic()))
        self._sftp_uploads += 1

    def end_sftp_upload(self) -> None:
        self._sftp_uploads -= 1
        if not self._sftp_uploads:
            self._sftp_upload_last_progress = None
            if self.sftp_close_reason == "closed":
                self.setTimeout(self.interactive_timeout)

    def note_sftp_upload_progress(self) -> None:
        self._sftp_upload_last_progress = time.monotonic()

    def timeoutConnection(self) -> None:
        # Only successful nonempty writes buy grace. Record the deadline
        # that won, not how late the reactor happened to run the callback.
        progress = self._sftp_upload_last_progress
        if progress is not None:
            hard = self._sftp_upload_deadline + 2 * self.interactive_timeout
            idle = progress + min(30, self.interactive_timeout)
            remaining = min(hard, idle) - time.monotonic()
            if remaining > 0:
                self.setTimeout(remaining)
                return
            self.sftp_close_reason = "hard_timeout" if hard <= idle else "idle_timeout"
        else:
            self.sftp_close_reason = "session_timeout"
        self._log.info("Timeout reached in HoneyPotSSHTransport")
        self.transport.loseConnection()
'''
NEW = LEGACY.replace(
    "    sftp_close_reason: str",
    "    _sftp_upload_has_opened: bool = False\n"
    "    _sftp_upload_initial_until: float | None = None\n"
    "    sftp_close_reason: str",
).replace(
    "        if not self._sftp_uploads:\n"
    "            self.setTimeout(max(0, self._sftp_upload_deadline - time.monotonic()))",
    """        if not self._sftp_uploads:
            now = time.monotonic()
            until = self._sftp_upload_deadline
            self._sftp_upload_initial_until = None
            if self._logged_in and not self._sftp_upload_has_opened and now >= until:
                # A still-active shell may first open an upload after the
                # login deadline. Give it one short wait for its first write,
                # without moving the login-anchored hard cap.
                hard = until + 2 * self.interactive_timeout
                until = self._sftp_upload_initial_until = min(
                    hard, now + min(30, self.interactive_timeout)
                )
            self._sftp_upload_has_opened = True
            self.setTimeout(max(0, until - now))""",
    1,
).replace(
    "        # Only successful nonempty writes buy grace. Record the deadline",
    "        # Only successful nonempty writes renew grace. Record the deadline",
).replace(
    '        else:\n            self.sftp_close_reason = "session_timeout"',
    '''        elif self._sftp_uploads and self._sftp_upload_initial_until == (
            self._sftp_upload_deadline + 2 * self.interactive_timeout
        ):
            self.sftp_close_reason = "hard_timeout"
        else:
            self.sftp_close_reason = "session_timeout"''',
)
OLD_LOST = '''\
        self.setTimeout(None)
        transport.SSHServerTransport.connectionLost(self, reason)
'''
NEW_LOST = '''\
        self.setTimeout(None)
        # Conch closes any remaining SFTP handles inside connectionLost.
        if self.sftp_close_reason == "closed":
            self.sftp_close_reason = "connection_lost"
        transport.SSHServerTransport.connectionLost(self, reason)
'''
OLD_AUTH = '''\
        # Reset timeout. Not everyone opens shell so need timeout at transport level
        if service.name == b"ssh-connection":
            self._logged_in = True
            self.setTimeout(self.interactive_timeout)
'''
NEW_AUTH = '''\
        # Anchor the upload deadline once, independent of later channel activity.
        if service.name == b"ssh-connection" and not self._logged_in:
            self._logged_in = True
            self._sftp_upload_deadline = time.monotonic() + self.interactive_timeout
            self.setTimeout(self.interactive_timeout)
'''
OLD_RESET = '''\
        # A logged-in client that opens a channel, sends data on one or
        # acknowledges output is at work: start the interactive timeout anew,
        # so that it ends idle connections and not a long session or a slow
        # upload. Keepalive requests are not channel messages and do not count.
        if self._logged_in and MSG_CHANNEL_OPEN <= messageNum <= MSG_CHANNEL_FAILURE:
            self.resetTimeout()
'''
NEW_RESET = '''\
        # Retain Cowrie's idle timer except while writable SFTP handles
        # share this transport. Raw packets (including rejected writes)
        # must not reset their progress deadline or bypass the hard cap.
        if (
            self._logged_in
            and not self._sftp_uploads
            and MSG_CHANNEL_OPEN <= messageNum <= MSG_CHANNEL_FAILURE
        ):
            self.resetTimeout()
'''
# The full patch set preflights before collection-observations is applied. Its
# pristine form is compatible for a check, but the actual apply requires the
# completed write hook so quotas, short writes and errors cannot extend a timer.
PRISTINE_UPLOAD = '''\
        self.sftpserver.fs.lseek(self.fd, offset, os.SEEK_SET)
        self.sftpserver.fs.write(self.fd, data)

    def getAttrs(self):
'''
OLD_UPLOAD = '''\
        if written != len(data):
            self._observe_outcome("write_error")

    def getAttrs(self):
'''
NEW_UPLOAD = '''\
        if written != len(data):
            self._observe_outcome("write_error")
        elif self._transport is not None and written:
            self._transport.note_sftp_upload_progress()

    def getAttrs(self):
'''
OLD_HANDLE = '''\
        self.fd = fd

        # Cache a copy of file in memory to read from in readChunk
        if flags & FXF_READ == FXF_READ:
            self.contents = self.sftpserver.fs.file_contents(self.filename)
'''
NEW_HANDLE = '''\
        self.fd = fd
        self._transport = None

        # Cache a copy of file in memory to read from in readChunk
        if flags & FXF_READ == FXF_READ:
            self.contents = self.sftpserver.fs.file_contents(self.filename)

        if self._observe_upload:
            self._transport = sftpserver.avatar.conn.transport
            self._transport.begin_sftp_upload()

    def _close_file(self):
        reason = "closed"
        if self._transport is not None:
            reason = self._transport.sftp_close_reason
            self._transport.end_sftp_upload()
            self._transport = None
        return self.sftpserver.fs.close(self.fd, reason)
'''
PRISTINE_CLOSE = '''\
        return self.sftpserver.fs.close(self.fd)
'''
OLD_CLOSE = '''\
            result = self.sftpserver.fs.close(self.fd)
'''
NEW_CLOSE = '''\
            result = self._close_file()
'''
OLD_FS_CLOSE = '''\
    def close(self, fd: int) -> None:
        if not fd:
'''
NEW_FS_CLOSE = '''\
    def close(self, fd: int, sftp_close_reason: str = "closed") -> None:
        if not fd:
'''
OLD_EVENT = '''\
            "cowrie.session.file_upload",
            'SFTP Uploaded file "%(filename)s" to %(outfile)s',
            filename=posixpath.basename(self.filenames[fd]),
            outfile=shasumfile,
            shasum=shasum,
        )
'''
NEW_EVENT = '''\
            "cowrie.session.file_upload",
            'SFTP Uploaded file "%(filename)s" to %(outfile)s',
            filename=posixpath.basename(self.filenames[fd]),
            outfile=shasumfile,
            shasum=shasum,
            sftp_close_reason=sftp_close_reason,
        )
'''

# Each column is a complete compatible tree. Never accept a mixture of
# individually recognised blocks from different stages of the upgrade.
STOCK, OBSERVED, PREVIOUS, CURRENT = range(4)
TARGETS = {
    "src/cowrie/ssh/transport.py": (
        (OLD, OLD, LEGACY, NEW),
        (OLD_AUTH, OLD_AUTH, NEW_AUTH, NEW_AUTH),
        (OLD_RESET, OLD_RESET, NEW_RESET, NEW_RESET),
        (OLD_LOST, OLD_LOST, NEW_LOST, NEW_LOST),
    ),
    "src/cowrie/shell/filetransfer.py": (
        (PRISTINE_UPLOAD, OLD_UPLOAD, NEW_UPLOAD, NEW_UPLOAD),
        (OLD_HANDLE, OLD_HANDLE, NEW_HANDLE, NEW_HANDLE),
        (PRISTINE_CLOSE, OLD_CLOSE, NEW_CLOSE, NEW_CLOSE),
    ),
    "src/cowrie/shell/fs.py": (
        (OLD_FS_CLOSE, OLD_FS_CLOSE, NEW_FS_CLOSE, NEW_FS_CLOSE),
        (OLD_EVENT, OLD_EVENT, NEW_EVENT, NEW_EVENT),
    ),
}


def main() -> int:
    args = sys.argv[1:]
    if len(args) not in (1, 2) or not args[0] or args[0] == "--check" or len(args) == 2 and args[1] != "--check":
        print(f"usage: {Path(sys.argv[0]).name} COWRIE_HOME [--check]", file=sys.stderr)
        return 2
    root = Path(args[0])
    sources = {name: (root / name).read_text(encoding="utf-8") for name in TARGETS}
    compatible = {STOCK, OBSERVED, PREVIOUS, CURRENT}
    for name, blocks in TARGETS.items():
        for variants in blocks:
            counts = {block: sources[name].count(block) for block in set(variants)}
            compatible = {i for i in compatible if counts[variants[i]] == 1}
            if sum(counts.values()) != 1 or not compatible:
                print(f"  [FAIL] SFTP upload deadline: incompatible or incomplete {name}",
                      file=sys.stderr)
                return 1

    if CURRENT in compatible:
        print("  [skip] SFTP upload deadline: already patched")
        return 0
    if len(args) == 2:
        print("  [check] SFTP upload deadline: compatible")
        return 0
    if STOCK in compatible:
        print("  [FAIL] SFTP upload deadline: apply collection-observations first", file=sys.stderr)
        return 1
    stage = next(iter(compatible))
    for name, blocks in TARGETS.items():
        text = sources[name]
        for variants in blocks:
            text = text.replace(variants[stage], variants[CURRENT], 1)
        if text != sources[name]:
            (root / name).write_text(text, encoding="utf-8")
    print("  [ok] SFTP upload deadline: progress and file_upload close reason patched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
