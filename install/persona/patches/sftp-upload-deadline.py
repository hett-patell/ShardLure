#!/usr/bin/env python3
"""Bound progressing SFTP uploads (#25) and record why each handle closed."""
import sys
from pathlib import Path


OLD = '''\
    def timeoutConnection(self) -> None:
        """
        Make sure all sessions time out eventually.
        Timeout is reset when authentication succeeds.
        """
        self._log.info("Timeout reached in HoneyPotSSHTransport")
        self.transport.loseConnection()
'''
# Exact previous release, so a fully patched pin upgrades in place.
PREVIOUS = '''\
    _sftp_upload_hard_deadline: float | None = None
    _sftp_upload_last_progress: float | None = None

    def note_sftp_upload_progress(self) -> None:
        self._sftp_upload_last_progress = time.monotonic()

    def timeoutConnection(self) -> None:
        # Cowrie otherwise closes active transfers at the ordinary SSH
        # deadline. Only a successful nonempty write buys grace. Schedule
        # again here, not on every SFTP packet, and never move the hard cap.
        hard = self._sftp_upload_hard_deadline
        progress = self._sftp_upload_last_progress
        if hard is not None and progress is not None:
            grace = min(30, self.interactive_timeout)
            remaining = min(hard, progress + grace) - time.monotonic()
            if remaining > 0:
                self.setTimeout(remaining)
                return
        self._log.info("Timeout reached in HoneyPotSSHTransport")
        self.transport.loseConnection()
'''
NEW = '''\
    _sftp_upload_hard_deadline: float | None = None
    _sftp_upload_last_progress: float | None = None
    sftp_close_reason: str = "closed"

    def note_sftp_upload_progress(self) -> None:
        self._sftp_upload_last_progress = time.monotonic()

    def timeoutConnection(self) -> None:
        # Only successful nonempty writes buy grace. Record the deadline
        # that won, not how late the reactor happened to run the callback.
        hard = self._sftp_upload_hard_deadline
        progress = self._sftp_upload_last_progress
        if hard is not None and progress is not None:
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
            self.setTimeout(self.interactive_timeout)
'''
NEW_AUTH = '''\
        # Arm the ordinary deadline and the SFTP hard cap once per connection.
        if service.name == b"ssh-connection" and self._sftp_upload_hard_deadline is None:
            self._sftp_upload_hard_deadline = time.monotonic() + 3 * self.interactive_timeout
            self.setTimeout(self.interactive_timeout)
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
PREVIOUS_UPLOAD = '''\
        if written != len(data):
            self._observe_outcome("write_error")
        elif self._observe_upload and written:
            self.sftpserver.avatar.conn.transport.note_sftp_upload_progress()

    def getAttrs(self):
'''
NEW_UPLOAD = '''\
        if written != len(data):
            self._observe_outcome("write_error")
        elif self._observe_upload and written:
            self._transport.note_sftp_upload_progress()

    def getAttrs(self):
'''
OLD_HANDLE = '''\
        self.fd = fd

        # Cache a copy of file in memory to read from in readChunk
'''
NEW_HANDLE = '''\
        self.fd = fd
        self._transport = sftpserver.avatar.conn.transport

        # Cache a copy of file in memory to read from in readChunk
'''
PRISTINE_CLOSE = '''\
        return self.sftpserver.fs.close(self.fd)
'''
OLD_CLOSE = '''\
            result = self.sftpserver.fs.close(self.fd)
'''
NEW_CLOSE = '''\
            result = self.sftpserver.fs.close(self.fd, self._transport.sftp_close_reason)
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
STOCK, OBSERVED, INSTALLED, CURRENT = range(4)
TARGETS = {
    "src/cowrie/ssh/transport.py": (
        (OLD, OLD, PREVIOUS, NEW),
        (OLD_AUTH, OLD_AUTH, NEW_AUTH, NEW_AUTH),
        (OLD_LOST, OLD_LOST, OLD_LOST, NEW_LOST),
    ),
    "src/cowrie/shell/filetransfer.py": (
        (PRISTINE_UPLOAD, OLD_UPLOAD, PREVIOUS_UPLOAD, NEW_UPLOAD),
        (OLD_HANDLE, OLD_HANDLE, OLD_HANDLE, NEW_HANDLE),
        (PRISTINE_CLOSE, OLD_CLOSE, OLD_CLOSE, NEW_CLOSE),
    ),
    "src/cowrie/shell/fs.py": (
        (OLD_FS_CLOSE, OLD_FS_CLOSE, OLD_FS_CLOSE, NEW_FS_CLOSE),
        (OLD_EVENT, OLD_EVENT, OLD_EVENT, NEW_EVENT),
    ),
}


def main() -> int:
    args = sys.argv[1:]
    if len(args) not in (1, 2) or not args[0] or args[0] == "--check" or len(args) == 2 and args[1] != "--check":
        print(f"usage: {Path(sys.argv[0]).name} COWRIE_HOME [--check]", file=sys.stderr)
        return 2
    root = Path(args[0])
    sources = {name: (root / name).read_text(encoding="utf-8") for name in TARGETS}
    compatible = {STOCK, OBSERVED, INSTALLED, CURRENT}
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
    stage = compatible.pop()
    for name, blocks in TARGETS.items():
        text = sources[name]
        for variants in blocks:
            if variants[stage] != variants[CURRENT]:
                text = text.replace(variants[stage], variants[CURRENT], 1)
        (root / name).write_text(text, encoding="utf-8")
    print("  [ok] SFTP upload deadline: progress and file_upload close reason patched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
