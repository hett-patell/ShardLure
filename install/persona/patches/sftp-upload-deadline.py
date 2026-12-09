#!/usr/bin/env python3
"""Keep progressing SFTP uploads alive across Cowrie's SSH deadline (#25)."""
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
NEW = '''\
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
NEW_UPLOAD = '''\
        if written != len(data):
            self._observe_outcome("write_error")
        elif self._observe_upload and written:
            self.sftpserver.avatar.conn.transport.note_sftp_upload_progress()

    def getAttrs(self):
'''


def main() -> int:
    args = sys.argv[1:]
    if len(args) not in (1, 2) or not args[0] or args[0] == "--check" or len(args) == 2 and args[1] != "--check":
        print(f"usage: {Path(sys.argv[0]).name} COWRIE_HOME [--check]", file=sys.stderr)
        return 2
    root = Path(args[0])
    transport = root / "src/cowrie/ssh/transport.py"
    sftp = root / "src/cowrie/shell/filetransfer.py"
    transport_text, sftp_text = (p.read_text(encoding="utf-8") for p in (transport, sftp))
    blocks = ((transport_text, OLD, NEW), (transport_text, OLD_AUTH, NEW_AUTH),
              (sftp_text, OLD_UPLOAD, NEW_UPLOAD))
    counts = [(text.count(old), text.count(new)) for text, old, new in blocks]
    if counts == [(0, 1)] * 3 and sftp_text.count(PRISTINE_UPLOAD) == 0:
        print("  [skip] SFTP upload deadline: already patched")
        return 0
    ready = counts == [(1, 0)] * 3 and sftp_text.count(PRISTINE_UPLOAD) == 0
    stock = counts == [(1, 0), (1, 0), (0, 0)] and sftp_text.count(PRISTINE_UPLOAD) == 1
    if len(args) == 2 and (ready or stock):
        print("  [check] SFTP upload deadline: compatible")
        return 0
    if not ready:
        print(f"  [FAIL] SFTP upload deadline: run the full patch set; incompatible or incomplete target {counts}", file=sys.stderr)
        return 1
    transport.write_text(transport_text.replace(OLD, NEW, 1).replace(OLD_AUTH, NEW_AUTH, 1), encoding="utf-8")
    sftp.write_text(sftp_text.replace(OLD_UPLOAD, NEW_UPLOAD, 1), encoding="utf-8")
    print("  [ok] SFTP upload deadline: transport and write hook patched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
