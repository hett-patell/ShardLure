#!/usr/bin/env python3
"""Record accepted SSH requests and upload outcomes without payload metadata."""
import sys
from pathlib import Path


OLD = '''\
        session.SSHSession.__init__(self, *args, **kw)

    def request_env(self, data: bytes) -> Literal[0, 1]:
'''
NEW = '''\
        session.SSHSession.__init__(self, *args, **kw)

    def _observe_request(self, mode: Literal["exec", "shell", "sftp"]) -> None:
        assert self.conn is not None
        self.conn.transport.events.dispatch(
            "cowrie.shardlure.ssh_request",
            "Accepted SSH %(request_mode)s request",
            request_mode=mode,
        )

    def request_exec(self, data: bytes) -> int:
        accepted = super().request_exec(data)
        if accepted:
            self._observe_request("exec")
        return accepted

    def request_shell(self, data: bytes) -> int:
        accepted = super().request_shell(data)
        if accepted:
            self._observe_request("shell")
        return accepted

    def request_subsystem(self, data: bytes) -> int:
        accepted = super().request_subsystem(data)
        if accepted and getNS(data)[0] == b"sftp":
            self._observe_request("sftp")
        return accepted

    def request_env(self, data: bytes) -> Literal[0, 1]:
'''

OLD_SCP_WRITE = '''\
        with open(self.safeoutfile, "wb+") as f:
            f.write(data)
'''
NEW_SCP_WRITE = '''\
        with open(self.safeoutfile, "wb+") as f:
            self._observed_written = f.write(data)
'''

OLD_SCP_SAVE = '''\
                    try:
                        self.save_file(d, outfile)
                    except OSError as e:
                        # A real filesystem failure (disk full, missing or
'''
NEW_SCP_SAVE = '''\
                    observation = {"transfer_protocol": "scp"}
                    # An arbitrarily large decimal header is not a byte count
                    # our consumers can represent. The parser still uses it.
                    if filesize <= (1 << 63) - 1:
                        observation["declared_bytes"] = filesize
                    try:
                        self.save_file(d, outfile)
                    except OSError as e:
                        self.protocol.events.dispatch(
                            "cowrie.shardlure.transfer_outcome",
                            "SCP upload: %(transfer_outcome)s",
                            transfer_outcome="write_error",
                            **observation,
                        )
                        # A real filesystem failure (disk full, missing or
'''

OLD_SCP_NEXT = '''\
                        return b""

                    data = data[dend + 1 :]  # cut saved data + \\x00
            else:
                data = b""
'''
NEW_SCP_NEXT = '''\
                        return b""

                    written = self._observed_written
                    if written != len(d):
                        outcome = "write_error"
                    elif written == filesize:
                        outcome = "length_matched"
                    else:
                        outcome = "partial"
                    self.protocol.events.dispatch(
                        "cowrie.shardlure.transfer_outcome",
                        "SCP upload: %(transfer_outcome)s",
                        transfer_outcome=outcome,
                        received_bytes=written,
                        **observation,
                    )
                    data = data[dend + 1 :]  # cut saved data + \\x00
            else:
                data = b""
'''

OLD_SFTP_INIT = '''\
        self.filename = filename
        # Bytes that arrived, which is what the transfer quota is about.
'''
NEW_SFTP_INIT = '''\
        self.filename = filename
        self._observe_upload = bool(flags & FXF_WRITE)
        self._written_bytes = 0
        self._outcome_observed = False
        # Bytes that arrived, which is what the transfer quota is about.
'''

OLD_SFTP_CLOSE = '''\
    def close(self):
        if self.size > 0:
            self.sftpserver.fs.update_size(self.filename, self.size)
        return self.sftpserver.fs.close(self.fd)
'''
NEW_SFTP_CLOSE = '''\
    def _observe_outcome(self, outcome: str, *, count_known: bool = True) -> None:
        if not self._observe_upload or self._outcome_observed:
            return
        self._outcome_observed = True
        counts = {"received_bytes": self._written_bytes} if count_known else {}
        self.sftpserver.fs.events.dispatch(
            "cowrie.shardlure.transfer_outcome",
            "SFTP upload: %(transfer_outcome)s",
            transfer_protocol="sftp",
            transfer_outcome=outcome,
            **counts,
        )

    def close(self):
        if self.size > 0:
            self.sftpserver.fs.update_size(self.filename, self.size)
        try:
            result = self.sftpserver.fs.close(self.fd)
        except OSError:
            self._observe_outcome("write_error", count_known=False)
            raise
        self._observe_outcome("closed_unknown")
        return result
'''
# sftp-upload-deadline runs next. Accept its exact close call as well as
# the original one; it checks that all three files agree on the version.
DEADLINE_SFTP_CLOSE = NEW_SFTP_CLOSE.replace(
    "self.sftpserver.fs.close(self.fd)",
    "self.sftpserver.fs.close(self.fd, self._transport.sftp_close_reason)",
)

OLD_SFTP_WRITE = '''\
        if self.bytesReceivedLimit and self.bytesReceived > self.bytesReceivedLimit:
            raise filetransfer.SFTPError(filetransfer.FX_FAILURE, "Quota exceeded")
        self.sftpserver.fs.lseek(self.fd, offset, os.SEEK_SET)
        self.sftpserver.fs.write(self.fd, data)
'''
NEW_SFTP_WRITE = '''\
        if self.bytesReceivedLimit and self.bytesReceived > self.bytesReceivedLimit:
            self._observe_outcome("quota")
            raise filetransfer.SFTPError(filetransfer.FX_FAILURE, "Quota exceeded")
        try:
            self.sftpserver.fs.lseek(self.fd, offset, os.SEEK_SET)
            written = self.sftpserver.fs.write(self.fd, data)
        except OSError:
            self._observe_outcome("write_error", count_known=False)
            raise
        # Offsets can overlap or leave holes; neither size nor the quota
        # counter describes the number of bytes successfully written.
        self._written_bytes += written
        if written != len(data):
            self._observe_outcome("write_error")
'''

TARGETS = (
    ("src/cowrie/ssh/session.py", ((OLD, NEW),)),
    ("src/cowrie/commands/scp.py", (
        (OLD_SCP_WRITE, NEW_SCP_WRITE), (OLD_SCP_SAVE, NEW_SCP_SAVE),
        (OLD_SCP_NEXT, NEW_SCP_NEXT),
    )),
    ("src/cowrie/shell/filetransfer.py", (
        (OLD_SFTP_INIT, NEW_SFTP_INIT), (OLD_SFTP_CLOSE, NEW_SFTP_CLOSE),
        (OLD_SFTP_WRITE, NEW_SFTP_WRITE),
    )),
)


def main() -> int:
    args = sys.argv[1:]
    if (len(args) not in (1, 2) or not args[0] or args[0] == "--check"
            or (len(args) == 2 and args[1] != "--check")):
        print(f"usage: {Path(sys.argv[0]).name} COWRIE_HOME [--check]", file=sys.stderr)
        return 2
    root = Path(args[0])
    sources = [(root / name, (root / name).read_text(encoding="utf-8"), blocks)
               for name, blocks in TARGETS]
    counts = []
    for _, content, blocks in sources:
        for old, new in blocks:
            patched = content.count(new)
            if new == NEW_SFTP_CLOSE:
                patched += content.count(DEADLINE_SFTP_CLOSE)
            counts.append((content.count(old), patched))
    if all(count == (0, 1) for count in counts):
        print("  [skip] collection observations: already patched")
        return 0
    if not all(count == (1, 0) for count in counts):
        print("  [FAIL] collection observations: targets are neither pristine "
              f"nor fully patched (old/new counts {counts})", file=sys.stderr)
        return 1
    if len(args) == 2:
        print("  [check] collection observations: compatible")
        return 0
    for path, content, blocks in sources:
        for old, new in blocks:
            content = content.replace(old, new, 1)
        path.write_text(content, encoding="utf-8")
        print(f"  [ok] {path}: collection observations patched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
