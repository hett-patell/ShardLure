#!/usr/bin/python3 -I
import datetime as dt
import fcntl
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time

LIVE = Path('/var/lib/shardlure-geoip/geoip-city.mmdb')
STATE = Path('/var/lib/shardlure-geoip-update')
PAGE = 'https://db-ip.com/db/download/ip-to-city-lite'
EDITION = 'DBIP-City-Lite'
UNIT = 'shardlure-live.service'
DASHBOARD_PORT = int(os.environ.get('SHARDLURE_GEOIP_DASHBOARD_PORT', '8080'))
MiB = 1024 ** 2
MAX_BYTES = 256 * MiB
MAX_DOWNLOAD_BYTES = 128 * MiB
DISK_RESERVE = 2080 * MiB  # Keep the 2 GiB capture floor, including during the swap.
UTC = dt.timezone.utc


def command(*args):
    return subprocess.check_output(args, text=True, timeout=10).strip()


def fetch(url, dest, limit, seconds):
    subprocess.run(['/usr/bin/curl', '--disable', '--proto', '=https', '--noproxy', '*',
                    '--connect-timeout', '8', '--max-time', str(seconds), '--max-filesize', str(limit),
                    '--fail', '--silent', '--show-error', '--output', str(dest), url], check=True, timeout=seconds + 2)
    if dest.stat().st_size > limit:
        raise ValueError('response exceeds the download size limit')


def published(html):
    matches = []
    for card in re.findall(r'<div class="card">(.*?)</div>\s*</div>', html, re.S):
        if not re.search(r'<dt>Format</dt>\s*<dd>MMDB</dd>', card):
            continue
        url = re.search(r"href=['\"](https://download\.db-ip\.com/free/dbip-city-lite-(\d{4}-(?:0[1-9]|1[0-2]))\.mmdb\.gz)['\"]", card)
        digest = re.search(r'<dt>SHA1SUM</dt>\s*<dd[^>]*>([0-9a-f]{40})</dd>', card)
        if url and digest:
            matches.append((url[1], url[2], digest[1]))
    if len(matches) != 1:
        raise ValueError('publisher page has no unique City Lite MMDB download and checksum')
    return matches[0]


def build_epoch(path):
    with path.open('rb') as f:
        f.seek(max(0, os.fstat(f.fileno()).st_size - 131072))
        tail = f.read()
    _, magic, data = tail.rpartition(b'\xab\xcd\xefMaxMind.com')
    if not magic:
        raise ValueError('file is not an MMDB')

    # Read the fixed-size metadata tail, not the IP records. The publisher
    # digest already verifies the complete file against the advertised edition.
    def decode(i, depth=0):
        if depth > 8:
            raise ValueError('MMDB metadata is nested too deeply')
        b = data[i]; i += 1
        kind, n = b >> 5, b & 31
        if kind == 0:
            kind = data[i] + 7; i += 1
        if n >= 29:
            width = n - 28
            n = (29, 285, 65821)[width - 1] + int.from_bytes(data[i:i + width], 'big')
            i += width
        if n > len(data) - i:
            raise ValueError('truncated MMDB metadata')
        if kind in (7, 11):
            obj = {} if kind == 7 else []
            for _ in range(n):
                val, i = decode(i, depth + 1)
                if kind == 7:
                    obj[val], i = decode(i, depth + 1)
                else:
                    obj.append(val)
            return obj, i
        raw = data[i:i + n]
        if kind == 2:
            return raw.decode(), i + n
        if kind in (5, 6, 8, 9, 10):
            return int.from_bytes(raw, 'big'), i + n
        raise ValueError('unsupported MMDB metadata encoding')

    m, end = decode(0)
    epoch = m.get('build_epoch')
    if (end != len(data) or m.get('database_type') != EDITION or m.get('binary_format_major_version') != 2
            or m.get('ip_version') != 6 or not isinstance(epoch, int) or epoch <= 0):
        raise ValueError('file has unexpected DB-IP City Lite metadata')
    return epoch


def unpack(source, dest, expected):
    digest = hashlib.sha1()  # DB-IP publishes a checksum for the uncompressed MMDB.
    total = 0
    with gzip.open(source, 'rb') as input_file, dest.open('xb') as output_file:
        while block := input_file.read(MiB):
            total += len(block)
            if total > MAX_BYTES:
                raise ValueError('expanded database exceeds the file size limit')
            digest.update(block)
            output_file.write(block)
    if digest.hexdigest() != expected:
        raise ValueError('uncompressed database did not match the publisher checksum')


def install_copy(source, dest, mode):
    # No cross-filesystem renames: the new inode is complete before the swap.
    with tempfile.NamedTemporaryFile(dir=dest.parent, prefix='.' + dest.name + '.', delete=False) as f:
        temp = Path(f.name)
        try:
            with source.open('rb') as inp:
                shutil.copyfileobj(inp, f, MiB)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            os.replace(temp, dest)
            dfd = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        finally:
            temp.unlink(missing_ok=True)


def pid():
    return int(command('/usr/bin/systemctl', 'show', UNIT, '-p', 'MainPID', '--value'))


def mapped_inode(process):
    if process <= 0:
        return None
    try:
        with Path(f'/proc/{process}/maps').open() as maps:
            for line in maps:
                fields = line.split(maxsplit=5)
                if len(fields) == 6 and fields[5].rstrip().removesuffix(' (deleted)') == str(LIVE):
                    return int(fields[4])
    except ProcessLookupError:
        pass
    except FileNotFoundError:
        pass
    return None


def healthy(address):
    conn = http.client.HTTPConnection(address, DASHBOARD_PORT, timeout=2, source_address=('127.0.0.1', 0))
    try:
        headers = {}
        if credentials := os.environ.get('CREDENTIALS_DIRECTORY'):
            token_file = Path(credentials) / 'ready-token'
            token = token_file.read_text().strip() if token_file.exists() else ''
            if token:
                headers['Authorization'] = f'Bearer {token}'
        conn.request('GET', '/readyz', headers=headers)
        r = conn.getresponse()
        return r.status == 200 and json.loads(r.read(1024)).get('status') == 'ok'
    except (OSError, ValueError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def restart_and_verify(address, inode):
    subprocess.run(['/usr/bin/systemctl', '--no-block', 'restart', UNIT], check=True, timeout=10)
    deadline = time.monotonic() + 65
    while time.monotonic() < deadline:
        if mapped_inode(pid()) == inode and healthy(address):
            return
        time.sleep(0.5)
    raise RuntimeError('dashboard did not become ready with the expected mapped MMDB')


def ready_address():
    # The standard unit binds loopback. A Tailscale-only deployment binds its
    # local tailnet address while accepting loopback-source health checks.
    if healthy('127.0.0.1'):
        return '127.0.0.1'
    try:
        address = command('/usr/bin/tailscale', 'ip', '-4')
    except (OSError, subprocess.SubprocessError):
        return None
    return address if address and healthy(address) else None


def refresh():
    if any(p.is_symlink() or p.stat().st_uid != 0 or p.stat().st_mode & 0o022 for p in (LIVE.parent, STATE)):
        raise RuntimeError('database and staging must be in private, root-owned directories')
    with (STATE / 'update.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        refresh_locked()


def refresh_locked():
    cur = LIVE.lstat()
    if not stat.S_ISREG(cur.st_mode) or cur.st_uid or cur.st_nlink != 1 or cur.st_mode & 0o022:
        raise RuntimeError('active database is not a regular, root-owned file')
    current = dt.datetime.fromtimestamp(build_epoch(LIVE), UTC)
    address = ready_address()
    if not address or mapped_inode(pid()) != cur.st_ino:
        raise RuntimeError('refusing to touch the database: dashboard is not ready with the current file mapped')
    with tempfile.TemporaryDirectory(dir=STATE, prefix='work-') as work:
        work = Path(work)
        page = work / 'publisher.html'
        fetch(PAGE, page, 2 * MiB, 20)
        url, release, sha1 = published(page.read_text())
        if release <= current.strftime('%Y-%m'):
            print(f'Already current: active build {current.isoformat()}, publisher release {release}; no restart.', flush=True)
            return
        # The archive, expanded candidate and previous-file copy can coexist.
        # With the default state path they live on the capture filesystem too.
        same_disk = STATE.stat().st_dev == cur.st_dev
        staging = MAX_DOWNLOAD_BYTES + MAX_BYTES + cur.st_size
        if shutil.disk_usage(STATE).free < staging + (DISK_RESERVE + MAX_BYTES if same_disk else 0):
            raise RuntimeError('not enough space to stage the update without crossing the capture disk reserve')
        archive = work / 'db.mmdb.gz'
        fetch(url, archive, MAX_DOWNLOAD_BYTES, 120)
        candidate = work / 'candidate.mmdb'
        unpack(archive, candidate, sha1)
        build = dt.datetime.fromtimestamp(build_epoch(candidate), UTC)
        now = dt.datetime.now(UTC)
        if build <= current or build.strftime('%Y-%m') != release or build > now:
            raise ValueError('downloaded MMDB has an unexpected build date')
        required = max(candidate.stat().st_size, cur.st_size)
        if same_disk:
            required += cur.st_size
        if shutil.disk_usage(LIVE.parent).free - required < DISK_RESERVE:
            raise RuntimeError('refusing to update: atomic swap would cross capture disk reserve')
        if LIVE.stat().st_ino != cur.st_ino or mapped_inode(pid()) != cur.st_ino or not healthy(address):
            raise RuntimeError('active dashboard/database changed while preparing update')
        previous = STATE / 'previous.mmdb'
        install_copy(LIVE, previous, 0o600)
        started = time.monotonic()
        try:
            install_copy(candidate, LIVE, stat.S_IMODE(cur.st_mode))
            restart_and_verify(address, LIVE.stat().st_ino)
        except BaseException:
            if LIVE.stat().st_ino != cur.st_ino:
                print('Update failed; restoring the previous MMDB and restarting the dashboard.', flush=True)
                install_copy(previous, LIVE, stat.S_IMODE(cur.st_mode))
                restart_and_verify(address, LIVE.stat().st_ino)
            raise
        print(f'Updated {EDITION}: {current.isoformat()} -> {build.isoformat()}; dashboard ready in {time.monotonic() - started:.1f}s.', flush=True)


def terminate(signum, frame):
    raise SystemExit(f'terminated by signal {signum}')


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, terminate)
    refresh()
