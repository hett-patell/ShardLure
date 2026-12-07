import gzip
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import shardlure_geoip_update as updater


MONTH = '2026-12'
CHECKSUM = 'd' * 40
URL = f'https://download.db-ip.com/free/dbip-city-lite-{MONTH}.mmdb.gz'
PAGE = f'''<div class="card"><dt>Format</dt><dd>MMDB</dd>
<dt>SHA1SUM</dt><dd class="small">{CHECKSUM}</dd>
<div><a href='{URL}'>Download</a></div></div>'''


class UpdateTests(unittest.TestCase):
    def test_protected_dashboard_requires_successful_authenticated_readiness(self):
        with tempfile.TemporaryDirectory() as name:
            (Path(name) / 'ready-token').write_text('fixture-token\n')
            with patch.dict(updater.os.environ, CREDENTIALS_DIRECTORY=name), \
                    patch.object(updater.http.client, 'HTTPConnection') as make_client, \
                    patch.object(updater, 'DASHBOARD_PORT', 8095):
                client = make_client.return_value
                response = client.getresponse.return_value
                response.read.return_value = b'{"status":"ok"}'
                for status, ready in [(200, True), (401, False), (403, False), (503, False)]:
                    response.status = status
                    self.assertEqual(updater.healthy('127.0.0.1'), ready, status)
                make_client.assert_called_with('127.0.0.1', 8095, timeout=2,
                                               source_address=('127.0.0.1', 0))
                client.request.assert_called_with('GET', '/readyz',
                                                  headers={'Authorization': 'Bearer fixture-token'})

    def test_publisher_requires_one_mmdb_release_with_a_digest(self):
        self.assertEqual(updater.published(PAGE), (URL, MONTH, CHECKSUM))
        for html in (PAGE + PAGE, PAGE.replace(CHECKSUM, 'missing'),
                     PAGE.replace('download.db-ip.com', 'example.test'),
                     PAGE.replace('>MMDB<', '>CSV<')):
            with self.assertRaises(ValueError):
                updater.published(html)

    def test_checksum_and_malformed_mmdb_refused(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            raw = b'not a database'
            archive = root / 'candidate.gz'
            archive.write_bytes(gzip.compress(raw))
            with self.assertRaisesRegex(ValueError, 'checksum'):
                updater.unpack(archive, root / 'bad', CHECKSUM)
            good = root / 'good'
            updater.unpack(archive, good, hashlib.sha1(raw).hexdigest())
            self.assertEqual(good.read_bytes(), raw)
            with self.assertRaisesRegex(ValueError, 'not an MMDB'):
                updater.build_epoch(good)

    def test_failed_restart_restores_previous_file(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            live = root / 'live.mmdb'
            live.write_bytes(b'previous database')
            live.chmod(0o600)
            old = updater.dt.datetime(2026, 8, 1, tzinfo=updater.UTC)
            new = updater.dt.datetime(2026, 12, 1, tzinfo=updater.UTC)
            observed = []

            def restart(_address, expected_inode):
                self.assertEqual(expected_inode, live.stat().st_ino)
                observed.append(live.read_bytes())
                if len(observed) == 1:
                    raise RuntimeError('dashboard failed readiness')

            with patch.multiple(updater, LIVE=live, STATE=root, DISK_RESERVE=0,
                                build_epoch=lambda p: int((old if p == live else new).timestamp()),
                                ready_address=lambda: '127.0.0.1', pid=lambda: 1,
                                mapped_inode=lambda _: live.stat().st_ino,
                                healthy=lambda _: True, restart_and_verify=restart,
                                fetch=lambda _u, dest, _n, _t: dest.write_text(PAGE),
                                unpack=lambda _src, dest, _sha: dest.write_bytes(b'new database')):
                if updater.os.getuid() != 0:
                    # The real check requires the production MMDB to be root-owned.
                    # For the scratch transaction call the guarded copy routine
                    # with the fixture's file metadata changed only in that check.
                    original = Path.lstat

                    def owner(path, *args, **kwargs):
                        st = original(path, *args, **kwargs)
                        if path != live:
                            return st
                        return updater.os.stat_result((*st[:4], 0, *st[5:]))

                    with patch.object(Path, 'lstat', owner):
                        with self.assertRaisesRegex(RuntimeError, 'failed readiness'):
                            updater.refresh_locked()
                else:
                    with self.assertRaisesRegex(RuntimeError, 'failed readiness'):
                        updater.refresh_locked()
            self.assertEqual(observed, [b'new database', b'previous database'])
            self.assertEqual(live.read_bytes(), b'previous database')
