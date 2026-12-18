"""Unit tests for a disposable, explicitly synthetic listener rehearsal."""
import contextlib
import copy
import hashlib
import io
from pathlib import Path
import sqlite3
import tempfile
import unittest

from scripts.integration import sensor_health as health


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.port, self.witness = 23456, 23457
        self.marker = b'inert marker\n'
        self.records = []
        for mode in ('exec', 'shell', 'sftp', 'forward'):
            def add(event, **kw):
                self.records.append(dict(eventid=event, session=mode, src_ip='127.0.0.1',
                                         **({'dst_ip': '127.0.0.1', 'dst_port': self.port} | kw)))
            add('cowrie.session.connect', protocol='ssh')
            add('cowrie.login.success', username='health-' + mode)
            if mode != 'forward':
                add('cowrie.shardlure.ssh_request', request_mode=mode)
            if mode == 'sftp':
                add('cowrie.shardlure.transfer_outcome', transfer_protocol='sftp',
                    transfer_outcome='closed_unknown', received_bytes=len(self.marker))
                add('cowrie.session.file_upload', sftp_close_reason='closed',
                    shasum=hashlib.sha256(self.marker).hexdigest())
            if mode == 'forward':
                for event in ('request', 'data'):
                    add('cowrie.direct-tcpip.' + event, dst_port=self.witness)
            add('cowrie.session.closed')

    def check(self, records):
        return health.check_cowrie(records, self.port, self.witness, self.marker)

    def test_four_independently_identified_sessions(self):
        self.assertEqual(set(self.check(self.records)), {'exec', 'shell', 'sftp', 'forward'})

    def test_extra_port_cannot_satisfy_first_listener(self):
        second = copy.deepcopy(self.records)
        for r in second:
            if r['eventid'] == 'cowrie.session.connect':
                r['dst_port'] += 100
            r['session'] += '-second'
        del self.records[next(i for i, r in enumerate(self.records)
                              if r.get('request_mode') == 'shell')]
        with self.assertRaisesRegex(health.ProbeError, 'shell'):
            self.check(second + self.records)

    def test_request_is_not_a_discard_or_a_transfer(self):
        for missing in ('cowrie.direct-tcpip.data', 'cowrie.shardlure.transfer_outcome',
                        'cowrie.session.file_upload', 'cowrie.session.closed'):
            with self.subTest(missing=missing), self.assertRaises(health.ProbeError):
                self.check([r for r in self.records if r['eventid'] != missing])

    def test_mixed_peer_wrong_length_or_redirect_cannot_pass(self):
        for field, value, event in [('src_ip', '192.0.2.1', 'cowrie.shardlure.transfer_outcome'),
                                    ('received_bytes', 0, 'cowrie.shardlure.transfer_outcome'),
                                    ('dst_port', 9, 'cowrie.direct-tcpip.data'),
                                    ('eventid', 'cowrie.direct-tcpip.redirect', 'cowrie.direct-tcpip.data')]:
            values = copy.deepcopy(self.records)
            next(r for r in values if r['eventid'] == event)[field] = value
            with self.subTest(field=field), self.assertRaises(health.ProbeError):
                self.check(values)

    def test_crossed_session_ids_are_not_accepted(self):
        for row in self.records:
            if row.get('request_mode') == 'exec':
                row['session'] = 'shell'
        with self.assertRaises(health.ProbeError):
            self.check(self.records)


class IsolationTest(unittest.TestCase):
    def test_no_target_or_existing_ledger_argument(self):
        for extra in ('--host', '--port', '--config', '--db', '--url'):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
                health.main(['--shardlure', 'unused', '--cowrie-source', 'unused', '--cowrie-venv', 'unused', extra, 'unused'])
            self.assertEqual(err.exception.code, 2)

    def test_receipt_which_points_elsewhere_is_not_a_pass(self):
        # Even if the expected object exists, a receipt naming a DIFFERENT object is not a match.
        marker = b'harmless test marker'
        digest = hashlib.sha256(marker).hexdigest()
        sessions = {c: c for c in ('exec', 'shell', 'sftp', 'forward')}
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            obj = data / 'evidence' / 'cowrie' / digest
            obj.parent.mkdir(parents=True)
            obj.write_bytes(marker)
            with contextlib.closing(sqlite3.connect(data / 'shardlure.db')) as db:
                db.executescript("""CREATE TABLE events(id,source,kind,session_id,src_ip,raw,dst_ip,dst_port,sha256);
                  CREATE TABLE research_sensor_evidence(kind,value,outcome,received_bytes,declared_bytes,session_id,src_ip);
                  CREATE TABLE capture_file_jobs(event_id,expected_sha256,result_sha256,result_size,result_path,state);
                  CREATE TABLE artifacts(url,fetch_epoch,sha256,size_bytes,local_path,origin,status);""")
                for c in sessions:
                    db.execute("INSERT INTO events VALUES(0,'cowrie','connect',?,?,?,NULL,NULL,NULL)",
                               (c, health.LOOP, '{"dst_port":23456}'))
                    if c != 'forward':
                        db.execute("INSERT INTO research_sensor_evidence VALUES('request',?,NULL,NULL,NULL,?,?)", (c, c, health.LOOP))
                db.execute("INSERT INTO events VALUES(2,'cowrie','tunnel','forward',?,NULL,?,23457,NULL)", (health.LOOP, health.LOOP))
                db.execute("INSERT INTO events VALUES(8,'cowrie','file_upload','sftp',?,NULL,NULL,NULL,?)", (health.LOOP, digest))
                db.execute("INSERT INTO research_sensor_evidence VALUES('transfer','sftp','closed_unknown',?,-1,'sftp',?)", (len(marker), health.LOOP))
                db.execute("INSERT INTO capture_file_jobs VALUES(8,?,?,?,'different','archived')", (digest, digest, len(marker)))
                db.execute("INSERT INTO artifacts VALUES('cowrie-event:8',0,?,?,'different','cowrie_file_download','fetched')", (digest, len(marker)))
                db.commit()
            with self.assertRaisesRegex(health.ProbeError, 'receipt'):
                health.check_ledger(data, sessions, marker, 23456, 23457)


if __name__ == '__main__':
    unittest.main()
