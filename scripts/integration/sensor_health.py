#!/usr/bin/env python3
"""Exercise two disposable Cowrie listeners and ShardLure's local ingest/archive.

Requires Linux, OpenSSH client tools, a built ShardLure binary, a trusted local
checkout of the pinned, ShardLure-patched Cowrie, and its installed virtualenv.
No existing listener, log, database, credentials, provider or network target is
accepted. Do not run on a production sensor. A pass is a synthetic rehearsal,
not evidence of public reachability, continuous uptime or attacker activity.
"""
from __future__ import annotations

import argparse
import configparser
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
LOOP = '127.0.0.1'
CASES = ('exec', 'shell', 'sftp', 'forward')


class ProbeError(Exception):
    """A fixed, safe diagnostic: never include a login record or a raw log."""


def need(condition, message):
    if not condition:
        raise ProbeError(message)


def check_cowrie(records, port, witness_port, marker):
    """The connect record establishes the listener; forwarding's dst is NOT the listener."""
    sessions = {r['session'] for r in records if r.get('eventid') == 'cowrie.session.connect'
                and r.get('src_ip') == LOOP and r.get('dst_ip') == LOOP
                and r.get('protocol') == 'ssh' and r.get('dst_port') == port}
    need(len(sessions) == len(CASES), 'expected four synthetic connections on this listener')
    digest = hashlib.sha256(marker).hexdigest()
    result = {}
    for case in CASES:
        admissions = [r['session'] for r in records if r.get('session') in sessions
                      and r.get('eventid') == 'cowrie.login.success' and r.get('src_ip') == LOOP
                      and r.get('username') == 'health-' + case]
        need(len(admissions) == 1, case + ': missing or duplicate synthetic admission')
        sid = admissions[0]
        need(sid not in result.values(), case + ': synthetic sessions overlapped')
        result[case] = sid
        rows = [r for r in records if r.get('src_ip') == LOOP and r.get('session') == sid]
        modes = [r.get('request_mode') for r in rows if r.get('eventid') == 'cowrie.shardlure.ssh_request']
        need(modes == ([] if case == 'forward' else [case]), case + ': explicit request evidence differs')
        need(any(r.get('eventid') == 'cowrie.session.closed' for r in rows), case + ': close not recorded')
        if case == 'sftp':
            need(any(r.get('eventid') == 'cowrie.shardlure.transfer_outcome'
                     and r.get('transfer_protocol') == 'sftp' and r.get('transfer_outcome') == 'closed_unknown'
                     and r.get('received_bytes') == len(marker) for r in rows), 'sftp: transfer marker missing')
            need(any(r.get('eventid') == 'cowrie.session.file_upload' and r.get('sftp_close_reason') == 'closed'
                     and r.get('shasum') == digest for r in rows), 'sftp: matching upload/normal close missing')
        if case == 'forward':
            for event in ('request', 'data'):
                need(any(r.get('eventid') == 'cowrie.direct-tcpip.' + event and r.get('dst_ip') == LOOP
                         and r.get('dst_port') == witness_port for r in rows), 'forward: missing ' + event)
            need(not any(r.get('eventid') in ('cowrie.direct-tcpip.redirect', 'cowrie.direct-tcpip.tunnel')
                         for r in rows), 'forward: unexpected redirect or tunnel')
    return result


def check_ledger(data, sessions, marker, port, witness_port):
    """Read ONLY a fresh rehearsal ledger, joining every assertion to the known session."""
    digest = hashlib.sha256(marker).hexdigest()
    with contextlib.closing(sqlite3.connect((data / 'shardlure.db').as_uri() + '?mode=ro',
                                             uri=True, timeout=1)) as db:
        for case, sid in sessions.items():
            peer = (sid, LOOP)
            connections = db.execute("SELECT json_extract(raw,'$.dst_port') FROM events WHERE source='cowrie' "
                                     "AND kind='connect' AND session_id=? AND src_ip=?", peer).fetchall()
            need(connections == [(port,)], case + ': stored session listener differs')
            requests = db.execute("SELECT value FROM research_sensor_evidence WHERE kind='request' "
                                  'AND session_id=? AND src_ip=?', peer).fetchall()
            need(requests == ([] if case == 'forward' else [(case,)]), case + ': stored request differs')
        rows = db.execute("SELECT dst_ip,dst_port FROM events WHERE source='cowrie' AND kind='tunnel' "
                          'AND session_id=? AND src_ip=?', (sessions['forward'], LOOP)).fetchall()
        need(rows == [(LOOP, witness_port)], 'forward: stored request did not match witness')
        rows = db.execute("SELECT outcome,received_bytes,declared_bytes FROM research_sensor_evidence "
                          "WHERE kind='transfer' AND value='sftp' AND session_id=? AND src_ip=?",
                          (sessions['sftp'], LOOP)).fetchall()
        need(rows == [('closed_unknown', len(marker), -1)], 'sftp: stored transfer outcome differs')
        receipts = db.execute("""SELECT e.sha256, j.expected_sha256, j.result_sha256, a.sha256, j.result_size,
                                      a.size_bytes, j.result_path, a.local_path
          FROM events e JOIN capture_file_jobs j ON j.event_id=e.id
          JOIN artifacts a ON a.url='cowrie-event:'||e.id AND a.fetch_epoch=0
          WHERE e.kind='file_upload' AND e.source='cowrie' AND e.session_id=? AND e.src_ip=?
            AND j.state='archived' AND a.origin='cowrie_file_download' AND a.status='fetched'""",
                              (sessions['sftp'], LOOP)).fetchall()
        archive = data / 'evidence' / 'cowrie' / digest
        need(len(receipts) == 1 and receipts[0][:6] == (digest,) * 4 + (len(marker),) * 2
             and receipts[0][6:] == (str(archive), str(archive)), 'sftp: matching archive receipt missing')
        need(not archive.is_symlink() and archive.is_file() and archive.stat().st_size == len(marker)
             and archive.read_bytes() == marker, 'sftp: archived bytes differ')


def run_client(command, environment, work, label, stdin=b'', allowed=(0,)):
    # sftp may spawn ssh. Kill the whole client group on timeout or interruption.
    proc = subprocess.Popen(command, cwd=work, env=environment, start_new_session=True,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        try:
            out, _ = proc.communicate(stdin, timeout=14)
        except subprocess.TimeoutExpired:
            raise ProbeError(label + ': timed out') from None
        need(proc.returncode in allowed, label + ': client failed')
        return out
    finally:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()


@contextlib.contextmanager
def service(command, cwd, env, log):
    with log.open('wb') as output:
        proc = subprocess.Popen(command, cwd=cwd, env=env, stdout=output,
                                stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def wait_for(proc, fn, label, seconds=25):
    deadline = time.monotonic() + seconds
    while True:
        need(proc.poll() is None, label + ': service exited')
        try:
            return fn()
        except (ProbeError, FileNotFoundError, sqlite3.OperationalError) as exc:
            if time.monotonic() >= deadline:
                reason = str(exc) if isinstance(exc, ProbeError) else 'evidence unavailable'
                raise ProbeError(label + ': ' + reason) from None
        time.sleep(.1)


def emit(cow, work, env, ports, witness_port, fixture):
    key = (cow / 'var/lib/cowrie/ssh_host_ed25519_key.pub').read_text().split()[:2]
    need(len(key) == 2 and key[0] == 'ssh-ed25519', 'fixture host key unavailable')
    known = work / 'known_hosts'
    known.write_text(''.join(f'[{LOOP}]:{p} {key[0]} {key[1]}\n' for p in ports))
    common = ['-F', '/dev/null', '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
              '-o', 'UserKnownHostsFile=./known_hosts', '-o', 'HostKeyAlgorithms=ssh-ed25519',
              '-o', 'PreferredAuthentications=password', '-o', 'PubkeyAuthentication=no',
              '-o', 'NumberOfPasswordPrompts=1', '-o', 'ConnectTimeout=4', '-o', 'LogLevel=ERROR']
    env = dict(env, SSH_ASKPASS_REQUIRE='force', SSH_ASKPASS=str(work / 'askpass'))
    for p in ports:
        ssh = ['ssh', *common, '-p', str(p)]
        out = run_client([*ssh, '-T', 'health-exec@' + LOOP, 'echo shardlure-health-exec'], env, work, 'exec')
        need(b'shardlure-health-exec' in out, 'exec: no marker returned')
        run_client([*ssh, '-tt', 'health-shell@' + LOOP], env, work, 'shell', b'exit\n')
        (work / 'fixture.txt').write_bytes(fixture[p])
        run_client(['sftp', *common, '-P', str(p), 'health-sftp@' + LOOP], env, work, 'sftp',
                   b'put fixture.txt /tmp/shardlure-health.txt\nquit\n')
        # The destination belongs to this process. Cowrie normally accepts the channel
        # then discards the marker; that is not an SSH channel-open rejection.
        run_client([*ssh, '-W', f'{LOOP}:{witness_port}', 'health-forward@' + LOOP], env, work, 'forward',
                   b'shardlure health marker\n', allowed=(0, 255))


def rehearse(binary, source, venv):
    need(sys.platform.startswith('linux') and os.geteuid() != 0, 'run as an unprivileged user on a disposable Linux host')
    # Cowrie always reads this overlay before its cwd config. Never inspect or inherit it.
    need(not os.path.lexists('/etc/cowrie/cowrie.cfg'), 'system Cowrie config exists; use a disposable host')
    need(all(shutil.which(c, path=os.defpath) for c in ('git', 'ssh', 'sftp')), 'requires git, ssh and sftp')
    pin = (ROOT / 'install/cowrie.commit').read_text().strip()
    # Do not consult the caller's SSH, Python, Cowrie, ShardLure or provider environment.
    with tempfile.TemporaryDirectory(prefix='shardlure-health-') as base, socket.socket() as witness:
        work = Path(base).resolve()
        env = dict(PATH=os.defpath, HOME=str(work), TMPDIR=str(work), TZ='UTC', LANG='C', PYTHONDONTWRITEBYTECODE='1')
        # No HTTP client in this rehearsal should reach an external service.
        env.update(HTTP_PROXY='http://127.0.0.1:9', HTTPS_PROXY='http://127.0.0.1:9', NO_PROXY=LOOP)
        rev = run_client(['git', '-C', str(source), 'rev-parse', 'HEAD'], env, work, 'Cowrie pin')
        need(rev.decode().strip() == pin, 'Cowrie checkout does not match install/cowrie.commit')
        need(binary.is_file() and os.access(binary, os.X_OK) and (venv / 'bin/twistd').is_file(),
             'requires built binary and configured Cowrie virtualenv')
        cow = work / 'cowrie'
        for rel in ('etc', 'var/lib/cowrie/downloads', 'var/lib/cowrie/tty', 'var/log/cowrie', 'var/run'):
            (cow / rel).mkdir(parents=True)
        # Twisted may update a plugin cache beside a package. Give it a disposable
        # copy of the source, not the caller's checkout, state, cfg or credentials.
        src = work / 'src'
        shutil.copytree(source / 'src', src, ignore=shutil.ignore_patterns('__pycache__', 'dropin.cache'))
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(src / 'cowrie/data/etc/cowrie.cfg.dist')
        need(cfg.has_section('output_jsonlog'), 'missing pinned Cowrie defaults')
        disabled_outputs = ''.join(f'[{s}]\nenabled=false\n' for s in cfg.sections()
                                   if s.startswith('output_') and s != 'output_jsonlog')
        (cow / 'etc/cowrie.cfg').write_text('[honeypot]\nbackend=shell\nauth_class=UserDB\nsensor_name=synthetic-health\n'
            '[ssh]\nenabled=true\nlisten_endpoints=tcp:0:interface=127.0.0.1 tcp:0:interface=127.0.0.1\n'
            'public_key_auth=ssh-ed25519\nsftp_enabled=true\nforwarding=true\nforward_redirect=false\nforward_tunnel=false\n'
            '[telnet]\nenabled=false\n[output_jsonlog]\nenabled=true\n' + disabled_outputs)
        pw = secrets.token_hex(24)
        (cow / 'etc/userdb.txt').write_text(''.join(f'health-{c}:x:{pw}\n' for c in CASES))
        ask = work / 'askpass'
        ask.write_text('#!/bin/sh\nprintf "%s\\n" ' + pw + '\n')
        ask.chmod(0o700)
        witness.bind((LOOP, 0))
        witness.listen()
        witness_port = witness.getsockname()[1]
        cowlog = work / 'cowrie.log'
        with service([str(venv / 'bin/twistd'), '--umask', '0077', '--nodaemon', '--pidfile=', '-l', '-', 'cowrie'],
                     cow, dict(env, PYTHONPATH=str(src)), cowlog) as proc:
            def listeners():
                ports = [int(v) for v in re.findall(rb'CowrieSSHFactory starting on (\d+)', cowlog.read_bytes())]
                need(len(ports) == len(set(ports)) == 2 and all(1023 < p <= 65535 for p in ports),
                     'two distinct ephemeral loopback listeners not ready')
                return ports
            ports = wait_for(proc, listeners, 'startup')
            fixtures = {p: f'ShardLure inert synthetic health marker {i}\n'.encode() for i, p in enumerate(ports, 1)}
            emit(cow, work, env, ports, witness_port, fixtures)
            def observations():
                log = cow / 'var/log/cowrie/cowrie.json'
                need(log.stat().st_size <= 2_000_000, 'unexpected rehearsal log volume')
                # Ignore only an unterminated tail while the logger is writing.
                rows = [json.loads(line) for line in log.read_bytes().split(b'\n')[:-1] if line]
                return {p: check_cowrie(rows, p, witness_port, fixtures[p]) for p in ports}
            sessions = wait_for(proc, observations, 'Cowrie telemetry')
        # No connection was delivered even by a channel which the SSH client saw open.
        need(not select.select([witness], [], [], 0)[0], 'forward: witness received a connection')
        data = work / 'data'
        config = work / 'shardlure.yaml'
        config.write_text(json.dumps({'data_dir': str(data), 'cowrie': {'home': str(cow),
                'json_log': str(cow / 'var/log/cowrie/cowrie.json')}, 'geoip': {'enabled': False},
                'capture': {'enabled': True, 'quarantine_fetch': False, 'refetch': False, 'harvest_scripts': False,
                            'min_free_bytes': 16 << 20}, 'observability': {'min_free_bytes': 16 << 20}}))
        with service([str(binary), '-config', str(config), 'live', LOOP + ':0', '--no-journal', '--interval=1s'],
                     work, dict(env, SHARDLURE_DASH_TOKEN=secrets.token_hex(32)), work / 'live.log') as proc:
            for p in ports:
                wait_for(proc, lambda: check_ledger(data, sessions[p], fixtures[p], p, witness_port), 'ShardLure ledger')
        return {'status': 'passed', 'synthetic': True, 'scope': 'disposable_loopback', 'listeners': [
            {'port': p, 'exec': 'observed', 'shell': 'observed', 'sftp': 'matched_archived_bytes',
             'forwarding': 'observed_and_discarded'} for p in ports]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ('shardlure', 'cowrie-source', 'cowrie-venv'):
        parser.add_argument('--' + flag, type=Path, required=True, metavar='PATH')
    args = parser.parse_args(argv)
    try:
        result = rehearse(args.shardlure.resolve(), args.cowrie_source.resolve(), args.cowrie_venv.resolve())
    except (ProbeError, OSError, ValueError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ProbeError) else type(exc).__name__
        print(json.dumps({'synthetic': True, 'status': 'failed', 'reason': reason}), file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    sys.exit(main())
