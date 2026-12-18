// Both dashboards render the same timestamped observation; the server owns
// the comparison and no client-side code maps counts to incident severity.
function renderSensorActivity(activity) {
  if (!activity) return;
  const panel = document.getElementById('sensor-activity');
  if (!panel || panel.dataset.sample === activity.window_end) return;
  panel.dataset.sample = activity.window_end;
  const numbers = new Intl.NumberFormat();
  const ratio = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
  const cowrie = activity.cowrie;
  document.getElementById('sensor-connected').textContent = numbers.format(cowrie.connected);
  const baseline = activity.baseline;
  document.getElementById('sensor-baseline').textContent = !baseline
    ? 'Local baseline unavailable'
    : baseline.connected_ratio == null
      ? 'Not enough history (' + baseline.observed_days + ' of ' + baseline.expected_days + ' days observed; need ' + baseline.minimum_days + ')'
      : ratio.format(baseline.connected_ratio) + '× local median (' + numbers.format(baseline.median_connected) +
        ' sessions; ' + baseline.observed_days + ' of ' + baseline.expected_days + ' past UTC days observed)';
  if (baseline) {
    document.getElementById('sensor-baseline').title = baseline.start + ' to ' + baseline.end + ' (exclusive)';
  } else {
    document.getElementById('sensor-baseline').removeAttribute('title');
  }
  for (const field of ['accepted', 'commands', 'upload', 'download', 'tunnel']) {
    document.getElementById('sensor-' + field).textContent = numbers.format(cowrie[field]);
  }
  document.getElementById('sensor-journal').textContent = numbers.format(activity.journal_accepted);
  const sample = document.getElementById('sensor-as-of');
  sample.dateTime = activity.window_end;
  sample.textContent = new Date(activity.window_end).toLocaleTimeString();
}

// Keep accessibility announcements about actual state changes, not every poll
// or timestamp tick. Samples keep a separate, machine-readable timestamp.
function markTelemetryState(el, state, text) {
  if (el.dataset.state !== state) el.dataset.state = state;
  if (el.textContent !== text) el.textContent = text;
}
function showTelemetrySample(el, value) {
  const stamp = value ? new Date(value) : null;
  if (!stamp || !Number.isFinite(stamp.getTime())) {
    el.hidden = true;
    el.dateTime = '';
    el.textContent = '';
    return;
  }
  if (el.dateTime !== value) {
    el.dateTime = value;
    el.textContent = 'As of ' + stamp.toLocaleString();
  }
  el.hidden = false;
}

// The landing page uses 24h; Intel follows its window chips. A slow 90d
// response must never repaint a newly selected window.
let portRequest = null;
async function refreshSessionPorts(win) {
  if (portRequest?.win === win) return;
  portRequest?.controller.abort();
  const req = { win, controller: new AbortController() };
  portRequest = req;
  const list = document.getElementById('port-list');
  const note = document.getElementById('ports-note');
  const sample = document.getElementById('ports-as-of');
  const summary = document.getElementById('ports-summary');
  if (list.dataset.window !== win) {
    document.getElementById('ports-window').textContent = 'Last ' + win;
    list.dataset.window = win;
    delete list.dataset.sample;
    list.replaceChildren();
    showTelemetrySample(sample, '');
    summary.hidden = true;
    markTelemetryState(note, 'loading', 'Loading session counts…');
  }
  try {
    const r = await fetch('/api/intel/session-ports?window=' + encodeURIComponent(win),
      { cache: 'no-store', signal: req.controller.signal });
    if (!r.ok) throw new Error('session ports');
    const data = await r.json();
    if (portRequest !== req) return;
    if (list.dataset.sample !== data.windowEnd) {
      renderSessionPorts(list, data);
      list.dataset.sample = data.windowEnd;
    }
    showTelemetrySample(sample, data.windowEnd);
    summary.textContent = list.dataset.caption || '';
    summary.hidden = !summary.textContent;
    markTelemetryState(note, 'ready', data.total ? 'Session counts loaded.' : 'No Cowrie sessions in this window.');
  } catch (_) {
    if (portRequest !== req) return;
    if (list.dataset.sample) {
      markTelemetryState(note, 'stale', 'Refresh failed; showing previous counts.');
    } else {
      markTelemetryState(note, 'error', 'Session counts unavailable. Retrying automatically.');
    }
  } finally {
    if (portRequest === req) portRequest = null;
  }
}

function renderSessionPorts(list, data) {
  const count = new Intl.NumberFormat();
  const percent = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 });
  const rows = document.createDocumentFragment();
  const maxRows = 24;
  const visible = data.rows.slice(0, maxRows); // API still returns the full distribution.
  const unknown = data.rows.find(row => !row.port);
  if (unknown && !visible.includes(unknown)) visible[visible.length - 1] = unknown;
  for (const { port, sessions, configured, loginSessions, shellRequestSessions, archivedSFTPSessions } of visible) {
    const share = data.total ? sessions / data.total : 0;
    const row = document.createElement('div');
    const label = document.createElement('dt');
    const value = document.createElement('dd');
    const fraction = document.createElement('span');
    label.textContent = port ? 'Port ' + port : 'Unknown';
    if (configured) {
      const badge = document.createElement('span');
      badge.className = 'port-config';
      badge.textContent = 'Configured';
      badge.title = 'Configured listener; reachability is not measured';
      label.append(badge);
    }
    value.append(count.format(sessions), fraction);
    if (!data.total) fraction.textContent = '—';
    else if (share > 0 && share < 0.001) fraction.textContent = '<' + percent.format(0.001);
    else if (share > 0.999 && share < 1) fraction.textContent = '>' + percent.format(0.999);
    else fraction.textContent = percent.format(share);
    row.style.setProperty('--share', (share * 100) + '%');
    row.append(label, value);
    if ([loginSessions, shellRequestSessions, archivedSFTPSessions].every(Number.isSafeInteger)) {
      const detail = document.createElement('dd');
      detail.className = 'port-breakdown';
      detail.textContent = 'Login attempt: ' + count.format(loginSessions) + ' · Shell request: ' +
        count.format(shellRequestSessions) + ' · Archived SFTP: ' + count.format(archivedSFTPSessions);
      row.append(detail);
    }
    rows.append(row);
  }
  list.replaceChildren(rows);
  const summary = data.total ? count.format(data.total) + (data.total === 1 ? ' Cowrie session' : ' Cowrie sessions')
    : '';
  list.dataset.caption = [summary,
    visible.length < data.rows.length ? 'Showing ' + count.format(visible.length) + ' of ' + count.format(data.rows.length) + ' listener rows.' : '',
    data.total && visible.some(row => Number.isSafeInteger(row.archivedSFTPSessions))
      ? "Counts are sessions, not events, and can overlap. Login includes failed and accepted attempts. Archived SFTP means a normal handle close and a hash-matched capture, not the sender’s intended file length."
      : '',
    unknown ? 'Unknown: missing or conflicting ports.' : '',
    data.portConfigAvailable ? '' : 'Local listener configuration unavailable; showing observations only.'
  ].filter(Boolean).join(' · ');
}
