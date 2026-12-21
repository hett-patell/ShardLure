/* Research requests are user-driven, never part of dashboard polling. */
const ResearchIntel = (() => {
  const api = '/api/intel/research/';
  const pending = new WeakMap();
  const windowQuery = () => ({window: Filters.window || '24h'});
  const withQuery = (path, query) => api + path + '?' + new URLSearchParams(query);

  const count = n => Number.isSafeInteger(n) && n >= 0 ? n.toLocaleString('en-US') : 'Unavailable';
  const portLabel = port => Number.isInteger(port) && port > 0 && port <= 65535 ? String(port) : 'Unknown';
  const table = (title, columns, cells) => ({title, columns, rows: cells.map(cells => ({cells}))});

  function weeklyListenerTables(health) {
    const observations = 'Local listener observations';
    const comparison = 'Connections during shared healthy buckets';
    if (health?.series_available !== true) {
      return [{title:observations, emptyNote:'Listener measurements unavailable for this window. Connection totals do not establish past listener health.'}];
    }
    const rows = Array.isArray(health.ports) ? health.ports.slice(0,100) : [];
    if (!rows.length) {
      return [{title:observations, emptyNote:'No port samples in this window; there is no measured comparison.'}];
    }
    const seconds = health.bucket_seconds;
    const units = Number.isSafeInteger(seconds) && seconds > 0
      ? (seconds % 60 === 0 ? count(seconds / 60) + '-minute buckets' : count(seconds) + '-second buckets')
      : 'bucket duration unavailable';
    const fields = ['sampled_configured_buckets','observed_bound_buckets','verified_bound_buckets','healthy_buckets','unbound_buckets','unknown_buckets'];
    const common = health.shared_healthy_buckets;
    let notComparable = '';
    if (rows.length === 1) notComparable = 'Only one port was sampled. A cross-port comparison needs at least two.';
    else if (common === 0) notComparable = 'No shared healthy buckets. Do not compare the raw port totals as if they had equal coverage.';
    else if (!Number.isSafeInteger(common) || common < 0) notComparable = 'Shared coverage unavailable. Raw connection totals are not a matched comparison.';
    return [
      table(observations + ' (' + units + ')',
        ['Port','Config sampled','Local socket bound','Cowrie bind verified','Healthy (bind + log read)','No local bind','Cowrie status unknown'],
        rows.map(p=>[portLabel(p?.port),...fields.map(key=>count(p?.[key]))])),
      notComparable ? {title:comparison, emptyNote:notComparable}
        : table(comparison, ['Port','Healthy buckets in common','Connected sessions'],
          rows.map(p=>[portLabel(p?.port),count(common),count(p?.shared_connected_sessions)]))
    ];
  }

  // Keep display labels local. Only count fields from the aggregate response are
  // rendered, never dynamic field names or arbitrary event/ledger contents.
  function presentWeeklyYield(report) {
    if (report.schema_version !== 1) throw new Error('Unsupported weekly report version.');
    const {access, evidence, sharing} = report;
    const kindNames = {upload:'Received upload', redirect:'Local shell redirection', stdin:'Local standard input', download:'Remote download observed', download_failed:'Remote download failure', unknown:'Unclassified'};
    const providerNames = {malwarebazaar:'MalwareBazaar',urlhaus:'URLhaus',threatfox:'ThreatFox'};
    const outcomes = {length_matched:'Length matched',partial:'Partial',partial_unknown:'Partial, intended size unknown',write_error:'Write error',closed_unknown:'Closed, intended size unknown',quota:'Quota reached'};
    const exceptionStates = {
      missing:'No job recorded',empty:'Rejected',rejected:'Rejected',failed:'Failed',
      discovery_rejected:'Discovery rejected',unmatched:'Archived but unmatched'
    };
    const exceptionReasons = {
      no_capture_job:'No capture job',archive_receipt_not_matched:'No matching archive receipt',
      invalid_timestamp:'Invalid timestamp',invalid_source:'Invalid source',invalid_hash:'Invalid hash',
      invalid_metadata:'Invalid metadata',missing_source:'Source missing',hash_mismatch:'Hash mismatch',
      source_changed:'Source changed',too_large:'Size limit',empty:'Empty data',read_failure:'Read failure',
      write_failure:'Write failure',canceled:'Canceled',lease_expired:'Lease expired',
      attempts_exhausted:'Attempts exhausted',too_many_urls:'Too many URLs'
    };
    const knownLabel = (labels, key, fallback) => typeof key === 'string' && Object.hasOwn(labels,key) ? labels[key] : fallback;
    const outcomeLabel = k => knownLabel(outcomes,k,'Unknown');
    const kindLabel = k => knownLabel(kindNames,k,'Unclassified');
    const providerLabel = p => knownLabel(providerNames,p,'Other');
    const portList = access.ports || [];
    const ports = portList.slice(0,100);
    const portTable = (title, fields) => table(title, ['Port',...fields.map(([label])=>label)],
      ports.map(p=>[portLabel(p.port),...fields.map(([,key])=>count(p[key]))]));
    const coverage = access.coverage;
    const rate = report.archived_uploads_per_1000_connections;
    const upload = evidence.by_kind.find(row=>row.kind==='upload');
    // The server orders bounded, aggregate reason groups by event count. Cap
    // the visual list, not the API; never echo an unrecognised label or reason.
    const allReasons = evidence.outcome_reasons || [];
    const shownReasons = allReasons.slice(0,12);
    const tables = [
      table('Evidence yield', ['Measure','Result'], [
        ['Connected Cowrie sessions',count(access.connected_sessions)],
        ['Received uploads with matching nonempty archive receipts',count(upload?.matched_receipts)],
        ['Sessions with a retained upload',count(evidence.archived_upload_sessions)],
        ['Retained uploads per 1,000 connected sessions',Number.isFinite(rate) ? rate.toFixed(2) : (access.connected_sessions === 0 ? 'No connections (undefined)' : 'Unavailable')],
        ['Matching archive receipts across all file origins',count(evidence.matched_receipts)],
        ['Distinct retained hashes in matched evidence',count(evidence.distinct_retained_hashes)],
        ['First retained hashes, by archive date',count(evidence.first_retained_hashes)],
        ['Analyst-confirmed malware',count(sharing.analyst_confirmed_malware)],
        ['Retained uploads with a normal SFTP close marker',count(evidence.matched_sftp_normal_close)],
        ['Empty uploads with a timeout marker',count(evidence.empty_upload_timeout)]
      ]),
      table('File events and matching archive receipts', ['Origin','Events','Matching nonempty receipts'],
        evidence.by_kind.map(k=>[kindLabel(k.kind),count(k.events),count(k.matched_receipts)])),
      table('File events without a matching receipt', ['Origin','No job','Discovery rejected','Pending','Empty rejection','Other rejection','Failed','Archived but unmatched'],
        evidence.by_kind.map(k=>[kindLabel(k.kind),...['missing_jobs','discovery_rejected','pending','rejected_empty','rejected_other','failed','unmatched_archived'].map(key=>count(k[key]))])),
      table('Capture exception details', ['Origin','Current outcome','Reason','Events'],
        shownReasons.map(r=>[kindLabel(r.kind),knownLabel(exceptionStates,r.outcome,'Unknown'),
          knownLabel(exceptionReasons,r.reason,'Unspecified'),count(r.events)])),
      table('Transfer protocol observations (not additional uploads)', ['Protocol','Recorded outcome','Observations'],
        evidence.protocol_observations.map(o=>[o.protocol==='scp'?'SCP':o.protocol==='sftp'?'SFTP':'Unknown',outcomeLabel(o.outcome),count(o.observations)])),
      table('Provider receipt ledgers', ['Provider','Availability','New acceptances','Duplicates','Other recorded statuses'],
        sharing.providers.map(p=>[providerLabel(p.provider),p.available ? 'Available' : 'Unavailable',
          ...['accepted','duplicates','unclassified'].map(key=>p.available ? count(p.counts?.[key]) : 'Unavailable')])),
      table('Cowrie log-read coverage (five-minute buckets, not listener uptime)', ['Measure','Buckets'], [
        ['Expected',count(coverage.expected_buckets)], ['Covered',coverage.series_available ? count(coverage.covered_buckets) : 'Unavailable'],
        ['Known gaps',coverage.series_available ? count(coverage.gap_buckets) : 'Unavailable'],
        ['Unknown',count(coverage.unknown_buckets)]
      ]),
      ...weeklyListenerTables(access.listener_health),
      portTable('Access by port (distinct sessions; counts overlap)',[
        ['Days with a connection','observed_utc_days'],['Connected','connected'],['Handshake only','handshake_only'],
        ['Password attempted','password_auth'],['Key rejected','key_rejection'],['Admitted by Cowrie','admitted']
      ]),
      portTable('Activity by port (distinct sessions; counts overlap)',[
        ['Shell request','shell_requested'],['Exec request','exec_requested'],['Command','command'],['SFTP request','sftp_requested'],
        ['SCP observed','scp_observed'],['Forwarding attempted','forwarding']
      ]),
      portTable('Admitted without a recorded shell, exec or SFTP request',[
        ['Unclassified request mode','admitted_untyped'],['Also forwarding','admitted_untyped_forwarding'],
        ['Also command','admitted_untyped_command'],['No subsequent command, file or forwarding activity recorded','admitted_untyped_no_post_activity']
      ])
    ];
    const range = report.start_utc.slice(0,10) + ' to ' + report.end_utc_exclusive.slice(0,10) + ' (end excluded), UTC.';
    tables.push(table('How to interpret this report', ['Measure','Scope'], [
      ['File events','Events in the seven-day window, matched to current job and artifact records. A later worker update can change an earlier week. Recorded digests and sizes match; the report does not open or rehash files.'],
      ['Retained uploads per 1,000 connections','Matched upload events dated in the window (including uploads without a recorded in-window connect), divided by distinct identified Cowrie session starts in the window. This is a rate per 1,000, not an upload probability.'],
      ['Capture exception details','Most frequent groups first. These are current recording or job states, not necessarily permanent losses.' +
        (shownReasons.length < allReasons.length ? ' Showing the top ' + count(shownReasons.length) + ' of ' + count(allReasons.length) + '; the JSON report has all groups.' : '')],
      ['First retained hashes','First eligible archive receipt in retained sensor history, including directory recovery, by archive date. This is a different cohort from matched events and is not global novelty.'],
      ['Listener measurements','The columns overlap. A local socket can be bound while Cowrie ownership is unknown. Unknown includes unsampled and inconclusive time. Local observations do not prove public reachability or uninterrupted uptime.'],
      ['Shared healthy buckets','Healthy requires a verified Cowrie bind and log-read coverage from the same collector and configuration epoch. Compare session starts only in buckets healthy for every port sampled during the window.'],
      ['Session counts','Admitted means the honeypot accepted authentication, not access to the real server. Local operator tests are not independently excluded. Request modes overlap; an unknown mode is not proof of inactivity. Days with connections are not exposure days.'],
      ['Protocol observations','An SCP length match or normal SFTP close is protocol evidence, not another upload. A normal close does not prove intended file length.'],
      ['Analyst verdicts',sharing.analyst_verdict_note],['Provider receipts',sharing.ledger_scope]
    ]));
    return {tables, note: [range, 'Aggregate results from the retained local records.',
      coverage.series_available ? null : 'Collector coverage unavailable for this sensor.',
      access.listener_health?.series_available === true && access.listener_health.ports?.length > 100
        ? 'Showing the first 100 of ' + count(access.listener_health.ports.length) + ' listener port groups; the JSON report contains all groups.' : null,
      ports.length < portList.length ? 'Showing the first 100 of ' + count(portList.length) + ' port groups. The JSON report contains all groups.' : null
    ].filter(Boolean).join(' ')};
  }

  function node(tag, text, className) {
    const el = document.createElement(tag);
    if (text != null) el.textContent = text;
    if (className) el.className = className;
    return el;
  }

  function renderTable({title, columns, rows, emptyNote}) {
    if (!rows?.length) return node('p', title + ': ' + (emptyNote || 'no observations in scope.'), 'research-note');
    const table = node('table', null, 'dense');
    table.append(node('caption', title));
    const actionable = rows.some(row => row.session || row.script);
    if (columns.length + Number(actionable) >= 7) table.classList.add('research-wide');
    const head = table.createTHead().insertRow();
    for (const label of actionable ? [...columns, 'Evidence'] : columns) {
      const th = node('th', label);
      th.scope = 'col';
      head.append(th);
    }
    const body = table.createTBody();
    for (const row of rows) {
      const tr = body.insertRow();
      for (const value of row.cells) tr.insertCell().textContent = value;
      if (!actionable) continue;
      const links = tr.insertCell();
      if (row.session) {
        const button = node('button', 'Open session', 'row-open');
        button.type = 'button';
        button.setAttribute('aria-label', 'Open session ' + row.session);
        button.addEventListener('click', () => openSession(row.session));
        links.append(button);
      }
      if (row.script) {
        const button = node('button', 'Open script', 'row-open');
        button.type = 'button';
        button.setAttribute('aria-label', 'Open script ' + row.script);
        button.addEventListener('click', () => openScript(row.script));
        links.append(button);
      }
    }
    const scroll = node('div', null, 'scroll');
    scroll.tabIndex = 0;
    scroll.setAttribute('role', 'region');
    scroll.setAttribute('aria-label', title);
    scroll.append(table);
    return scroll;
  }

  async function responseError(response) {
    const text = (await response.text()).trim().slice(0, 240);
    return new Error(text || 'HTTP ' + response.status);
  }

  function clear(panel, message) {
    pending.get(panel)?.abort();
    pending.delete(panel);
    panel.querySelector('.research-result').replaceChildren();
    panel.querySelector('p[role="status"]').textContent = message;
  }

  async function load(panel, path, query, options, present) {
    clear(panel, 'Loading evidence…');
    const status = panel.querySelector('p[role="status"]');
    const result = panel.querySelector('.research-result');
    const controller = new AbortController();
    pending.set(panel, controller);
    try {
      const response = await fetch(withQuery(path, query), {...options, cache: 'no-store', signal: controller.signal});
      if (!response.ok) throw await responseError(response);
      const raw = await response.json();
      if (controller.signal.aborted) return;
      const data = present ? present(raw) : raw;
      status.textContent = data.note || 'Evidence loaded.';
      result.replaceChildren(...(data.tables || []).map(renderTable));
    } catch (error) {
      if (!controller.signal.aborted) status.textContent = 'Could not load evidence: ' + error.message;
    } finally {
      if (pending.get(panel) === controller) pending.delete(panel);
    }
  }

  function noteField(label, control) {
    const wrap = node('label', label);
    wrap.append(control);
    return wrap;
  }

  function attachNote(panel, sha, reload) {
    const form = node('form', null, 'research-form');
    const kind = node('select');
    kind.append(new Option('Exact-hash report reference', 'report'), new Option('Analyst-confirmed family alias', 'alias'));
    const value = node('input');
    value.required = true;
    const source = node('input');
    source.maxLength = 64;
    const label = noteField('', value);
    const labelText = document.createTextNode('');
    label.prepend(labelText);
    const sync = () => {
      const report = kind.value === 'report';
      labelText.textContent = report ? 'Report URL' : 'Confirmed alias';
      value.type = report ? 'url' : 'text';
      value.maxLength = report ? 2048 : 128;
    };
    kind.addEventListener('change', sync);
    sync();
    const save = node('button', 'Save evidence note', 'cm-btn');
    save.type = 'submit';
    const status = node('p', null, 'research-note');
    status.setAttribute('role', 'status');
    form.append(noteField('Evidence type', kind), label, noteField('Source or verification basis (optional)', source), save);
    const description = node('p', 'Use only an exact-hash report you checked or a family alias you independently verified. ShardLure does not open report URLs.', 'research-note');
    panel.append(description, form, status);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      save.disabled = true;
      status.textContent = 'Saving…';
      try {
        const response = await fetch(api + 'verdict-note', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({sha, kind: kind.value, value: value.value.trim(), source: source.value.trim()})
        });
        if (!response.ok) throw await responseError(response);
        value.value = '';
        source.value = '';
        status.textContent = 'Evidence note saved.';
        reload();
      } catch (error) {
        status.textContent = 'Could not save evidence note: ' + error.message;
      } finally {
        save.disabled = false;
      }
    });
  }

  function attach(container, title, path, query) {
    const panel = node('details', null, 'research-detail research-inspector');
    const status = node('p');
    status.setAttribute('role', 'status');
    panel.append(node('summary', title), status, node('div', null, 'research-result'));
    const reload = () => load(panel, path, query);
    if (path === 'verdicts') attachNote(panel, query.sha, reload);
    panel.addEventListener('toggle', () => {
      if (panel.open) reload();
      else clear(panel, '');
    });
    container.prepend(panel);
  }

  document.addEventListener('DOMContentLoaded', () => {
    const view = document.getElementById('view-research');
    const panels = Array.from(view.querySelectorAll('[data-research-view]'));
    for (const panel of panels) {
      panel.addEventListener('toggle', () => {
        if (panel.open) load(panel, panel.dataset.researchView, windowQuery());
        else clear(panel, '');
      });
    }
    // An explicit run, independent of tab switches, polling and global window chips.
    const weekly = document.getElementById('research-weekly-yield');
    const weeklyEnd = document.getElementById('weekly-yield-end');
    document.getElementById('weekly-yield-form').addEventListener('submit', event => {
      event.preventDefault();
      const query = weeklyEnd.value ? {end_exclusive:weeklyEnd.value} : {};
      return load(weekly, 'seven-day-yield', query, {headers:{'X-ShardLure-Request':'1'},credentials:'same-origin'}, presentWeeklyYield);
    });
    weeklyEnd.addEventListener('input', () => clear(weekly, 'Run the report for the selected window.'));
    weekly.addEventListener('toggle', () => { if (!weekly.open) clear(weekly, ''); });
    const sensors = document.getElementById('research-sensors');
    const choose = document.getElementById('research-sensor-file');
    const variants = document.getElementById('research-sensor-variants');
    document.getElementById('research-sensor-export').addEventListener('click', () => {
      const status = document.getElementById('research-sensor-export-status');
      status.textContent = '';
      downloadWithAuth(withQuery('sensor-export', windowQuery()), 'shardlure-sensor.json', error => {
        status.textContent = 'Could not download snapshot: ' + error.message;
      });
    });
    document.getElementById('research-sensor-form').addEventListener('submit', event => {
      event.preventDefault();
      const file = choose.files[0];
      if (!file) return;
      if (file.size > 1024 * 1024) {
        clear(sensors, 'Choose an aggregate JSON snapshot of at most 1 MiB.');
        return;
      }
      const query = windowQuery();
      if (variants.checked) query.mode = 'variants';
      load(sensors, 'sensor-compare', query, {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: file
      });
    });
    choose.addEventListener('change', () => clear(sensors, ''));
    variants.addEventListener('change', () => clear(sensors, ''));
    function refreshOpen() {
      if (!view.classList.contains('active')) return;
      for (const panel of panels) {
        if (panel.open && !panel.querySelector('p[role="status"]').textContent) {
          load(panel, panel.dataset.researchView, windowQuery());
        }
      }
    }
    for (const chip of document.querySelectorAll('.chip[data-window]')) {
      chip.addEventListener('click', () => {
        clear(sensors, '');
        for (const panel of panels) clear(panel, '');
        refreshOpen();
      });
    }
    document.getElementById('tab-research').addEventListener('click', refreshOpen);
    window.addEventListener('hashchange', refreshOpen);
  });

  return {attach};
})();
