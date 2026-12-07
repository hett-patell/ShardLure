/* Research requests are user-driven, never part of dashboard polling. */
const ResearchIntel = (() => {
  const api = '/api/intel/research/';
  const pending = new WeakMap();
  const windowQuery = () => ({window: Filters.window || '24h'});
  const withQuery = (path, query) => api + path + '?' + new URLSearchParams(query);

  function node(tag, text, className) {
    const el = document.createElement(tag);
    if (text != null) el.textContent = text;
    if (className) el.className = className;
    return el;
  }

  function renderTable({title, columns, rows}) {
    if (!rows?.length) return node('p', title + ': no observations in scope.', 'research-note');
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

  async function load(panel, path, query, options) {
    clear(panel, 'Loading evidence…');
    const status = panel.querySelector('p[role="status"]');
    const result = panel.querySelector('.research-result');
    const controller = new AbortController();
    pending.set(panel, controller);
    try {
      const response = await fetch(withQuery(path, query), {...options, cache: 'no-store', signal: controller.signal});
      if (!response.ok) throw await responseError(response);
      const data = await response.json();
      if (controller.signal.aborted) return;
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
