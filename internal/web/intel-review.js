(() => {
  'use strict';

  function node(tag, text, cls) {
    const item = document.createElement(tag);
    if (text !== undefined) item.textContent = text;
    if (cls) item.className = cls;
    return item;
  }

  async function readSnapshot(url) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 18000);
    try {
      const response = await fetch(url, { cache: 'no-store', signal: controller.signal });
      if (!response.ok) throw new Error('HTTP ' + response.status);
      return await response.json();
    } finally {
      clearTimeout(timer);
    }
  }

  function seenAt(value, prefix) {
    const time = node('time', (prefix || '') + value.replace('T', ' ').replace(/(?:\.\d+)?Z$/, ' UTC'), 'review-meta');
    time.dateTime = value;
    return time;
  }

  const linkNames = new Map([['ssh_key', 'SSH key fingerprint'], ['payload', 'Payload SHA-256'], ['script', 'Exact script fingerprint']]);
  const linkName = kind => linkNames.get(kind) || 'Stored evidence';
  const plural = (n, one, many) => n + ' ' + (n === 1 ? one : many);

  function groupSizes(groups) {
    // Many singleton clusters are easier to read as “24 × 1” than 24 numbers.
    const sizes = new Map();
    for (const size of groups) sizes.set(size, (sizes.get(size) || 0) + 1);
    const labels = [...sizes].sort((a, b) => b[0] - a[0]).map(([size, count]) => count === 1 ? size : count + ' × ' + size);
    return plural(groups.length, 'group', 'groups') + (labels.length ? ' (' + labels.join(' + ') + ')' : '');
  }

  function buildTrail(data) {
    const content = document.createDocumentFragment();
    if (!data.complete) {
      content.append(node('p', data.reason || 'The stored evidence is incomplete. No split was calculated.', 'review-meta'));
      return content;
    }
    if (!data.actorCount) {
      content.append(node('p', 'This campaign has no retained actor clusters.', 'review-meta'));
      return content;
    }
    if (data.anchor?.value) {
      const anchor = node('p', 'Stored anchor: ' + linkName(data.anchor.kind) + ' · ', 'review-meta');
      anchor.append(node('code', data.anchor.value), document.createTextNode('. The anchor names the group; it may not be shared.'));
      content.append(anchor);
    }
    const impact = node('div', undefined, 'review-trail-impact');
    impact.append(node('strong', plural(data.actorCount, 'actor cluster', 'actor clusters')));
    const baseline = node('p', 'With all stored links: ' + groupSizes(data.baselineGroups));
    impact.append(baseline);
    if (data.weakest) {
      const weakest = data.weakest;
      const outcome = weakest.groups.length > data.baselineGroups.length ? 'Removing it creates a split.' : 'Removing it does not create a split.';
      impact.append(node('p', 'Without the weakest link: ' + groupSizes(weakest.groups) + '. ' + outcome));
      const link = node('p', 'Omitted: ' + linkName(weakest.kind) + ' · ', 'review-meta');
      link.append(node('code', weakest.value));
      impact.append(link, node('p', 'Exact scripts rank below exact key and file matches. Within a tier, fewer supporting clusters rank lower.', 'review-meta'));
    } else {
      impact.append(node('p', 'No stored value is shared by two actor clusters.', 'review-meta'));
    }
    if (data.baselineGroups.length > 1) {
      impact.append(node('p', 'The stored links do not connect every cluster. This view does not replay session grouping or operator edits.', 'review-meta'));
    }
    content.append(impact);
    if (!data.links.length) return content;
    const links = node('details', undefined, 'review-trail-links');
    links.append(node('summary', 'Show ' + plural(data.links.length, 'shared value', 'shared values')));
    const list = node('ul', undefined, 'review-link-list');
    const more = node('button', 'Show more shared values', 'cm-btn');
    more.type = 'button';
    more.hidden = true;
    let shown = 0;
    function addLinks() {
      const end = Math.min(shown + 40, data.links.length);
      for (; shown < end; shown++) list.append(buildLink(data.links[shown]));
      more.hidden = shown === data.links.length;
    }
    more.addEventListener('click', addLinks);
    links.addEventListener('toggle', function populate() {
      if (!links.open) return;
      links.removeEventListener('toggle', populate);
      addLinks();
    });
    links.append(list, more);
    content.append(links);
    return content;
  }

  // Expand actor IDs only for the selected value. Large campaigns can have
  // more actor/value pairs than the display can comfortably put in the DOM.
  function buildLink(edge) {
    const item = node('li');
    const details = node('details');
    const summary = node('summary', linkName(edge.kind) + ' · ' + plural(edge.actors.length, 'actor cluster', 'actor clusters'));
    summary.append(node('code', edge.value, 'review-link-value'));
    details.append(summary);
    details.addEventListener('toggle', function renderActors() {
      if (!details.open) return;
      details.removeEventListener('toggle', renderActors);
      if (edge.firstSeen) details.append(seenAt(edge.firstSeen, 'First stored observation: '));
      const actors = node('ul', undefined, 'review-actors');
      for (const id of edge.actors) {
        const entry = node('li');
        const button = node('button', id, 'cm-btn');
        button.type = 'button';
        button.dataset.action = 'actor';
        button.dataset.actor = id;
        button.setAttribute('aria-label', 'Open actor ' + id);
        entry.append(button);
        actors.append(entry);
      }
      details.append(actors);
    });
    item.append(details);
    return item;
  }

  async function loadTrail(detail) {
    if (detail.dataset.trailState === 'loading' || detail.dataset.trailState === 'done') return;
    const status = detail.querySelector('.review-trail-status');
    const result = detail.querySelector('.review-trail-result');
    detail.dataset.trailState = 'loading';
    status.textContent = 'Reading stored campaign links…';
    result.replaceChildren();
    try {
      const data = await readSnapshot('/api/intel/campaign/evidence?id=' + encodeURIComponent(detail.dataset.campaignTrail));
      if (!detail.isConnected) return;
      result.append(buildTrail(data));
      detail.dataset.trailState = 'done';
      status.textContent = '';
    } catch (_) {
      if (!detail.isConnected) return;
      detail.dataset.trailState = 'retry';
      status.textContent = 'The evidence trail could not be loaded.';
      const button = node('button', 'Retry evidence trail', 'cm-btn');
      button.type = 'button';
      button.addEventListener('click', () => loadTrail(detail));
      result.replaceChildren(button);
    }
  }

  document.addEventListener('toggle', event => {
    const detail = event.target;
    if (detail.dataset?.campaignTrail && detail.open) loadTrail(detail);
  }, true);

  const providers = new Map([['abuseipdb', 'AbuseIPDB'], ['urlhaus', 'URLhaus'], ['threatfox', 'ThreatFox']]);
  const states = new Map([['eligible', 'Eligible'], ['submitted', 'Submitted'], ['already_listed', 'Already listed'],
    ['rejected', 'Rejected'], ['not_rechecked', 'Not rechecked']]);
  const kinds = new Map([['ip', 'IP address'], ['url', 'URL'], ['sha256', 'SHA-256'], ['ip:port', 'IP and port'], ['domain', 'Domain']]);
  const pageSize = 20;

  function applies(kind, provider) {
    if (provider === 'abuseipdb') return kind === 'ip';
    if (provider === 'urlhaus') return kind === 'url';
    return kind === 'url' || kind === 'sha256' || kind === 'ip:port' || kind === 'domain';
  }

  function decisionFor(row, provider, health) {
    const decision = row.decisions[provider];
    if (decision) return decision;
    if (!applies(row.kind, provider)) return null;
    return { state: 'not_rechecked', reason: health?.available ? 'Not evaluated in this local snapshot.' : 'Local provider data could not be read.' };
  }

  const panel = document.getElementById('panel-reporting-queue');
  if (!panel) return;
  const load = document.getElementById('reporting-queue-load');
  const status = document.getElementById('reporting-queue-status');
  const content = document.getElementById('reporting-queue-content');
  const providerSelect = document.getElementById('reporting-queue-provider');
  const stateSelect = document.getElementById('reporting-queue-state');
  const search = document.getElementById('reporting-queue-search');
  const heads = document.getElementById('reporting-queue-heads');
  const results = document.getElementById('reporting-queue-results');
  const providerNotes = document.getElementById('reporting-queue-providers');
  const providerScope = document.getElementById('reporting-queue-scope');
  const pages = document.getElementById('reporting-queue-page');
  const prev = document.getElementById('reporting-queue-prev');
  const next = document.getElementById('reporting-queue-next');
  let snapshot = null, page = 0;

  function header(label) {
    const th = node('th', label);
    th.scope = 'col';
    return th;
  }

  function renderDecision(decision) {
    const cell = node('td');
    if (!decision) {
      cell.append(node('span', 'Not applicable', 'review-meta'));
      return cell;
    }
    const state = states.get(decision.state) || 'Not rechecked';
    cell.append(node('span', state, decision.state === 'eligible' ? 'review-state review-eligible' : 'review-state'));
    if (decision.reason) cell.append(node('p', decision.reason, 'review-meta'));
    if (decision.evidence) cell.append(node('p', decision.evidence, 'review-meta'));
    if (decision.at) cell.append(seenAt(decision.at, decision.state === 'submitted' || decision.state === 'already_listed' ? 'Recorded: ' : 'Observed: '));
    return cell;
  }

  function renderQueue() {
    const authority = new Map(snapshot.providers.map(p => [p.id, p]));
    const selected = providerSelect.value;
    const columns = selected ? [selected] : [...providers.keys()];
    content.dataset.reviewWide = String(columns.length > 1);
    const state = stateSelect.value;
    const term = search.value.trim().toLowerCase();
    heads.replaceChildren(header('Indicator'), ...columns.map(id => header(providers.get(id))));
    results.replaceChildren();
    const rows = snapshot.rows.filter(row => {
      if (term && !row.value.toLowerCase().includes(term)) return false;
      return (!selected && !state) || columns.some(id => {
        const decision = decisionFor(row, id, authority.get(id));
        return decision && (!state || state === decision.state);
      });
    });
    const numPages = Math.ceil(rows.length / pageSize);
    page = Math.max(0, Math.min(page, numPages - 1));
    const fragment = document.createDocumentFragment();
    for (const row of rows.slice(page * pageSize, (page + 1) * pageSize)) {
      const tr = node('tr');
      const key = node('th');
      key.scope = 'row';
      key.append(node('small', kinds.get(row.kind) || row.kind, 'review-meta'), node('code', row.value));
      tr.append(key);
      for (const provider of columns) tr.append(renderDecision(decisionFor(row, provider, authority.get(provider))));
      fragment.append(tr);
    }
    if (!rows.length) {
      const tr = node('tr');
      const td = node('td', snapshot.rows.length ? 'No indicators match these filters.' : 'No candidates or receipts in the local review window.', 'empty');
      td.colSpan = columns.length + 1;
      tr.append(td);
      fragment.append(tr);
    }
    results.append(fragment);
    pages.textContent = rows.length ? plural(rows.length, 'indicator', 'indicators') + ' · Page ' + (page + 1) + ' of ' + numPages : '0 indicators';
    prev.disabled = page === 0;
    next.disabled = page + 1 >= numPages;
  }

  load.addEventListener('click', async () => {
    if (load.disabled) return;
    load.disabled = true;
    status.textContent = 'Loading local provider decisions…';
    try {
      snapshot = await readSnapshot('/api/intel/reporting-queue');
      providerNotes.replaceChildren();
      let unavailable = 0, disabled = 0;
      for (const provider of snapshot.providers) {
        const label = providers.get(provider.id);
        if (!label) continue;
        if (!provider.available) unavailable++;
        else if (!provider.enabled) disabled++;
        const item = node('li');
        item.append(node('strong', label + ': '), document.createTextNode(provider.note || (!provider.available ? 'Local data unavailable.' : 'Local data available.')));
        providerNotes.append(item);
      }
      providerScope.textContent = 'Provider coverage' + (unavailable ? ' · ' + unavailable + ' unavailable' : '') +
        (disabled ? ' · ' + disabled + ' not ready to report' : '');
      status.replaceChildren(seenAt(snapshot.generatedAt, 'Local snapshot: '));
      load.textContent = 'Refresh queue';
      content.hidden = false;
      page = 0;
      renderQueue();
    } catch (_) {
      status.textContent = snapshot ? 'Refresh failed. Showing the previous local snapshot. ' : 'Could not load the reporting queue. Try again.';
      if (snapshot) status.append(seenAt(snapshot.generatedAt));
    } finally {
      load.disabled = false;
    }
  });
  for (const input of [providerSelect, stateSelect, search]) {
    input.addEventListener(input === search ? 'input' : 'change', () => { page = 0; renderQueue(); });
  }
  prev.addEventListener('click', () => { page--; renderQueue(); });
  next.addEventListener('click', () => { page++; renderQueue(); });
})();
