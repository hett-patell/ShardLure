const test = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const source = file => readFileSync(join(__dirname, '..', file), 'utf8');
const {runInNewContext} = require('node:vm');

const html = source('intel.html');
function section(from, to) {
  const start = html.indexOf(from);
  const end = html.indexOf(to, start + from.length);
  assert.ok(start !== -1 && end > start, 'missing page section: ' + from);
  return html.slice(start, end);
}
const js = section('let selectedActor = null;', 'function renderActors(')
  + section('var _intelRefreshInFlight = false;', '\nrefresh();');
const telemetryHelpers = source('sensor-activity.js');
const asOf = '2026-04-02T08:07:06Z';
const A = 'actor-a', B = 'actor-b';
const ips = {[A]:'192.0.2.1', [B]:'192.0.2.2'};
const actor = id => ({actor: {id, ip:ips[id]}, reportEligible:true});
const ok = data => ({ok:true, status:200, json:async () => data});
const empty = () => {};

function dashboard() {
  const elements = new Map(), calls = [];
  const el = id => {
    if (!elements.has(id)) elements.set(id, {
      textContent:'', innerHTML:'', hidden:false, disabled:false, style:{}, dataset:{}, classList:{add:empty, remove:empty, toggle:empty},
    });
    return elements.get(id);
  };
  const ctx = {
    window:{}, _lastIntel:null, document:{getElementById:el, querySelectorAll:()=>[]},
    fmt:String, esc:String, rel:()=>'0s', flag:()=>'', confTier:()=>'', fmtUptime:()=>'', AbortController,
    fetch:(url, options) => new Promise((resolve, reject) => calls.push({url, options, resolve, reject})),
    renderBars:empty, drawHeatmap:empty, renderActors:empty, renderCommands:empty,
    renderGeo:empty, renderRadar:empty,
  };
  runInNewContext(telemetryHelpers + '\n' + js, ctx);
  async function show(id) {
    const p = ctx.loadActorDetail(id); calls.at(-1).resolve(ok(actor(id))); await p;
  }
  const btn = el('report-abuseipdb-btn');
  return {el, ctx, calls, show, btn, click:()=>ctx.reportActorToAbuseIPDB(btn)};
}

test('an older detail cannot replace the selected actor or its report target', async () => {
  const {ctx, calls, show, el, click} = dashboard();
  const a = ctx.loadActorDetail(A);
  await show(B);
  calls[0].resolve(ok(actor(A))); await a;
  assert.match(el('detail-title').textContent, /192\.0\.2\.2/);
  const report = click();
  assert.equal(new URL(calls.at(-1).url, 'https://example.test').searchParams.get('ip'), ips[B]);
  calls.at(-1).resolve(ok({status:'reported'})); await report;
});

test('switching selection immediately disarms the previous action, including on failure', async () => {
  const {ctx, calls, show, el, btn, click} = dashboard();
  await show(A);
  const b = ctx.loadActorDetail(B);
  const before = calls.length;
  assert.ok(btn.disabled || btn.hidden || el('detail-actions').hidden);
  await click();
  assert.equal(calls.length, before);
  calls.at(-1).reject(new Error('offline')); await b;
  assert.ok(btn.disabled || btn.hidden || el('detail-actions').hidden);
  assert.match(el('detail-title').textContent + ' ' + el('detail-cmds').textContent, /unavailable|failed|could not load/i);
  assert.doesNotMatch(el('detail-kv').innerHTML, /actor-a/);
});

test('a report stays disabled through a same-actor poll; a late result cannot mark a new actor', async () => {
  const {ctx, calls, show, el, btn, click} = dashboard();
  await show(A);
  const post = click(), pendingReport = calls.at(-1);
  await show(A);
  assert.equal(btn.disabled, true);
  await show(B);
  pendingReport.resolve(ok({status:'reported'})); await post;
  assert.equal(btn.hidden, false);
  assert.equal(btn.disabled, false);
  assert.doesNotMatch(el('report-abuseipdb-status').textContent, /reported/i);
});

test('a pre-report detail result cannot re-arm a completed report', async () => {
  const {ctx, calls, show, el, btn, click} = dashboard();
  await show(B);
  const detail = ctx.loadActorDetail(B), pendingDetail = calls.at(-1);
  const report = click(); calls.at(-1).resolve(ok({status:'reported'})); await report;
  pendingDetail.resolve(ok(actor(B))); await detail;
  assert.ok(btn.hidden || btn.disabled);
  assert.match(el('report-abuseipdb-status').textContent, /reported/i);
});

test('Overview distinguishes no data, last good sample, authentication and recovery', async () => {
  const {ctx, calls, el} = dashboard();
  async function poll(result) { const p = ctx.refresh(); calls.at(-1).resolve(result); await p; }
  await poll({ok:false, status:503});
  assert.match(el('s-upd').textContent, /unavailable|failed/i);
  await poll(ok({generatedAt:asOf, summary:{eventCount:42}}));
  assert.equal(el('s-events').textContent, '42');
  assert.equal(el('intel-as-of').dateTime, asOf);
  await poll({ok:false, status:503});
  assert.match(el('s-upd').textContent, /stale|failed/i);
  assert.equal(el('intel-as-of').dateTime, asOf);
  assert.equal(el('s-events').textContent, '42');
  await poll({ok:false, status:401});
  assert.match(el('s-upd').textContent, /sign in/i);
  assert.equal(el('intel-sign-in').hidden, false);
  assert.equal(el('intel-as-of').dateTime, asOf);
  await poll(ok({generatedAt:'2026-04-02T09:00:00Z', summary:{eventCount:46}}));
  assert.equal(el('s-events').textContent, '46');
  assert.equal(el('intel-sign-in').hidden, true);
  assert.equal(el('intel-as-of').dateTime, '2026-04-02T09:00:00Z');
});

test('an earlier successful overview cannot clear a new sign-in notice', async () => {
  const {el, ctx, calls, show, btn} = dashboard();
  await show(A);
  const overview = ctx.refresh(), pendingOverview = calls.at(-1);
  const detail = ctx.loadActorDetail(A);
  calls.at(-1).resolve({ok:false, status:401}); await detail;
  pendingOverview.resolve(ok({generatedAt:asOf, summary:{eventCount:42}})); await overview;
  assert.match(el('s-upd').textContent, /sign in/i);
  assert.equal(el('intel-sign-in').hidden, false);
  assert.ok(btn.disabled || btn.hidden);
});

test('sign-in reset ignores a pending detail, even a successful late body', async () => {
  const {el, ctx, calls, btn} = dashboard();
  const a = ctx.loadActorDetail(A), pendingDetail = calls.at(-1);
  let finishBody;
  pendingDetail.resolve({ok:true,status:200,json:()=>new Promise(r=>{ finishBody=r; })});
  await new Promise(r=>setImmediate(r));
  const p = ctx.refresh(); calls.at(-1).resolve({ok:false,status:401}); await p;
  finishBody(actor(A)); await a;
  assert.ok(btn.disabled || btn.hidden);
  assert.doesNotMatch(el('detail-title').textContent, /192\.0\.2/);
  assert.match(el('s-upd').textContent, /sign in/i);
});

test('a detail for a mismatched actor never arms an action', async () => {
  const {el, ctx, calls, btn, click} = dashboard();
  const a = ctx.loadActorDetail(A); calls.at(-1).resolve(ok(actor(B))); await a;
  assert.ok(btn.disabled || btn.hidden);
  await click();
  assert.equal(calls.length, 1);
  assert.doesNotMatch(el('detail-kv').innerHTML, /actor-b/);
});

test('no completed fetch is not displayed as zero observations', () => {
  for (const id of ['s-events','s-actors','s-ips']) assert.ok(html.includes('id="' + id + '">—</div>'));
});

test('returning to the same IP during a report requires a post-completion eligibility read', async () => {
  for (const freshEligibility of [false, true]) {
    const {ctx, calls, el, show, btn, click} = dashboard();
    await show(A);
    const post = click(), pendingReport = calls.at(-1);
    await show(B); await show(A);
    assert.ok(btn.disabled);
    // Start a poll and hold its body; it observed eligibility before the
    // report completed. The fetch stub intentionally ignores abort signals.
    const old = ctx.loadActorDetail(A), pendingOld = calls.at(-1);
    let finishBody;
    pendingOld.resolve({ok:true,status:200,json:()=>new Promise(r=>{ finishBody=r; })});
    await new Promise(r=>setImmediate(r));
    const before = calls.length;
    pendingReport.resolve(ok({status:'reported'})); await post;
    assert.equal(calls.length, before + 1, 'must recheck the current selection immediately');
    const fresh = calls.at(-1);
    assert.equal(new URL(fresh.url, 'https://example.test').searchParams.get('id'), A);
    assert.equal(fresh.options.method || 'GET', 'GET');
    assert.doesNotMatch(el('report-abuseipdb-status').textContent, /reported|reporting/i);
    finishBody(actor(A)); await old;
    assert.ok(btn.disabled || btn.hidden, 'old body re-armed an action');
    await click(); assert.equal(calls.at(-1), fresh, 'no report before the new GET returns');
    fresh.resolve(ok({...actor(A), reportEligible:freshEligibility}));
    await new Promise(r=>setImmediate(r));
    assert.equal(!btn.disabled && !btn.hidden, freshEligibility);
    assert.doesNotMatch(el('report-abuseipdb-status').textContent, /reported|reporting|checking/i);
    assert.equal(calls.filter(c=>c.options.method === 'POST').length, 1);
  }
});

test('a new actor with the same IP cannot arm from an eligibility read that straddled a report', async () => {
  const {ctx, calls, el, show, btn, click} = dashboard();
  await show(A);
  const post = click(), pendingReport = calls.at(-1);
  const other = ctx.loadActorDetail(B), pendingDetail = calls.at(-1);
  const sameIP = {...actor(B), actor:{id:B, ip:ips[A]}};
  pendingReport.resolve(ok({status:'reported'})); await post;
  pendingDetail.resolve(ok(sameIP)); await other;
  const fresh = calls.at(-1);
  assert.notEqual(fresh, pendingDetail, 'unknown matching IP must get a fresh observation');
  assert.ok(btn.hidden || btn.disabled);
  assert.doesNotMatch(el('report-abuseipdb-status').textContent, /reported/i);
  fresh.resolve(ok({...sameIP, reportEligible:false})); await new Promise(r=>setImmediate(r));
  assert.ok(btn.hidden || btn.disabled);
  assert.match(el('detail-kv').innerHTML, /actor-b/);
});
