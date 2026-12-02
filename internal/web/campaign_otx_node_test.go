package web

import "testing"

const campaignOTXScenario = `
const assert = require('node:assert/strict');
const get = id => document.getElementById(id);
const content = get('cm-otx-content');
const status = get('cm-otx-status');
const checkbox = get('cm-otx-confirm');
const publish = document.querySelector('#cm-otx-content button[data-action="otx_submit"]');
const modal = get('campaign-modal');
const heading = get('cm-otx-title');
const draft = { name: 'Edited <title>', description: 'First line & evidence\nSecond line.', tags: ['study', '<tag>'] };
modal.querySelector = sel => document.querySelector(sel);
document.querySelector('#cm-overview button[data-action="otx_preview"]').focus = () => {};
get('cm-otx-name').focus = () => { document.activeElement = get('cm-otx-name'); };
let rendered = '';
Object.defineProperty(content, 'innerHTML', {
  get: () => rendered,
  set: html => { rendered = html; checkbox.checked = false; checkbox.disabled = false; }
});
content.setAttribute = () => {};
content.removeAttribute = () => {};
content.querySelectorAll = () => [];
content.querySelector = () => null;
heading.focus = () => { document.activeElement = heading; };
function click(action) {
  const button = { dataset: { action: 'otx_' + action }, closest() { return this; } };
  document.activeElement = button;
  listeners['campaign-modal:click'][0]({ target: button });
}
function confirm(checked) {
  checkbox.checked = checked;
  listeners['campaign-modal:change'][0]({ target: checkbox });
}
const endpoint = '/api/intel/campaign/otx';
const otxRequests = () => requests.filter(r => r.url.startsWith(endpoint));
const postRequests = () => otxRequests().filter(r => r.method === 'POST');
const writes = () => postRequests().filter(r => r.url.includes('/submit'));
const id = 'c-0123456789ab';
const other = 'c-9876543210ab';
const pulse = { name: 'Title <review>', description: 'Reviewed text\nSecond line & context', public: true, TLP: 'white',
  tags: ['observed', '<tag>'], indicators: [{ type: 'URL', indicator: 'https://example.test/a?x=1&y=2',
  title: 'URL title', description: 'Indicator note', is_active: false }] };
let preview = { configured: true, state: 'ready', digest: 'first-digest', pulse };
replyGet = url => {
  if (url.startsWith(endpoint)) return jsonReply(preview);
  return jsonReply({ id: new URL(url, 'https://dashboard.test').searchParams.get('id'), notes: 'private campaign note' });
};
function response(http, data) { return { ...jsonReply(data), status: http, ok: http < 400 }; }
function fillDraft(d) {
  get('cm-otx-name').value = d.name;
  get('cm-otx-description').value = d.description;
  get('cm-otx-tags').value = d.tags.join(', ');
}
function beginReview(d) {
  fillDraft(d);
  click('review');
}
async function finishReview(d, digest) {
  pendingPost(jsonReply({ ...preview, digest, pulse: { ...preview.pulse, ...d } }));
  await tick();
}
`

func TestCampaignOTXDialogReviewsBeforePublication(t *testing.T) {
	runCampaignJS(t, campaignOTXScenario+`
await openCampaign(id);
assert.match(get('cm-body').innerHTML, /Share to AlienVault OTX.*Preview OTX Pulse/);
assert.deepEqual(otxRequests(), []);
click('preview');
await tick();
assert.deepEqual(otxRequests(), [{ url: endpoint + '?id=' + id, method: 'GET', body: '' }]);
assert.equal(get('cm-overview').hidden, true);
assert.match(content.innerHTML, /id="cm-otx-name".*Title &lt;review&gt;/);
assert.match(content.innerHTML, /Reviewed text\nSecond line &amp; context/);
assert.match(content.innerHTML, /&lt;tag&gt;/);
assert.match(content.innerHTML, /<code>https:\/\/example.test\/a\?x=1&amp;y=2<\/code>/);
assert.match(content.innerHTML, /Inactive \(historical\).*URL title.*Indicator note/);
assert.doesNotMatch(content.innerHTML, /href=|private campaign note|otx_submit/);
click('submit');
assert.deepEqual(postRequests(), []);

beginReview({ ...draft, name: '' });
pendingPost(response(422, { configured: true, state: 'invalid', reason: 'Enter a title.' }));
await tick();
assert.match(status.textContent, /Enter a title/);
assert.equal(get('cm-otx-description').value, draft.description);
assert.match(content.innerHTML, /data-action="otx_review"/);
assert.deepEqual(writes(), []);

beginReview(draft);
assert.equal(postRequests().at(-1).url, endpoint + '/review?id=' + id);
assert.deepEqual(JSON.parse(postRequests().at(-1).body), { digest: 'first-digest', draft });
await finishReview(draft, 'edited-digest');
assert.match(content.innerHTML, /Edited &lt;title&gt;/);
assert.match(content.innerHTML, /First line &amp; evidence\nSecond line\./);
assert.match(content.innerHTML, /data-action="otx_submit" disabled/);
assert.doesNotMatch(content.innerHTML, /id="cm-otx-name"/);
confirm(false);
assert.equal(publish.disabled, true);
click('submit');
assert.deepEqual(writes(), []);
confirm(true);
assert.equal(publish.disabled, false);
click('edit');
assert.match(content.innerHTML, /value="Edited &lt;title&gt;"/);
assert.equal(document.activeElement, get('cm-otx-name'));
const changed = { ...draft, name: 'Renamed after first approval' };
beginReview(changed);
await finishReview(changed, 'second-digest');
assert.match(content.innerHTML, /data-action="otx_submit" disabled/);
click('submit');
assert.deepEqual(writes(), []);
confirm(true);
click('submit');
click('submit');
assert.equal(writes().length, 1);
assert.equal(writes()[0].url, endpoint + '/submit?id=' + id);
assert.deepEqual(JSON.parse(writes()[0].body), { digest: 'second-digest', public: true, draft: changed });
pendingPost(response(409, { configured: true, state: 'unavailable', reason: 'Campaign evidence changed.' }));
await tick();
assert.match(status.textContent, /Campaign evidence changed/);
assert.match(content.innerHTML, /Refresh OTX status/);
assert.doesNotMatch(content.innerHTML, /otx_submit|type="checkbox"/);

preview = { ...preview, digest: 'new-digest' };
click('preview');
await tick();
assert.match(content.innerHTML, /value="Renamed after first approval"/);
beginReview(changed);
await finishReview(changed, 'new-edited-digest');
confirm(true);
click('submit');
pendingPost(response(202, { configured: true, state: 'pending', reason: 'Check OTX; do not resend.' }));
await tick();
assert.match(status.textContent, /do not resend/);
assert.match(content.innerHTML, /Check OTX/);
assert.doesNotMatch(content.innerHTML, /otx_submit|otx_preview/);
click('reconcile');
click('reconcile');
assert.deepEqual(postRequests().at(-1), { url: endpoint + '/reconcile?id=' + id, method: 'POST', body: '' });
assert.equal(postRequests().filter(r => r.url.includes('/reconcile')).length, 1);
pendingPost(response(502, { configured: true, state: 'pending', reason: 'OTX is temporarily unavailable. Check again later.' }));
await tick();
assert.match(status.textContent, /temporarily unavailable/);
assert.doesNotMatch(content.innerHTML, /otx_submit|otx_preview/);
click('reconcile');
const receipt = 'https://otx.alienvault.com/pulse/0123456789abcdef01234567';
pendingPost(jsonReply({ configured: true, state: 'published', url: receipt }));
await tick();
assert.ok(content.innerHTML.includes('href="' + receipt + '"'));
assert.doesNotMatch(content.innerHTML, /otx_submit|otx_reconcile/);
`)
}

func TestCampaignOTXDialogDoesNotApplyRepliesToAnotherView(t *testing.T) {
	runCampaignJS(t, campaignOTXScenario+`
await openCampaign(id);
click('preview');
await tick();
beginReview(draft);
await finishReview(draft, 'first-reviewed');
confirm(true);
click('submit');
const finishSubmit = pendingPost;
modal.close();
await tick();
await openCampaign(other);
preview = { configured: false, state: 'unavailable' };
click('preview');
await tick();
assert.match(status.textContent, /OTX API key is not configured/);
assert.doesNotMatch(content.innerHTML, /otx_submit/);
finishSubmit(response(202, { configured: true, state: 'pending' }));
await tick();
assert.match(status.textContent, /OTX API key is not configured/);
assert.doesNotMatch(content.innerHTML, /otx_reconcile/);
assert.equal(writes().length, 1);

preview = { configured: true, state: 'unavailable' };
click('preview');
await tick();
assert.match(status.textContent, /no vetted evidence/);

await openCampaign(id);
preview = { configured: true, state: 'published', url: 'https://otx.alienvault.com.evil.test/pulse/0123456789abcdef01234567' };
click('preview');
await tick();
assert.match(status.textContent, /No valid receipt link/);
assert.doesNotMatch(content.innerHTML, /href=|otx_submit/);
`)
}

func TestCampaignOTXDiscardDoesNotPublish(t *testing.T) {
	runCampaignJS(t, campaignOTXScenario+`
await openCampaign(id);
click('preview');
await tick();
beginReview(draft);
await finishReview(draft, 'first-reviewed');
confirm(true);
click('cancel');
assert.equal(get('cm-otx-panel').hidden, true);
assert.equal(get('cm-overview').hidden, false);
assert.match(get('cm-share-feedback').textContent, /Nothing was sent/);
assert.deepEqual(writes(), []);
click('preview');
await tick();
assert.doesNotMatch(content.innerHTML, /Edited &lt;title&gt;|otx_submit/);
`)
}
