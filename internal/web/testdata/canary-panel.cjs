'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('canary-panel.html','utf8').split('<script>')[1].split('</script>')[0];
const node = () => ({
  handlers: {}, children: [], attrs:{},
  addEventListener(name, fn){ this.handlers[name] = fn; },
  setAttribute(k,v){ this.attrs[k]=v; }, removeAttribute(k){ delete this.attrs[k]; },
  replaceChildren(...nodes){ this.children = nodes; },
  set innerHTML(_) { throw Error('untrusted HTML'); }
});
const panel = node(), button = node(), state=node(), list=node();
const map = {'canary-panel':panel, 'canary-refresh':button, 'canary-state':state, 'canary-hits':list};
let calls = 0, answer;
vm.runInNewContext(source, {document:{getElementById:id=>map[id], createElement:node},AbortSignal,fetch:async (url,options) => {
  calls++; assert.equal(url,'/api/canaries'); assert.equal(options.credentials,'same-origin');
  assert.equal(options.headers['X-ShardLure-Request'],'1'); return answer;
}});
(async()=>{
  assert.equal(calls,0);
  await panel.handlers.toggle(); assert.equal(calls,0);
  panel.open=true;
  answer={ok:true,status:200,json:async()=>({hits:[]})}; await panel.handlers.toggle();
  assert.match(state.textContent,/No receipts recorded/);
  answer.json = async()=>({hits:[{sensor:'local', decoy:'runbook', triggeredAt:'2026-12-18T07:00:21Z', receivedAt:'2026-12-18T07:00:25Z'}]});
  await button.handlers.click(); assert.equal(list.children.length,1); assert.match(list.children[0].textContent,/Canary URL requested/);
  assert.match(list.children[0].textContent,/Provider report 2026-12-18T07:00:21/); assert.match(list.children[0].textContent,/received 2026-12-18T07:00:25/);
  const labels = {http:'Canary URL requested',dns:'Canary DNS lookup reported',mcp:'MCP token alert',credit_card:'Credit card token alert',decoy_ai:'Decoy AI key presented'};
  const sample={sensor:'local',decoy:'fake fixture',triggeredAt:'2026-12-18T07:00:21Z',receivedAt:'2026-12-18T07:00:25Z'};
  answer.json=async()=>({hits:Object.keys(labels).map(kind=>({...sample,kind}))});
  await button.handlers.click(); assert.equal(list.children.length,5);
  Object.values(labels).forEach((label,i)=>assert.ok(list.children[i].textContent.startsWith(label + ' · ')));
  assert.match(list.children[4].textContent,/Observed 2026-12-18T07:00:21/);
  answer.json=async()=>({hits:[{...sample,kind:'unrecognized'}]});
  await button.handlers.click(); assert.match(state.textContent,/Refresh failed/);
  assert.equal(list.children.length,5);
  answer={ok:false,status:503}; await button.handlers.click();
  assert.match(state.textContent,/Refresh failed/); assert.equal(list.children.length,5);
  answer.status=401; await button.handlers.click();
  assert.equal(list.children.length,0); assert.equal(panel.hidden,true);
})().catch(e=>{console.error(e);process.exitCode=1});
