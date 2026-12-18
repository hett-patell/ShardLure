'use strict';
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const file = fs.readFileSync(__dirname + '/../intel-research.js','utf8');
const html = fs.readFileSync(__dirname + '/../intel.html','utf8');
function element() {return {
  children: [], textContent: '', handlers: {}, forms: new Map(), dataset: {}, classList:{add(){},contains(){return false;}},
  addEventListener(k,fn){this.handlers[k]=fn;}, attrs:{}, setAttribute(k,v){this.attrs[k]=v;},
  append(...xs){this.children.push(...xs);},replaceChildren(...xs){this.children=xs;},
  querySelector(sel){if(!this.forms.has(sel))this.forms.set(sel,element());return this.forms.get(sel);},querySelectorAll(){return [];},
  createTHead(){const x=element();this.append(x);return x;},createTBody(){return this.createTHead();},
  insertRow(){return this.createTHead();},insertCell(){return this.createTHead();},
  set innerHTML(_){throw Error('HTML sink');}
};}
const document=element(), elements=new Map();
document.getElementById=function(id){if(!elements.has(id))elements.set(id,element());return elements.get(id);};
document.createElement=tag=>Object.assign(element(),{tag});
const view=document.getElementById('view-research'), panel=document.getElementById('research-weekly-yield'),
      form=document.getElementById('weekly-yield-form'), end=document.getElementById('weekly-yield-end');
const state=panel.querySelector('p[role="status"]'), content=panel.querySelector('.research-result');
const labels = el => [el.textContent,...el.children.flatMap(labels)].join(' ');
const mk=() => ({schema_version:1,start_utc:'2026-12-11T00:00:00Z',end_utc_exclusive:'2026-12-18T00:00:00Z',
  access:{connected_sessions:33664,ports:[{port:22,connected:33617,admitted_untyped:1750}],
    coverage:{series_available:true,bucket_seconds:300,expected_buckets:2016,covered_buckets:12,gap_buckets:11,unknown_buckets:1993}},
  archived_uploads_per_1000_connections:0.297,
  evidence:{outcome_reasons:[
    {kind:'upload',outcome:'empty',reason:'empty',events:1},
    {kind:'download',outcome:'failed',reason:'/private/raw-failure-reason',events:2},
    {kind:'raw-origin',outcome:'raw-disposition',reason:'constructor',events:1}
  ],matched_receipts:207,distinct_retained_hashes:5,first_retained_hashes:0,archived_upload_sessions:6,protocol_observations:[{protocol:'scp',outcome:'length_matched',observations:8}, {protocol:'sftp',outcome:'closed_unknown',observations:3}],
    by_kind:[{kind:'upload',events:11,matched_receipts:10,rejected_empty:1},{kind:'redirect',events:197,matched_receipts:197}]},
  sharing:{analyst_confirmed_malware:null,providers:[{provider:'malwarebazaar',available:true,counts:{accepted:0,duplicates:0,unclassified:0}},
  {provider:'urlhaus',available:false,counts:null}],analyst_verdict_note:'No disposition ledger.',ledger_scope:'Latest retained status.'}});
let calls=[], response=mk(), ok=true, resolveServer;
const context={document,window:element(),URLSearchParams,AbortController,fetch:async(url,opts)=>{
  calls.push({url,opts});
  if(resolveServer) await new Promise(res=>{resolveServer=res;});
  return {ok,status:503,json:async()=>response,text:async()=> 'Service Unavailable'};
}};
vm.runInNewContext(file,context);
(async()=>{
  const panelHTML = html.match(/<details [^>]*id="research-weekly-yield"[^>]*>([\s\S]+?)<\/details>/)?.[1];
  assert.ok(panelHTML);
  assert.match(panelHTML, /^\s*<summary>Seven-day intel yield<\/summary>/);
  assert.match(panelHTML, /<form class="research-form" id="weekly-yield-form">[\s\S]*<label for="weekly-yield-end">[\s\S]*<input type="date" id="weekly-yield-end" aria-describedby="weekly-yield-hint">[\s\S]*<button class="cm-btn" type="submit">Run report<\/button>[^<]*<\/form>/);
  assert.match(panelHTML, /id="weekly-yield-hint"/);assert.match(panelHTML, /role="status" aria-atomic="true"/);
  assert.doesNotMatch(panelHTML,/tabindex="-1"|aria-hidden="true"/);
  document.handlers.DOMContentLoaded();
  assert.equal(calls.length,0,'weekly report must never run on page load');
  const submit=()=>form.handlers.submit({preventDefault(){}});
  end.value='2026-12-18';await submit();
  assert.match(calls[0].url,/seven-day-yield\?end_exclusive=2026-12-18$/);
  assert.equal(calls[0].opts.cache,'no-store');
  assert.match(state.textContent,/2026-12-11/);assert.match(state.textContent,/2026-12-18/);
  const x=labels(content);
  for(const word of ['207','197','1,750','0.30','MalwareBazaar','URLhaus','Unavailable','Analyst-confirmed','Unknown','Length matched','Closed, intended size unknown','Latest retained status.']) assert.ok(x.includes(word),word);
  assert.doesNotMatch(x,/null|undefined|NaN/);
  const reasons=content.children.find(n=>n.attrs['aria-label']==='Capture exception details');
  assert.ok(reasons,'capture exception list absent');assert.equal(reasons.attrs.role,'region');assert.equal(reasons.tabIndex,0);
  assert.equal(reasons.children[0].tag,'table');assert.equal(reasons.children[0].children[0].tag,'caption');
  assert.equal(reasons.children[0].children[1].children[0].children.length,4);
  for(const th of reasons.children[0].children[1].children[0].children) assert.equal(th.scope,'col');
  const reasonText=labels(reasons);
  assert.match(reasonText,/Empty data/);assert.match(reasonText,/Unspecified/);
  assert.doesNotMatch(reasonText,/private|constructor|raw-origin|raw-disposition/);
  assert.match(x,/not an upload probability/);
  // A previous date's results may never linger after edits or an error.
  end.value='';end.handlers.input();assert.equal(content.children.length,0);
  response=mk(); response.evidence.outcome_reasons=Array.from({length:13},()=>({kind:'upload',outcome:'empty',reason:'empty',events:1}));
  await submit();assert.match(labels(content),/Showing the top 12 of 13/);
  const capped=content.children.find(n=>n.attrs['aria-label']==='Capture exception details');
  assert.equal(capped.children[0].children[2].children.length,12);
  response=mk(); response.archived_uploads_per_1000_connections=null;
  response.access.ports=[];response.access.connected_sessions=0;response.access.coverage.series_available=false;
  await submit();assert.ok(!calls.at(-1).url.includes('end_exclusive='));
  assert.match(labels(content),/No connections|no connections/);assert.doesNotMatch(labels(content),/NaN|Infinity/);
  ok=false;await submit();assert.equal(content.children.length,0);assert.match(state.textContent,/Could not load/);ok=true;
  // Late successful responses cannot repopulate stale results once the panel closes.
  resolveServer=true;const late=submit();panel.open=false;panel.handlers.toggle();resolveServer();await late;
  assert.equal(content.children.length,0);
})().catch(e=>{console.error(e);process.exitCode=1});
