'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('archive-signals.html','utf8').split('<script>')[1].split('</script>')[0];
const node = () => ({
  handlers:{}, children:[],
  addEventListener(name, fn){this.handlers[name]=fn;},
  replaceChildren(...nodes){this.children=nodes;},
  set innerHTML(_){throw Error('unexpected HTML sink');}
});
const panel=node(), state=node(), list=node(), button=node();
const elements={'archive-signals-panel':panel,'archive-alert-state':state,'archive-alert-list':list,'archive-alert-refresh':button};
let calls=0, result;
vm.runInNewContext(source, {document:{getElementById:id=>elements[id],createElement:node},AbortSignal,fetch: async(url,opts)=>{
  calls++;assert.equal(url,'/api/archive-signals');assert.equal(opts.credentials,'same-origin');
  assert.equal(opts.headers['X-ShardLure-Request'],'1');assert.equal(opts.cache,'no-store');return result;
}});
(async()=>{
  await panel.handlers.toggle(); assert.equal(calls,0);
  panel.open=true;
  result={ok:true,status:200,json:async()=>({signals:[]})};await panel.handlers.toggle();assert.match(state.textContent,/No alerts/);
  result.json=async()=>({signals:[{firstHash:true,closedSftp:true,sizeBytes:7,sha256:'sample',archivedAt:'2026-12-18T09:00:00Z'}]});
  await button.handlers.click();assert.equal(list.children.length,1);assert.match(list.children[0].textContent,/SFTP handle closed · bytes archived \/ First archived hash/);
  result={ok:false,status:503};await button.handlers.click();assert.equal(list.children.length,0);assert.match(state.textContent,/Could not load/);
  result.status=403;await button.handlers.click();assert.equal(panel.hidden,true);
})().catch(e=>{console.error(e);process.exitCode=1});
