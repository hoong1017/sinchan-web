// Offline-only cancellation and timeout checks; provider API is never contacted.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const script = fs.readFileSync(path.join(__dirname, '../public/static/api_code_page.js'), 'utf8');
class Elem {
  constructor() { this.value = ''; this.hidden = true; this.disabled = false; this.dataset = {}; this.handlers = {}; this.children = []; this.textContent = ''; this.classList={toggle(){}}; }
  addEventListener(ev,cb){this.handlers[ev]=cb;}
  setAttribute(){} removeAttribute(){}
  replaceChildren(...nodes){this.children=nodes;}
  querySelector(sel){if(sel==='input[name="api_type"]')return this.kind;if(sel==='input[name="csrf_token"]')return this.csrf;return null;}
  reportValidity(){return true;} focus(){}
}
let ids=0; const timers=new Map(); let reqCount=0; let aborted=0;
const elements=Object.fromEntries(['code-form','email','password','submit-code','loading','loading-text','cancel-wait','form-response','clear-details'].map(id=>[id,new Elem()]));
const tabs=['signin','verification','2'].map(k=>Object.assign(new Elem(),{dataset:{codeType:k}}));
elements['code-form'].kind=new Elem();elements['code-form'].csrf=new Elem();
elements['submit-code'].dataset.configured='true';
let url='http://localhost/?type=signin';
const context={
  document: {
    getElementById:id=>elements[id]||null, querySelectorAll:s=>s.includes('picker')?tabs:[], querySelector:()=>new Elem(), createElement:()=>new Elem()
  },
  window:{get location(){const u=new URL(url);return {href:url,pathname:u.pathname,search:u.search};},
    history:{pushState(_s,_t,v){url='http://localhost'+v;}},addEventListener(){}},
  URL,AbortController,
  FormData:class{constructor(f){assert.equal(f,elements['code-form']);}},
  sessionStorage:{setItem(){},getItem(){return null;},removeItem(){}},
  navigator:{clipboard:{writeText:async()=>{}}},
  setTimeout:(cb,ms)=>{const id=++ids;timers.set(id,{cb,ms});return id;},
  clearTimeout:id=>timers.delete(id),
  setInterval:(cb,ms)=>{const id=++ids;timers.set(id,{cb,ms});return id;},
  clearInterval:id=>timers.delete(id),
  fetch:(_url,{signal})=>{reqCount++;return new Promise((_resolve,reject)=>{
    signal.addEventListener('abort',()=>{aborted++;const e=new Error('Aborted');e.name='AbortError';reject(e);});
  });}
};
vm.runInNewContext(script,context);
const submit=()=>elements['code-form'].handlers.submit({preventDefault(){}});
(async()=>{
  elements.email.value='test@example.test'; elements.password.value='not-real-password';
  const p1=submit();
  assert.equal(elements.loading.hidden,false);
  assert.equal(elements['submit-code'].disabled,true);
  assert.equal(reqCount,1);
  elements['cancel-wait'].handlers.click();
  await p1;
  assert.equal(aborted,1);
  assert.equal(elements.loading.hidden,true);
  assert.equal(elements.email.value,'test@example.test');
  assert.equal(elements.password.value,'not-real-password');
  assert.equal(elements['form-response'].children[0].className,'notice');
  assert.equal(timers.size,0);
  const p2=submit();
  assert.equal(reqCount,2);
  const timeoutEntry=Array.from(timers.values()).find(t=>t.ms===60000);
  assert.ok(timeoutEntry, 'one 60-second timeout should be scheduled');
  timeoutEntry.cb();
  await p2;
  assert.equal(aborted,2);
  assert.match(elements['form-response'].children[0].textContent,/60 seconds/);
  assert.equal(elements.loading.hidden,true);
  assert.equal(elements.password.value,'not-real-password');
  assert.equal(timers.size,0);
  const p3=submit();
  tabs[1].handlers.click({button:0,preventDefault(){}});
  await p3;
  assert.equal(reqCount,3);
  assert.equal(aborted,3);
  assert.equal(elements.password.value,'not-real-password');
  assert.equal(elements['form-response'].children.length,0);
  console.log('PASS: cancel, 60s timeout, tab switch, no stale display, password remains, one request per click');
})().catch(e=>{console.error(e);process.exitCode=1;});
