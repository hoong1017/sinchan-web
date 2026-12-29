// Offline verification of the presentation-only five-second wait.
// Uses a simulated provider response; never calls the production API.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const script = fs.readFileSync(path.join(__dirname, '../public/static/api_code_page.js'), 'utf8');

class Elem {
  constructor() { this.value = ''; this.hidden = true; this.disabled = false;
    this.dataset = {}; this.handlers = {}; this.attrs = {}; this.children = [];
    this.textContent = ''; this.classList = {toggle(){}}; }
  addEventListener(name, fn) {this.handlers[name] = fn;}
  setAttribute(name, v){this.attrs[name] = v;}
  removeAttribute(name){delete this.attrs[name];}
  replaceChildren(...nodes){this.children=nodes;}
  querySelector(selector){
    if(selector === 'input[name="api_type"]')return this.kind;
    if(selector === 'input[name="csrf_token"]')return this.csrf;
    return null;
  }
  reportValidity(){return true;}
  focus(){}
}
async function scenario(kind, responseCase){
  const items=Object.fromEntries(['code-form','email','password','submit-code','loading','form-response','clear-details'].map(k=>[k,new Elem()]));
  const tabs=['signin','verification','2'].map(k=>Object.assign(new Elem(),{dataset:{codeType:k}}));
  const heading=new Elem();
  items['code-form'].kind=new Elem();items['code-form'].csrf=new Elem();
  items['submit-code'].dataset.configured='true';
  let requested=0; const delays=[];
  let url='http://localhost/?type=signin';
  const window={get location(){const u=new URL(url);return {href:url,pathname:u.pathname,search:u.search};},
    history:{pushState(_state,_title,newUrl){url='http://localhost'+newUrl;}},addEventListener(){}};
  const doc={
    getElementById(k){return items[k]||null;},
    querySelectorAll(k){return k.includes('picker')?tabs:[];},
    querySelector(){return heading;},
    createElement(){return new Elem();}
  };
  class DOMParser {
    parseFromString(){return {querySelector(sel){
      if(sel==='#form-response'){
        const reply= new Elem();
        const note= new Elem();note.className='notice'; note.textContent='No code yet';
        const code=new Elem();code.textContent=responseCase==='six-digit'?'123456':'1234';
        reply.childNodes=[note];
        reply.querySelector=(s)=>s==='.notice' && responseCase==='pending'? note : null;
        reply.querySelectorAll=(s)=>s==='.result .code' && responseCase!=='pending'?[code]:[];
        return reply;
      }
      if(sel==='input[name="csrf_token"]')return {value:'updated'};
      return null;
    }}};
  }
  const store=new Map();
  const context={
    document:doc, window, URL, AbortController, DOMParser,
    FormData:class {constructor(form){assert.equal(form,items['code-form']);}},
    Date:{now:()=>1000},
    sessionStorage:{setItem(k,v){store.set(k,v);},getItem(k){return store.get(k);},removeItem(k){store.delete(k);}},
    navigator:{clipboard:{writeText:async()=>{}}},
    fetch:async()=>{requested++;return {ok:true,text:async()=>'<html>offline mock</html>'};},
    setTimeout:(callback,ms)=>{delays.push(ms);if(ms!==60000)queueMicrotask(callback);return ms;},
    clearTimeout:()=>{},setInterval:()=>1,clearInterval:()=>{}
  };
  vm.runInNewContext(script,context);
  items.email.value='owner@example.test'; items.password.value='local-placeholder';
  tabs[kind==='verification'?1:0].handlers.click({button:0,preventDefault(){}});
  await items['code-form'].handlers.submit({preventDefault(){}});
  return {requested,delays,children:items['form-response'].children,loading:items['loading'].hidden};
}
(async()=>{
  const pending=await scenario('verification','pending');
  assert.equal(pending.requested,1);
  assert.deepEqual(pending.delays,[60000,5000]);
  assert.equal(pending.children.length,1);
  const ready=await scenario('verification','six-digit');
  assert.equal(ready.requested,1);
  assert.deepEqual(ready.delays,[60000]);
  const invalid=await scenario('verification','four-digit');
  assert.equal(invalid.requested,1);
  assert.deepEqual(invalid.delays,[60000,5000]);
  assert.equal(invalid.children[0].className,'notice');
  const signin=await scenario('signin','pending');
  assert.equal(signin.requested,1);
  assert.deepEqual(signin.delays,[60000]);
  console.log('PASS: browser sends one POST per click; server-side Verification retry is tested separately');
})().catch(err=>{console.error(err);process.exitCode=1;});
