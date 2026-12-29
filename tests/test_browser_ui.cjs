// Minimal offline DOM smoke test. No network and no real credentials.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const script = fs.readFileSync(require('node:path').join(__dirname,'../public/static/api_code_page.js'),'utf8');

class Element {
  constructor() {
    this.value=''; this.hidden=true; this.disabled=false; this.dataset={};
    this.handlers={}; this.attrs={}; this.children=[]; this.textContent='';
    this.classList={toggle() {}};
  }
  addEventListener(event,callback) { this.handlers[event]=callback; }
  setAttribute(k,v) { this.attrs[k]=v; }
  removeAttribute(k) { delete this.attrs[k]; }
  replaceChildren(...children) { this.children=children; }
  querySelector(selector) {
    if(selector==='input[name="api_type"]')return this.kind;
    if(selector==='input[name="csrf_token"]')return this.csrf;
    return null;
  }
  reportValidity(){return true;}
  focus() { }
}
const items=Object.fromEntries(['code-form','email','password','submit-code','loading','form-response','clear-details'].map(k=>[k,new Element()]));
const tabs=['signin','verification','2'].map(kind=>Object.assign(new Element(),{dataset:{codeType:kind}}));
const heading=new Element();
items['code-form'].kind=new Element();items['code-form'].csrf=new Element();
items['submit-code'].dataset.configured='true';
const store=new Map();
let url='http://localhost/?type=signin';
let fetchCount=0;
const window={
  get location(){ const u=new URL(url); return {href:url,pathname:u.pathname,search:u.search}; },
  history:{pushState(_state,_title,newUrl){url='http://localhost'+newUrl;}},
  addEventListener(){ }
};
const doc={
  getElementById(id){return items[id]||null;},
  querySelectorAll(selector){return selector.includes('picker')?tabs:[];},
  querySelector(){return heading;},
  createElement(){return new Element();}
};
class Parser {
  parseFromString(){return {querySelector(sel){
    if(sel==='#form-response')return Object.assign(new Element(),{childNodes:[new Element()]});
    if(sel==='input[name="csrf_token"]')return {value:'new-token'};
    return null;
  }}}
}
const context={document:doc,window,sessionStorage:{setItem(k,v){store.set(k,v);},getItem(k){return store.get(k);},removeItem(k){store.delete(k);}},
  URL,AbortController,FormData:class {constructor(form){assert.equal(form,items['code-form']);}},
  DOMParser:Parser,navigator:{clipboard:{writeText:async()=>{}}},setTimeout,clearTimeout,setInterval,clearInterval,
  fetch:async()=>{fetchCount++;return {ok:true,text:async()=>'<html>mock reply</html>'};}
};
vm.runInNewContext(script,context);
(async()=>{
  items.email.value='user@example.test';
  items.password.value='example-password';
  items.email.handlers.input();
  tabs[1].handlers.click({button:0,preventDefault(){}});
  assert.equal(items['code-form'].kind.value,'verification');
  assert.equal(items.password.value,'example-password');
  assert.equal(items.email.value,'user@example.test');
  assert.equal(fetchCount,0);
  await items['code-form'].handlers.submit({preventDefault(){}});
  assert.equal(fetchCount,1, 'only one backend request per click');
  assert.equal(items.password.value,'example-password', 'input remains in current DOM');
  assert.equal(items['code-form'].csrf.value,'new-token');
  assert.equal(items['form-response'].children.length,1);
  tabs[2].handlers.click({button:0,preventDefault(){}});
  assert.equal(items.password.value,'example-password');
  items['clear-details'].handlers.click();
  assert.equal(items.password.value,'');
  assert.equal(items.email.value,'');
  assert.equal(store.size,0);
  console.log('PASS: tab switch, single submit, in-memory password, clear, one request');
})().catch(e=>{console.error(e);process.exitCode=1;});
