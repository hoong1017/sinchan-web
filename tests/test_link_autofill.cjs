const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const staticDir = path.join(__dirname, '../public/static');
const emailValue = 'test+sample@example.test';
const passwordValue = 'Example&+%#123';
const fragment = new URLSearchParams({email: emailValue,password: passwordValue});
const origin = 'https://example.test';
let href = origin + '/help#' + fragment;
let destination = '';
const links = ['/get-code?type=verification','/get-code?type=signin','/telegram','https://other.test/get-code'].map(p=>({href:new URL(p,origin).href,handlers:{},addEventListener(e,fn){this.handlers[e]=fn;}}));
const window1 = {get location(){const u=new URL(href);u.assign=value=>{destination=value;};return u;},history:{replaceState(_s,_t,next){href=new URL(next,origin).href;}}};
vm.runInNewContext(fs.readFileSync(path.join(staticDir,'portal.js'),'utf8'),{window:window1,document:{getElementById(){return null;},querySelectorAll(){return links;}},URL,URLSearchParams});
assert.equal(href,origin+'/help');
assert.equal(links[2].handlers.click,undefined);assert.equal(links[3].handlers.click,undefined);
links[0].handlers.click({button:0,preventDefault(){}});
assert.equal(new URL(destination).pathname,'/get-code');
assert.equal(new URLSearchParams(new URL(destination).hash.slice(1)).get('password'),passwordValue);
class Element {
  constructor(){this.value='';this.dataset={};this.handlers={};this.classList={toggle(){}};}
  addEventListener(e,f){this.handlers[e]=f;}
  querySelector(s){return s.includes('api_type')?this.kind:null;}
  replaceChildren(){} setAttribute(){} removeAttribute(){} focus(){}
}
const items=Object.fromEntries(['code-form','email','password','submit-code','loading','form-response','clear-details','tutorial-link'].map(id=>[id,new Element()]));
items['code-form'].kind=new Element();items['code-form'].kind.value='verification';items['submit-code'].dataset.configured='true';
const tabs=['verification','signin','2'].map(type=>Object.assign(new Element(),{dataset:{codeType:type}}));
const store=new Map();let fetchCount=0;
let codeUrl=destination;
const win2={get location(){return new URL(codeUrl);},history:{replaceState(_s,_t,next){codeUrl=new URL(next,origin).href;},pushState(_s,_t,next){codeUrl=new URL(next,origin).href;}},addEventListener(){}};
vm.runInNewContext(fs.readFileSync(path.join(staticDir,'api_code_page.js'),'utf8'),{window:win2,document:{getElementById:id=>items[id]||null,querySelector:()=>null,querySelectorAll:()=>tabs},URL,URLSearchParams,sessionStorage:{getItem:k=>store.get(k),setItem:(k,v)=>store.set(k,v),removeItem:k=>store.delete(k)},fetch:()=>{fetchCount++;},setTimeout,clearTimeout,setInterval,clearInterval});
assert.equal(items.email.value,emailValue);assert.equal(items.password.value,passwordValue);
assert.equal(new URL(codeUrl).hash,'');assert.equal(fetchCount,0);
assert.equal(items['tutorial-link'].target,'_blank');
assert.ok(![...store.values()].includes(passwordValue));
tabs[1].handlers.click({button:0,preventDefault(){}});
assert.equal(items.password.value,passwordValue);assert.equal(items.email.value,emailValue);
tabs[2].handlers.click({button:0,preventDefault(){}});
assert.equal(items.password.value,passwordValue);
items['clear-details'].handlers.click();assert.equal(items.password.value,'');assert.equal(items.email.value,'');assert.equal(store.size,0);
console.log('PASS: dashboard handoff, URL decoding, fragment cleanup, same-origin only, no automatic request, tab preservation, clear, no password storage, tutorial new tab.');
