// Offline UI test: Sign-In result is withheld until five seconds from click.
// No real provider API or account credentials are used.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const script = fs.readFileSync(path.join(__dirname, '../public/static/api_code_page.js'), 'utf8');

class Elem {
  constructor(text = '') {
    this.value = '';
    this.hidden = true;
    this.disabled = false;
    this.dataset = {};
    this.handlers = {};
    this.children = [];
    this.childNodes = [];
    this.textContent = text;
    this.style = {};
    this.className = '';
    this.classList = { add() {}, remove() {}, toggle() {} };
  }
  addEventListener(name, fn) { this.handlers[name] = fn; }
  setAttribute() {}
  removeAttribute() {}
  replaceChildren(...nodes) { this.children = nodes; }
  querySelector(selector) {
    if (selector === 'input[name="api_type"]') return this.kind;
    if (selector === 'input[name="csrf_token"]') return this.csrf;
    return null;
  }
  reportValidity() { return true; }
  focus() {}
}

const ids = Object.fromEntries(
  ['code-form', 'email', 'password', 'submit-code', 'loading', 'loading-text',
   'loading-progress-bar', 'cancel-wait', 'form-response', 'clear-details']
    .map(id => [id, new Elem()])
);
ids['code-form'].kind = new Elem();
ids['code-form'].csrf = new Elem();
ids['code-form'].kind.value = 'signin';
ids['submit-code'].dataset.configured = 'true';
const tabs = ['signin', 'verification', '2'].map(kind => Object.assign(new Elem(), { dataset: { codeType: kind } }));
let now = 1000;
let nextTimer = 0;
const timers = new Map();
let fetchCount = 0;
let url = 'http://localhost/?type=signin';
const window = {
  get location() { const u = new URL(url); return { href: url, pathname: u.pathname, search: u.search }; },
  history: { pushState(_s, _t, next) { url = 'http://localhost' + next; } },
  addEventListener() {}
};
const reply = new Elem();
reply.childNodes = [new Elem('rendered-result')];
reply.querySelectorAll = selector => selector === '.result .code' ? [new Elem('1234')] : [];
class Parser {
  parseFromString() {
    return { querySelector: selector => {
      if (selector === '#form-response') return reply;
      if (selector === 'input[name="csrf_token"]') return { value: 'updated-token' };
      return null;
    }};
  }
}
const context = {
  document: {
    getElementById: id => ids[id] || null,
    querySelectorAll: selector => selector.includes('picker') ? tabs : [],
    querySelector: () => new Elem(),
    createElement: () => new Elem()
  },
  window,
  URL,
  Date: class extends Date { static now() { return now; } },
  AbortController,
  FormData: class { constructor(form) { assert.equal(form, ids['code-form']); } },
  DOMParser: Parser,
  sessionStorage: { setItem() {}, getItem() { return ''; }, removeItem() {} },
  navigator: { clipboard: { writeText: async () => {} } },
  setTimeout: (fn, ms) => { const id = ++nextTimer; timers.set(id, { fn, ms, interval: false }); return id; },
  clearTimeout: id => timers.delete(id),
  setInterval: (fn, ms) => { const id = ++nextTimer; timers.set(id, { fn, ms, interval: true }); return id; },
  clearInterval: id => timers.delete(id),
  fetch: async () => { fetchCount++; return { ok: true, text: async () => '<html>mock</html>' }; }
};
vm.runInNewContext(script, context);

(async () => {
  ids.email.value = 'test@example.invalid';
  ids.password.value = 'placeholder-only';
  const submitPromise = ids['code-form'].handlers.submit({ preventDefault() {} });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(fetchCount, 1, 'one browser request is sent');
  assert.equal(ids.loading.hidden, false, 'loading remains visible during the delay');
  assert.equal(ids['form-response'].children.length, 0, 'the Sign-In code is not shown immediately');
  const delay = Array.from(timers.values()).find(timer => timer.ms === 5000);
  assert.ok(delay, 'a five-second display delay is scheduled');
  now += 5000;
  delay.fn();
  await submitPromise;
  assert.equal(ids['form-response'].children.length, 1, 'the result appears after five seconds');
  assert.equal(fetchCount, 1, 'the display delay does not send another API request');
  assert.equal(ids.loading.hidden, true, 'loading is hidden after the result is displayed');
  console.log('PASS: Sign-In result waits five seconds; one request only; then displays');
})().catch(error => { console.error(error); process.exitCode = 1; });
