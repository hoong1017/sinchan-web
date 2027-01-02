'use strict';

// All behavior lives in an external file because the existing site forbids
// inline scripts through Content-Security-Policy (script-src 'self').
(() => {
  const $ = id => document.getElementById(id);
  const tabButtons = [...document.querySelectorAll('[data-admin-tab]')];
  let currentTab = 'accounts';
  function activateTab(tab, updateUrl = true) {
    if (!['accounts', 'aliases', 'create', 'mail'].includes(tab)) tab = 'accounts';
    currentTab = tab;
    for (const button of tabButtons) {
      const active = button.dataset.adminTab === tab;
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-selected', String(active));
    }
    for (const panel of document.querySelectorAll('[data-admin-panel]')) {
      panel.hidden = panel.dataset.adminPanel !== tab;
    }
    if (updateUrl) {
      const url = new URL(location.href);
      url.searchParams.set('tab', tab);
      window.history.replaceState({}, '', url.pathname + url.search + url.hash);
    }
  }
  for (const button of tabButtons) {
    button.addEventListener('click', () => activateTab(button.dataset.adminTab));
  }
  const passwordStatusLabel = status => status === 'reset_required'
    ? 'Reset to display' : 'Not set';
  let passwordsHidden = false;
  function updatePasswordVisibility() {
    document.documentElement.classList.toggle('conceal-admin-passwords', passwordsHidden);
    const toggle = $('toggle-password-visibility');
    if (toggle) toggle.textContent = passwordsHidden ? 'Show passwords' : 'Hide passwords';
  }
  if ($('toggle-password-visibility')) $('toggle-password-visibility').addEventListener('click', () => {
    passwordsHidden = !passwordsHidden;
    updatePasswordVisibility();
  });
  const browser = $('alias-browser');
  const results = $('alias-results');
  const accountButtons = [...document.querySelectorAll('[data-open-account]')];
  const accounts = new Map(accountButtons.map(b => [b.dataset.openAccount, b.dataset.accountEmail]));
  const state = { open: false, view: '', page: 0, sort: 'newest', q: '', total: 0, items: [] };
  // Main-Gmail deletion is deliberately a separate, explicit confirmation.
  const deleteGmailDialog = $('delete-gmail-dialog');
  if (deleteGmailDialog) {
    document.addEventListener('click', event => {
      const button = event.target.closest('[data-delete-gmail]');
      if (!button) return;
      $('delete-gmail-account-id').value = button.dataset.accountId;
      $('delete-gmail-address').textContent = button.dataset.accountEmail;
      $('delete-gmail-confirm-email').value = '';
      $('delete-gmail-error').hidden = true;
      deleteGmailDialog.showModal();
    });
    $('close-delete-gmail-dialog').addEventListener('click', () => deleteGmailDialog.close());
    $('delete-gmail-form').addEventListener('submit', event => {
      const expected = $('delete-gmail-address').textContent.trim().toLowerCase();
      const entered = $('delete-gmail-confirm-email').value.trim().toLowerCase();
      if (expected !== entered) {
        event.preventDefault();
        $('delete-gmail-error').hidden = false;
        $('delete-gmail-confirm-email').focus();
      }
    });
  }
  const passwordDialog = $('edit-netflix-dialog');
  document.addEventListener('click', event => {
    const button = event.target.closest('[data-edit-netflix]');
    if (!button || !passwordDialog) return;
    const address = button.dataset.recipient || '';
    const accountId = button.dataset.accountId || '';
    if (!address || !accountId) return;
    $('edit-netflix-account-id').value = accountId;
    $('edit-netflix-recipient').value = address;
    $('edit-netflix-address').textContent = address;
    // Re-use existing admin-visible password when available; old V6 hashes
    // cannot be reversed and require re-entering the password once.
    const row = state.items.find(a => a.account_id === accountId && a.alias_email === address);
    const mainText = document.querySelector(`[data-main-netflix-password="${accountId}"]`)?.textContent?.trim();
    const saved = row?.netflix_password || (row ? '' : (mainText && !['Not set', 'Not viewable — reset password'].includes(mainText) ? mainText : ''));
    $('edit-netflix-password').value = saved || document.querySelector('#generate-alias-form input[name="netflix_password"]').defaultValue;
    passwordDialog.showModal();
  });
  const batchPasswordForm = $('batch-netflix-form');
  if (batchPasswordForm) batchPasswordForm.addEventListener('submit', event => {
    const overwrite = batchPasswordForm.querySelector('input[name="overwrite_existing"]')?.checked;
    if (overwrite && !window.confirm('Replace every saved Netflix password for this Gmail\'s aliases?')) {
      event.preventDefault();
    }
  });
  const cancelPassword = $('close-netflix-dialog');
  if (cancelPassword) cancelPassword.addEventListener('click', () => passwordDialog.close());
  const PAGE_SIZE = 50;
  let requestVersion = 0;
  let filterTimer = null;

  function statusLine(text) {
    $('alias-result-count').textContent = text;
  }
  function cell(text, className) {
    const td = document.createElement('td');
    if (className) td.className = className;
    td.textContent = text == null ? '—' : text;
    return td;
  }
  function setEmpty(text) {
    results.replaceChildren();
    const tr = document.createElement('tr');
    const td = cell(text, 'muted');
    td.colSpan = 6;
    tr.append(td);
    results.append(tr);
  }
  function clearSelection() {
    $('selected-count').textContent = '0';
    $('delete-selected').disabled = true;
    $('select-all-aliases').checked = false;
    $('select-all-aliases').indeterminate = false;
    $('select-all-aliases').disabled = state.items.length === 0;
    $('alias-selected-inputs').replaceChildren();
  }
  function checkedRows() {
    return [...results.querySelectorAll('input.alias-checkbox:checked')];
  }
  function updateSelection() {
    const checked = checkedRows().length;
    const total = results.querySelectorAll('input.alias-checkbox').length;
    $('selected-count').textContent = String(checked);
    $('delete-selected').disabled = checked === 0;
    const master = $('select-all-aliases');
    master.disabled = !total;
    master.checked = total > 0 && checked === total;
    master.indeterminate = checked > 0 && checked < total;
  }
  function makeHidden(form, name, value) {
    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = name;
    input.value = value;
    form.append(input);
  }
  function renderRows() {
    results.replaceChildren();
    if (!state.items.length) {
      setEmpty('No aliases match this selection.');
      clearSelection();
      return;
    }
    const csrf = document.querySelector('#alias-bulk-form input[name="csrf_token"]').value;
    for (const a of state.items) {
      const tr = document.createElement('tr');
      const choose = cell('', 'check-cell');
      const checkbox = document.createElement('input');
      checkbox.type = 'checkbox';
      checkbox.className = 'alias-checkbox';
      checkbox.value = a.id;
      checkbox.setAttribute('aria-label', 'Select ' + a.alias_email);
      checkbox.addEventListener('change', updateSelection);
      choose.append(checkbox);
      tr.append(choose, cell(a.alias_email), cell(accounts.get(a.account_id) || '—'), cell(a.label || '—'));
      const passwordCell = cell(a.password_status === 'stored' ? a.netflix_password : passwordStatusLabel(a.password_status), 'alias-password-cell');
      if (a.password_status === 'stored') passwordCell.classList.add('js-password');
      tr.append(passwordCell);
      const actions = cell('');
      const buttons = document.createElement('div');
      buttons.className = 'row-actions';
      const copy = document.createElement('button');
      copy.type = 'button';
      copy.className = 'small ghost';
      copy.textContent = 'Copy';
      copy.setAttribute('aria-label', 'Copy ' + a.alias_email);
      copy.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(a.alias_email);
          copy.textContent = 'Copied';
          setTimeout(() => { copy.textContent = 'Copy'; }, 1500);
        } catch (_) {
          window.prompt('Copy alias address:', a.alias_email);
        }
      });
      const del = document.createElement('form');
      del.method = 'post';
      del.action = '/admin/gmail/aliases/delete';
      makeHidden(del, 'csrf_token', csrf);
      makeHidden(del, 'alias_ids', a.id);
      makeHidden(del, 'return_view', state.view);
      const delButton = document.createElement('button');
      delButton.type = 'submit';
      delButton.className = 'small ghost danger';
      delButton.textContent = 'Delete';
      del.append(delButton);
      del.addEventListener('submit', event => {
        if (!window.confirm(`Remove ${a.alias_email} from the manager?\n\nGmail will still receive mail sent to this address.`)) {
          event.preventDefault();
        }
      });
      const editPassword = document.createElement('button');
      editPassword.type = 'button';
      editPassword.className = 'small ghost';
      editPassword.textContent = 'Set Password';
      editPassword.dataset.editNetflix = '';
      editPassword.dataset.accountId = a.account_id;
      editPassword.dataset.recipient = a.alias_email;
      buttons.append(copy, editPassword, del);
      actions.append(buttons);
      tr.append(actions);
      results.append(tr);
    }
    clearSelection();
  }

  function apiUrl({ view = state.view, offset = 0, limit = PAGE_SIZE, q = state.q, sort = state.sort } = {}) {
    const qs = new URLSearchParams({ limit: String(limit), offset: String(offset), sort });
    if (view && view !== 'all') qs.set('account_id', view);
    if (q) qs.set('q', q);
    return '/admin/gmail/aliases/list?' + qs;
  }
  async function getPage(options) {
    const res = await fetch(apiUrl(options), { credentials: 'same-origin', cache: 'no-store' });
    let data;
    try { data = await res.json(); } catch (_) { throw new Error('Unable to read alias response'); }
    if (!res.ok) throw new Error(data.error || `Unable to load aliases (${res.status})`);
    return data;
  }
  async function loadAliases() {
    if (!state.open) return;
    const version = ++requestVersion;
    statusLine('Loading aliases…');
    setEmpty('Loading…');
    $('select-all-aliases').disabled = true;
    $('alias-page-prev').disabled = true;
    $('alias-page-next').disabled = true;
    clearSelection();
    try {
      const data = await getPage({ offset: state.page * PAGE_SIZE });
      if (version !== requestVersion || !state.open) return;
      state.total = data.total;
      // After another user deletes an entire final page, move to the last one.
      if (!data.aliases.length && data.total && state.page > 0) {
        state.page = Math.max(0, Math.ceil(data.total / PAGE_SIZE) - 1);
        await loadAliases();
        return;
      }
      state.items = data.aliases;
      renderRows();
      const first = data.total ? state.page * PAGE_SIZE + 1 : 0;
      const last = Math.min((state.page * PAGE_SIZE) + state.items.length, data.total);
      statusLine(`${data.total.toLocaleString()} matching aliases`);
      $('alias-page-details').textContent = `Showing ${first.toLocaleString()}–${last.toLocaleString()} of ${data.total.toLocaleString()}`;
      $('alias-page-prev').disabled = state.page === 0;
      $('alias-page-next').disabled = (state.page + 1) * PAGE_SIZE >= data.total;
      if (!state.q && state.view === 'all') $('total-alias-count').textContent = data.total.toLocaleString();
      if (!state.q && state.view !== 'all') {
        const count = document.querySelector(`[data-alias-count-for="${state.view}"]`);
        if (count) count.textContent = `${data.total.toLocaleString()} aliases`;
      }
    } catch (err) {
      if (version !== requestVersion || !state.open) return;
      state.items = [];
      setEmpty(err.message || 'Unable to load aliases');
      clearSelection();
      statusLine('Unable to load aliases');
      $('alias-page-details').textContent = '—';
    }
  }
  function syncUrl() {
    const url = new URL(window.location.href);
    if (state.open) url.searchParams.set('view', state.view);
    else url.searchParams.delete('view');
    // Preserve existing ?connected, ?generated, and ?deleted notices.
    window.history.replaceState({}, '', url.pathname + url.search + url.hash);
  }
  function decorateAccounts() {
    for (const b of accountButtons) {
      const active = state.open && state.view === b.dataset.openAccount;
      b.closest('.account-row').classList.toggle('active', active);
      b.setAttribute('aria-expanded', active ? 'true' : 'false');
      b.setAttribute('aria-controls', 'alias-browser');
    }
  }
  let recentRequestVersion = 0;
  let recentRows = [];
  function currentRecentRows() {
    const cutoff = Date.now() - (30 * 60 * 1000);
    return recentRows.filter(row => Number.isFinite(Date.parse(row.created_at)) &&
       Date.parse(row.created_at) > cutoff);
  }
  function renderRecentAliases() {
    const box = $('recent-alias-results');
    if (!box) return;
    box.replaceChildren();
    recentRows = currentRecentRows();
    const copyAll = $('recent-copy-all');
    copyAll.disabled = recentRows.length === 0;
    const count = recentRows.length;
    $('recent-alias-summary').textContent = count
      ? `${count} alias${count === 1 ? '' : 'es'} created in the last 30 minutes` + (recentRows.length >= 100 ? ' (showing up to 100)' : '')
      : 'No aliases created in the last 30 minutes.';
    for (const record of recentRows) {
      const row = mailEl('div', null, 'recent-alias-row');
      const info = mailEl('div', null, 'recent-alias-text');
      const name = mailEl('strong', record.alias_email, 'recent-alias-address');
      const time = mailEl('small', `Created ${new Date(record.created_at).toLocaleTimeString()} · ${accounts.get(record.account_id) || ''}`, 'muted');
      info.append(name, time);
      const copy = mailEl('button', 'Copy', 'small ghost');
      copy.type = 'button';
      copy.addEventListener('click', () => copyWithFallback(record.alias_email, copy, 'Copy'));
      row.append(info, copy);
      box.append(row);
    }
  }
  async function loadRecentAliases() {
    const req = ++recentRequestVersion;
    if (!state.open) return;
    const qs = new URLSearchParams();
    if (state.view !== 'all') qs.set('account_id', state.view);
    $('recent-alias-summary').textContent = 'Loading recent aliases…';
    try {
      const response = await fetch('/admin/gmail/aliases/recent?' + qs, {
        credentials: 'same-origin', cache: 'no-store'
      });
      const data = await response.json();
      if (req !== recentRequestVersion || !state.open) return;
      if (!response.ok) throw new Error(data.error || 'Unable to load recent aliases');
      recentRows = data.aliases || [];
      renderRecentAliases();
      if (data.truncated) $('recent-alias-summary').textContent += ' · Showing newest 100.';
    } catch (err) {
      if (req === recentRequestVersion && state.open) {
        $('recent-alias-results').replaceChildren();
        $('recent-alias-summary').textContent = err.message || 'Could not load recent aliases.';
      }
    }
  }
  if ($('recent-refresh')) $('recent-refresh').addEventListener('click', () => void loadRecentAliases());
  if ($('recent-copy-all')) $('recent-copy-all').addEventListener('click', () => {
    const addresses = currentRecentRows().map(row => row.alias_email);
    if (addresses.length) void copyWithFallback(addresses.join('\n'), $('recent-copy-all'), 'Copy all recent');
  });
  // Expired entries disappear even while the admin stays on this page.
  window.setInterval(() => { if (state.open) void loadRecentAliases(); }, 60 * 1000);

  function hideAliases() {
    requestVersion += 1;
    state.open = false;
    state.view = '';
    state.items = [];
    browser.hidden = true;
    $('toggle-all-aliases').textContent = 'Show All Aliases';
    $('toggle-all-aliases').setAttribute('aria-expanded', 'false');
    $('alias-panel-title').textContent = 'All Aliases';
    $('alias-panel-description').textContent = 'All Gmail aliases in one place. Hidden by default.';
    clearSelection();
    decorateAccounts();
    recentRequestVersion++;
    if ($('recent-alias-results')) $('recent-alias-results').replaceChildren();
    syncUrl();
  }
  function showAliases(view, scroll = true) {
    if (view !== 'all' && !accounts.has(view)) return;
    state.open = true;
    state.view = view;
    state.page = 0;
    state.q = '';
    state.sort = 'newest';
    state.items = [];
    $('alias-filter').value = '';
    $('alias-sort').value = 'newest';
    $('alias-return-view').value = view;
    browser.hidden = false;
    const all = view === 'all';
    $('alias-panel-title').textContent = all ? 'All Aliases' : 'Aliases · ' + accounts.get(view);
    $('alias-panel-description').textContent = all
      ? 'Aliases from every connected Gmail. Search and sort across accounts.'
      : 'Only aliases from this parent Gmail are shown.';
    $('toggle-all-aliases').textContent = all ? 'Hide All Aliases' : 'Show All Aliases';
    $('toggle-all-aliases').setAttribute('aria-expanded', all ? 'true' : 'false');
    decorateAccounts();
    if (!all) {
      const generate = $('generate-account-id');
      if (generate) generate.value = view;
      if (recipientInput && !recipientInput.value.trim()) recipientInput.value = accounts.get(view) || '';
      const manual = $('manual-account-id');
      if (manual) manual.value = view;
      const batch = $('batch-netflix-account-id');
      if (batch) batch.value = view;
    }
    const quickAccount = $('quick-generate-account');
    if (quickAccount) quickAccount.value = all ? '' : view;
    syncUrl();
    activateTab('aliases');
    loadAliases();
    void loadRecentAliases();
    if (scroll) $('alias-panel').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  for (const b of accountButtons) {
    b.addEventListener('click', () => showAliases(b.dataset.openAccount));
  }
  const quickForm = $('quick-generate-form');
  if (quickForm) quickForm.addEventListener('submit', event => {
    if (!$('quick-generate-account').value) {
      event.preventDefault();
      window.alert('Choose a main Gmail before generating an alias.');
    }
  });
  $('toggle-all-aliases').addEventListener('click', () => {
    if (state.open && state.view === 'all') hideAliases();
    else showAliases('all');
  });
  $('close-alias-browser').addEventListener('click', hideAliases);
  $('alias-sort').addEventListener('change', event => {
    state.sort = event.target.value;
    state.page = 0;
    loadAliases();
  });
  $('alias-filter').addEventListener('input', event => {
    clearTimeout(filterTimer);
    filterTimer = setTimeout(() => {
      state.q = event.target.value.trim();
      state.page = 0;
      loadAliases();
    }, 300);
  });
  $('alias-page-prev').addEventListener('click', () => {
    if (state.page > 0) { state.page--; loadAliases(); }
  });
  $('alias-page-next').addEventListener('click', () => {
    if ((state.page + 1) * PAGE_SIZE < state.total) { state.page++; loadAliases(); }
  });
  $('select-all-aliases').addEventListener('change', event => {
    for (const c of results.querySelectorAll('input.alias-checkbox')) c.checked = event.target.checked;
    updateSelection();
  });
  $('alias-bulk-form').addEventListener('submit', event => {
    const selected = checkedRows();
    const question = `Delete ${selected.length} aliases on this page?\n\nGmail will continue receiving messages to their +addresses.`;
    if (!selected.length || !window.confirm(question)) {
      event.preventDefault();
      return;
    }
    const container = $('alias-selected-inputs');
    container.replaceChildren();
    for (const checkbox of selected) makeHidden(container, 'alias_ids', checkbox.value);
    $('alias-return-view').value = state.view;
  });
  const csvValue = text => {
    let value = String(text == null ? '' : text);
    if (/^[=+\-@\t\r]/.test(value)) value = "'" + value;
    return '"' + value.replaceAll('"', '""') + '"';
  };
  $('export-alias').addEventListener('click', async () => {
    if (!state.open) return;
    const btn = $('export-alias');
    const previous = btn.textContent;
    const view = state.view, q = state.q, sort = state.sort;
    btn.disabled = true;
    btn.textContent = 'Exporting…';
    try {
      const data = await getPage({ view, q, sort, offset: 0, limit: 100 });
      if (data.total > 20000) throw new Error('More than 20,000 matches: narrow your search before exporting');
      const items = [...data.aliases];
      for (let offset = 100; offset < data.total; offset += 100) {
        const page = await getPage({ view, q, sort, offset, limit: 100 });
        items.push(...page.aliases);
      }
      const lines = [['Alias address', 'Parent Gmail', 'Label', 'Created at']];
      for (const a of items) lines.push([a.alias_email, accounts.get(a.account_id) || '', a.label || '', a.created_at || '']);
      const contents = '\ufeff' + lines.map(row => row.map(csvValue).join(',')).join('\r\n');
      const url = URL.createObjectURL(new Blob([contents], { type: 'text/csv;charset=utf-8' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = 'gmail-aliases-' + (view === 'all' ? 'all' : 'account') + '.csv';
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      window.alert(err.message || 'CSV export failed');
    } finally {
      btn.disabled = false;
      btn.textContent = previous;
    }
  });

  // Direct recipient lookup: type a complete Gmail or registered +alias.
  // Parent Gmail is resolved by the authorized backend; no dropdown needed.
  const recipientInput = $('mail-recipient-input');
  if (recipientInput) recipientInput.addEventListener('input', () => {
    recipientInput.setCustomValidity('');
  });
  const searchForm = $('gmail-search');
  const searchResults = $('search-result');
  const kindFilter = $('mail-kind-filter');
  const reader = $('mail-reader');
  const readerBody = $('mail-reader-body');
  const kindLabels = {
    signin: 'Sign-in · 4 digits',
    verification: 'Verification · 6 digits',
    household: 'Household · Get Code',
    other: 'Other email'
  };
  let foundMail = [];
  let activeMessage = null;
  let searchVersion = 0;
  let messageVersion = 0;
  let previewVersion = 0;
  let previewController = null;
  let lastSearchAccountId = '';
  const messageCache = new Map(); // In-memory only; cleared for every search.

  function mailEl(tag, text, className) {
    const el = document.createElement(tag);
    if (text != null) el.textContent = text;
    if (className) el.className = className;
    return el;
  }

  function validCode(data, kind) {
    const len = kind === 'verification' ? 6 : kind === 'signin' ? 4 : 0;
    return len > 0 && typeof data?.code === 'string' &&
      new RegExp('^\\d{' + len + '}$').test(data.code);
  }

  async function getOriginalMessage(message, accountId, signal) {
    if (messageCache.has(message.id)) return messageCache.get(message.id);
    const qs = new URLSearchParams({ account_id: accountId, message_id: message.id });
    const response = await fetch('/admin/gmail/message?' + qs, {
      credentials: 'same-origin', cache: 'no-store', signal
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Unable to read email (${response.status})`);
    messageCache.set(message.id, data);
    return data;
  }

  // Resolve an official Netflix link only on an administrator's search/click.
  // Never submit a URL from the browser: the server re-reads the Gmail message,
  // validates the Netflix host/redirects and checks the signed admin session.
  async function getHouseholdCode(message, accountId, signal) {
    const token = document.querySelector('#alias-bulk-form input[name="csrf_token"]')?.value || '';
    const body = new URLSearchParams({csrf_token:token, account_id:accountId, message_id:message.id});
    const response = await fetch('/admin/gmail/household-code', {
      method:'POST', credentials:'same-origin', cache:'no-store',
      headers:{'Content-Type':'application/x-www-form-urlencoded'}, body, signal
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.reason || `Code lookup failed (${response.status})`);
    return data;
  }

  // Search loads the real MIME body for each matching message (3 in parallel).
  // In Household mode, resolve ONLY the most recent Household message's official
  // code page automatically. Older messages can be resolved with their own button.
  function renderMailResults() {
    const generation = ++previewVersion;
    if (previewController) previewController.abort();
    previewController = new AbortController();
    const signal = previewController.signal;
    searchResults.replaceChildren();
    const wanted = kindFilter.value;
    const items = wanted === 'all' ? foundMail : foundMail.filter(m => m.kind === wanted);
    searchResults.append(mailEl('p', `${items.length} matching emails (of ${foundMail.length} retrieved)`));
    if (!items.length) {
      searchResults.append(mailEl('p', 'No matching messages in this search. Try a different alias or message type.', 'muted'));
      return;
    }

    const latestPanel = mailEl('div', null, 'mail-latest-result');
    const latestLabel = mailEl('div', null, 'mail-latest-caption');
    const latestContent = mailEl('div', 'Reading latest email…', 'mail-latest-value');
    const latestDetail = mailEl('div', 'One search will display codes automatically below.', 'muted');
    latestPanel.append(latestLabel, latestContent, latestDetail);
    latestLabel.textContent = wanted === 'all' ? 'NEWEST EMAIL (ALL TYPES)' : 'NEWEST MATCHING EMAIL';
    searchResults.append(latestPanel);

    let processed = 0;
    latestContent.textContent = items[0].subject || '(no subject)';
    latestDetail.textContent = `${items[0].date || 'Unknown time'} · ${kindLabels[items[0].kind] || kindLabels.other} · Newest by Gmail received time.`;
    const jobs = [];

    for (let index = 0; index < items.length; index++) {
      const message = items[index];
      const item = mailEl('div', null, 'item mail-result');
      item.append(mailEl('span', kindLabels[message.kind] || kindLabels.other, 'mail-kind'));
      item.append(mailEl('b', message.subject || '(no subject)'));
      item.append(mailEl('div', message.from || '—', 'mail-result-sender'));
      item.append(mailEl('div', message.date || '—', 'muted'));
      const preview = mailEl('div', null, 'mail-inline-preview');
      if (message.kind === 'verification' || message.kind === 'signin') {
        preview.textContent = 'Reading code…';
        jobs.push({ message, preview, index });
      } else if (message.kind === 'household') {
        preview.textContent = 'Finding Get Code link…';
        jobs.push({ message, preview, index });
      }
      if (preview.textContent) item.append(preview);
      const open = mailEl('button', 'View full email & links', 'small ghost');
      open.type = 'button';
      open.addEventListener('click', () => viewMail(message));
      item.append(open);
      searchResults.append(item);
    }

    if (!jobs.length) {
      // If newest email is not a code email, display its subject instead.
      // Do not silently promote an older verification code.
      return;
    }

    let next = 0;
    async function worker() {
      while (next < jobs.length && generation === previewVersion) {
        const { message, preview, index } = jobs[next++];
        try {
          const data = await getOriginalMessage(message, lastSearchAccountId, signal);
          if (generation !== previewVersion) return;
          preview.replaceChildren();
          if (validCode(data, message.kind)) {
            const row = mailEl('div', null, 'mail-inline-code-row');
            const code = mailEl('strong', data.code, 'mail-inline-code');
            const copy = mailEl('button', 'Copy code', 'small ghost');
            copy.type = 'button';
            copy.addEventListener('click', () => copyWithFallback(data.code, copy, 'Copy code'));
            row.append(code, copy);
            preview.append(row);
            if (index === 0) {
              latestContent.replaceChildren();
              const latestCode = mailEl('strong', data.code, 'mail-latest-code');
              const latestCopy = mailEl('button', 'Copy code', 'small ghost');
              latestCopy.type = 'button';
              latestCopy.addEventListener('click', () => copyWithFallback(data.code, latestCopy, 'Copy code'));
              latestContent.append(latestCode, latestCopy);
              latestDetail.textContent = `${message.subject || 'Email'} · ${message.date || 'Check email date'} · Codes may expire.`;
              latestLabel.textContent = wanted === 'all' ? 'NEWEST EMAIL · CODE' : 'NEWEST MATCHING EMAIL · CODE';
            }
          } else if (message.kind === 'household') {
            if (data.household_action?.url && /^https?:\/\//i.test(data.household_action.url)) {
              const codeContainer = mailEl('div', null, 'mail-inline-code-row');
              const actionButton = mailEl('button', 'Get 4-digit code', 'small primary');
              actionButton.type = 'button';
              const link = mailEl('a', 'Open original Get Code link', 'small ghost btnlink');
              link.href = data.household_action.url;
              link.target = '_blank';
              link.rel = 'noopener noreferrer';
              const status = mailEl('small', '', 'muted');
              preview.append(codeContainer, actionButton, link, status);
              if (index === 0) {
                latestContent.replaceChildren();
                latestContent.append(link.cloneNode(true));
                latestDetail.textContent = 'You can also retrieve the 4-digit code here if Netflix returns a readable page.';
                latestLabel.textContent = 'NEWEST EMAIL · HOUSEHOLD';
              }
              let busy = false;
              const resolve = async () => {
                if (busy) return;
                busy = true;
                actionButton.disabled = true;
                actionButton.textContent = 'Reading Netflix page…';
                status.textContent = '';
                try {
                  const result = await getHouseholdCode(message, lastSearchAccountId, signal);
                  if (generation !== previewVersion) return;
                  if (typeof result.code === 'string' && /^\d{4}$/.test(result.code)) {
                    codeContainer.replaceChildren();
                    const code = mailEl('strong', result.code, 'mail-inline-code');
                    const copy = mailEl('button', 'Copy code', 'small ghost');
                    copy.type = 'button';
                    copy.addEventListener('click', () => copyWithFallback(result.code, copy, 'Copy code'));
                    codeContainer.append(code, copy);
                    actionButton.textContent = 'Refresh code';
                    status.textContent = 'Code from Netflix page. Expires according to Netflix.';
                    if (index === 0) {
                      latestLabel.textContent = 'NEWEST HOUSEHOLD · 4-DIGIT CODE';
                      latestContent.replaceChildren();
                      const latestCode = mailEl('strong', result.code, 'mail-latest-code');
                      const latestCopy = mailEl('button', 'Copy code', 'small ghost');
                      latestCopy.type = 'button';
                      latestCopy.addEventListener('click', () => copyWithFallback(result.code, latestCopy, 'Copy code'));
                      latestContent.append(latestCode, latestCopy);
                      latestDetail.textContent = `From: ${message.subject || 'Netflix Household'} · ${message.date || ''}`;
                    }
                  } else {
                    actionButton.textContent = 'Try again';
                    status.textContent = (result.reason || 'Netflix requires opening the original link.') + ' Use the original link if needed.';
                  }
                } catch (err) {
                  if (generation === previewVersion) {
                    actionButton.textContent = 'Try again';
                    status.textContent = 'Unable to retrieve automatically. Open the original Get Code link.';
                  }
                } finally {
                  busy = false;
                  actionButton.disabled = false;
                }
              };
              actionButton.addEventListener('click', resolve);
              if (wanted === 'household' && index === 0) void resolve();
            } else {
              preview.textContent = 'No Get Code link detected. Open the original email.';
              if (index === 0) latestDetail.textContent += ' · No Get Code link found.';
            }
          } else {
            preview.textContent = 'No code detected in the email body. You can open the full email.';
            if (index === 0) latestDetail.textContent += ' · No code found in this newest email.';
          }
        } catch (err) {
          if (generation !== previewVersion) return;
          preview.textContent = 'Unable to read code. Open the email to retry.';
        } finally {
          if (generation === previewVersion) {
            processed++;
            // The top panel always remains anchored to the newest email,
            // even when an older email happens to contain a code.
          }
        }
      }
    }
    for (let i = 0; i < Math.min(3, jobs.length); i++) void worker();
  }

  async function copyWithFallback(content, button, label) {
    try {
      await navigator.clipboard.writeText(content);
      button.textContent = 'Copied!';
      window.setTimeout(() => { button.textContent = label; }, 1500);
    } catch (_) {
      window.prompt('Copy message:', content);
    }
  }

  async function viewMail(message) {
    reader.hidden = false;
    readerBody.hidden = true;
    reader.scrollIntoView({ behavior: 'smooth', block: 'start' });
    $('mail-reader-subject').textContent = message.subject || 'Email message';
    $('mail-reader-details').textContent = 'Loading original Gmail email…';
    $('mail-reader-status').textContent = 'Reading email body and links…';
    const version = ++messageVersion;
    activeMessage = null;
    try {
      const data = await getOriginalMessage(message, lastSearchAccountId);
      if (version !== messageVersion) return;
      activeMessage = data;
      $('mail-reader-details').textContent = [data.from, data.to, data.date].filter(Boolean).join(' · ');
      $('mail-reader-status').textContent = '';
      readerBody.hidden = false;

      const code = $('mail-reader-code');
      const codeCopy = $('mail-reader-copy-code');
      code.hidden = !data.code;
      codeCopy.hidden = !data.code;
      code.textContent = data.code || '';
      codeCopy.onclick = () => copyWithFallback(data.code || '', codeCopy, 'Copy code');
      const household = $('mail-reader-household');
      const householdRead = $('mail-reader-get-household-code');
      household.hidden = !data.household_action;
      householdRead.hidden = !data.household_action;
      if (data.household_action) {
        household.href = data.household_action.url;
        household.title = 'Email link destination: ' + new URL(data.household_action.url).hostname;
      } else {
        household.removeAttribute('href');
      }
      householdRead.onclick = async () => {
        householdRead.disabled = true;
        householdRead.textContent = 'Reading Netflix page…';
        try {
          const result = await getHouseholdCode(message, lastSearchAccountId);
          if (version !== messageVersion) return;
          if (typeof result.code === 'string' && /^\d{4}$/.test(result.code)) {
            code.textContent = result.code;
            code.hidden = false;
            codeCopy.hidden = false;
            codeCopy.onclick = () => copyWithFallback(result.code, codeCopy, 'Copy code');
            $('mail-reader-status').textContent = 'Temporary code from Netflix page.';
          } else {
            $('mail-reader-status').textContent = (result.reason || 'Code not found.') + ' Use the original link if necessary.';
          }
        } catch (_) {
          if (version === messageVersion) $('mail-reader-status').textContent = 'Could not read code automatically. Open the original link.';
        } finally {
          householdRead.disabled = false;
          householdRead.textContent = 'Get 4-digit code';
        }
      };
      $('mail-reader-note').textContent = data.kind === 'household'
        ? 'The 4-digit Household code is shown on the linked Netflix page, not inside the email. Try Get 4-digit code, or open the original link if Netflix requires a browser.'
        : 'This is the original email body, not an autogenerated preview. Links are preserved below; remote images and scripts are disabled.';
      $('mail-reader-copy').onclick = () => copyWithFallback(data.copy_text || '', $('mail-reader-copy'), 'Copy email + links');

      const htmlPreview = $('mail-reader-html');
      const plainPreview = $('mail-reader-text');
      htmlPreview.hidden = !data.safe_html;
      plainPreview.hidden = !!data.safe_html;
      if (data.safe_html) {
        // Server strips scripts, handlers, images, forms and unsafe URL schemes.
        // The site CSP also blocks inline script execution.
        htmlPreview.innerHTML = data.safe_html;
        for (const a of htmlPreview.querySelectorAll('a')) {
          if (/(get\s+(?:your\s+)?code|dapatkan\s+kod|dapatkan\s+kode|获取(?:验证)?代码|取得代碼)/i.test(a.textContent || '')) {
            a.classList.add('mail-cta-link');
          }
        }
      } else {
        htmlPreview.replaceChildren();
        plainPreview.textContent = data.body_text || 'No readable text/plain or text/html body in this email.';
      }

      const links = $('mail-reader-links');
      links.replaceChildren();
      const records = data.links || [];
      $('mail-reader-links-wrap').hidden = records.length === 0;
      for (const rec of records) {
        const line = mailEl('div', null, 'mail-link-line');
        const a = mailEl('a', rec.label || 'Open link');
        a.href = rec.url;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        const domain = mailEl('small', new URL(rec.url).hostname, 'muted');
        line.append(a, domain);
        links.append(line);
      }
    } catch (err) {
      if (version === messageVersion) {
        $('mail-reader-status').textContent = err.message || 'Unable to load this message';
        $('mail-reader-details').textContent = '';
      }
    }
  }

  $('mail-reader-close').addEventListener('click', () => {
    messageVersion++;
    activeMessage = null;
    reader.hidden = true;
  });
  kindFilter.addEventListener('change', () => {
    if (foundMail.length) renderMailResults();
  });
  if (searchForm) {
    searchForm.addEventListener('submit', async event => {
      event.preventDefault();
      const version = ++searchVersion;
      previewVersion++;
      if (previewController) previewController.abort();
      messageCache.clear();
      foundMail = [];
      searchResults.textContent = 'Searching inbox…';
      reader.hidden = true;
      messageVersion++;
      const typedAddress = recipientInput?.value.trim() || '';
      if (!typedAddress) {
        searchResults.textContent = 'Type a full main Gmail or alias address.';
        return;
      }
      try {
        const url = '/admin/gmail/search?' + new URLSearchParams(new FormData(searchForm));
        const response = await fetch(url, { credentials: 'same-origin', cache: 'no-store' });
        const data = await response.json();
        if (version !== searchVersion) return;
        if (!response.ok) throw new Error(data.error || 'Lookup failed');
        lastSearchAccountId = data.account_id;
        foundMail = data.messages || [];
        renderMailResults();
      } catch (err) {
        if (version === searchVersion) searchResults.textContent = err.message || 'Unable to load messages';
      }
    });
  }

  // Light count-only requests are made lazily: no alias records leave the
  // server until an account or "Show All Aliases" is opened.
  async function updateCounts() {
    try {
      const all = await getPage({ view: 'all', offset: 0, limit: 0, q: '', sort: 'newest' });
      $('total-alias-count').textContent = all.total.toLocaleString();
    } catch (_) {
      $('total-alias-count').textContent = '—';
    }
    // A few simultaneous lookups at most, even with dozens of Gmail accounts.
    let next = 0;
    const worker = async () => {
      while (next < accountButtons.length) {
        const b = accountButtons[next++];
        const output = document.querySelector(`[data-alias-count-for="${b.dataset.openAccount}"]`);
        try {
          const data = await getPage({ view: b.dataset.openAccount, offset: 0, limit: 0, q: '', sort: 'newest' });
          if (output) output.textContent = data.total.toLocaleString() + ' aliases';
        } catch (_) {
          if (output) output.textContent = 'View aliases';
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(3, accountButtons.length) }, worker));
  }
  const initial = new URLSearchParams(window.location.search).get('view');
  if (initial === 'all' || accounts.has(initial)) showAliases(initial, false);
  else { hideAliases(); activateTab(new URLSearchParams(location.search).get('tab') || 'accounts', false); }
  updateCounts();
})();
