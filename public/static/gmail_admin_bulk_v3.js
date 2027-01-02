"use strict";

// Gmail Manager JS is intentionally EXTERNAL: the application's site-wide
// Content-Security-Policy (`script-src 'self'`) disallows inline scripts.
(() => {
  const searchForm = document.getElementById('gmail-search');
  if (searchForm) {
    searchForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const out = document.getElementById('search-result');
      if (!out) return;
      out.textContent = 'Loading...';
      try {
        const url = '/admin/gmail/search?' + new URLSearchParams(new FormData(searchForm)).toString();
        const response = await fetch(url, { credentials: 'same-origin' });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || 'Lookup failed');
        out.replaceChildren();
        const count = document.createElement('p');
        count.textContent = data.messages.length + ' messages found';
        out.append(count);
        for (const message of data.messages) {
          const item = document.createElement('div');
          item.className = 'item';
          for (const value of [message.subject, message.from, message.to, message.date]) {
            const line = document.createElement('div');
            line.textContent = value || '—';
            item.append(line);
          }
          out.append(item);
        }
      } catch (error) {
        out.textContent = error.message || 'Unable to load messages';
      }
    });
  }

  const exportButton = document.getElementById('export-alias');
  if (exportButton) {
    exportButton.addEventListener('click', () => {
      const rows = [...document.querySelectorAll('#alias-table tr')]
        .map(tr => [...tr.querySelectorAll('th,td')]
          .filter(td => td.dataset.export !== 'ignore')
          .map(td => '"' + td.textContent.trim().replaceAll('"', '""') + '"').join(','));
      const blob = new Blob(['\ufeff' + rows.join('\r\n')], { type: 'text/csv;charset=utf-8' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = 'gmail-aliases.csv';
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 2000);
    });
  }

  // One controller only; avoid multiple listeners that can undo one another.
  const master = document.getElementById('select-all-aliases');
  const rows = Array.from(document.querySelectorAll('#alias-table tbody .alias-checkbox'));
  const number = document.getElementById('selected-count');
  const deleteButton = document.getElementById('delete-selected');
  const bulkForm = document.getElementById('alias-bulk-form');

  function updateSelection() {
    const count = rows.reduce((total, box) => total + (box.checked ? 1 : 0), 0);
    if (number) number.textContent = String(count);
    if (deleteButton) deleteButton.disabled = count === 0;
    if (master) {
      master.checked = rows.length > 0 && count === rows.length;
      master.indeterminate = count > 0 && count < rows.length;
    }
  }

  if (master) {
    master.addEventListener('change', (event) => {
      const checked = event.currentTarget.checked;
      for (const box of rows) box.checked = checked;
      updateSelection();
    });
  }
  for (const box of rows) box.addEventListener('change', updateSelection);
  window.addEventListener('pageshow', updateSelection);

  if (bulkForm) {
    bulkForm.addEventListener('submit', (event) => {
      const selected = rows.filter(box => box.checked).length;
      if (!selected || !window.confirm(`Delete ${selected} selected aliases from Gmail Management?\n\nMail will still arrive at these Gmail +addresses.`)) {
        event.preventDefault();
      }
    });
  }

  for (const singleForm of document.querySelectorAll('form[data-delete-single]')) {
    singleForm.addEventListener('submit', (event) => {
      const address = singleForm.dataset.alias || 'this alias';
      if (!window.confirm(`Remove ${address} from Gmail Management?\n\nThis does not stop mail delivery to that address.`)) {
        event.preventDefault();
      }
    });
  }
  updateSelection();
})();
