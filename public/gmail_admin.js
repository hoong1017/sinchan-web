'use strict';

const form = document.querySelector('#gmail-search');
if (form) {
  form.addEventListener('submit', async function (event) {
    event.preventDefault();
    const out = document.querySelector('#search-result');
    out.textContent = 'Loading...';
    try {
      const url = '/admin/gmail/search?' + new URLSearchParams(new FormData(form)).toString();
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

const exportButton = document.querySelector('#export-alias');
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

const aliasCheckboxes = [...document.querySelectorAll('.alias-checkbox')];
const selectAll = document.querySelector('#select-all-aliases');
const deleteSelected = document.querySelector('#delete-selected');
const selectedCount = document.querySelector('#selected-count');
const bulkForm = document.querySelector('#alias-bulk-form');
function refreshAliasSelection() {
  const count = aliasCheckboxes.filter(cb => cb.checked).length;
  if (selectedCount) selectedCount.textContent = String(count);
  if (deleteSelected) deleteSelected.disabled = count === 0;
  if (selectAll) {
    selectAll.checked = aliasCheckboxes.length > 0 && count === aliasCheckboxes.length;
    selectAll.indeterminate = count > 0 && count < aliasCheckboxes.length;
  }
}
if (selectAll) {
  selectAll.addEventListener('change', () => {
    aliasCheckboxes.forEach(cb => { cb.checked = selectAll.checked; });
    refreshAliasSelection();
  });
}
aliasCheckboxes.forEach(cb => cb.addEventListener('change', refreshAliasSelection));
if (bulkForm) {
  bulkForm.addEventListener('submit', event => {
    const count = aliasCheckboxes.filter(cb => cb.checked).length;
    if (!count || !window.confirm(`Delete ${count} selected aliases from Gmail Management?\n\nMail will still arrive at these Gmail +addresses.`)) {
      event.preventDefault();
    }
  });
}
for (const singleForm of document.querySelectorAll('form[data-delete-single]')) {
  singleForm.addEventListener('submit', event => {
    const address = singleForm.dataset.alias || 'this alias';
    if (!window.confirm(`Remove ${address} from Gmail Management?\n\nThis does not stop mail delivery to that address.`)) {
      event.preventDefault();
    }
  });
}
refreshAliasSelection();
