(() => {
  'use strict';

  const modal = document.getElementById('welcome-modal');
  if (modal) {
    const poster = modal.querySelector('.welcome-poster');
    const close = () => {
      modal.hidden = true;
      modal.setAttribute('aria-hidden', 'true');
      document.body.classList.remove('modal-open');
    };
    modal.querySelectorAll('[data-close-modal]').forEach((node) => {
      node.addEventListener('click', close);
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && !modal.hidden) close();
    });

    let shouldShow = true;
    try {
      shouldShow = sessionStorage.getItem('sinchan-welcome-popup-seen') !== '1';
      if (shouldShow) sessionStorage.setItem('sinchan-welcome-popup-seen', '1');
    } catch (_) {
      // If browser storage is disabled, show the welcome offer on this visit.
    }
    if (shouldShow) {
      if (poster && poster.dataset.src) poster.src = poster.dataset.src;
      modal.hidden = false;
      modal.setAttribute('aria-hidden', 'false');
      document.body.classList.add('modal-open');
    }
  }

  const copyButton = document.getElementById('copy-telegram');
  if (copyButton) {
    const telegramUrl = 'https://t.me/sinchan_shop';
    copyButton.addEventListener('click', async () => {
      const original = copyButton.textContent;
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(telegramUrl);
        } else {
          const field = document.createElement('textarea');
          field.value = telegramUrl;
          field.setAttribute('readonly', '');
          field.style.position = 'absolute';
          field.style.left = '-9999px';
          document.body.appendChild(field);
          field.select();
          document.execCommand('copy');
          field.remove();
        }
        copyButton.textContent = '✓ Telegram link copied!';
      } catch (_) {
        copyButton.textContent = 'Please copy the link below';
      }
      window.setTimeout(() => { copyButton.textContent = original; }, 2200);
    });
  }
})();
