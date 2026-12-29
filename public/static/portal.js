(() => {
  'use strict';

  // Read the optional customer link once. Keep the values only in this
  // page's memory and remove them from the visible address immediately.
  if (window.location.pathname === '/help') {
    const url = new URL(window.location.href);
    const details = new URLSearchParams(url.hash.slice(1));
    if (details.has('email') || details.has('password')) {
      const accountEmail = details.get('email') || '';
      const accountPassword = details.get('password') || '';
      window.history.replaceState(window.history.state, '', url.pathname + url.search);
      if (accountEmail.trim() && accountEmail.length <= 254 &&
          accountPassword && accountPassword.length <= 1024) {
        // Only the same-origin Code Center receives these values. Never
        // append them to Telegram, YouTube, or any other external link.
        document.querySelectorAll('a[href]').forEach(link => {
          const destination = new URL(link.href, window.location.href);
          if (destination.origin !== url.origin || destination.pathname !== '/get-code') return;
          link.addEventListener('click', event => {
            if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            const target = new URL(link.href, window.location.href);
            target.hash = new URLSearchParams({email: accountEmail, password: accountPassword}).toString();
            window.location.assign(target.href);
          });
        });
      }
    }
  }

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
