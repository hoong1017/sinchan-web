'use strict';

// Keep form details in the existing page's memory. Do not persist passwords
// in localStorage, sessionStorage, cookies or the URL.
(() => {
  const form = document.getElementById('code-form');
  const email = document.getElementById('email');
  const tutorialLink = document.getElementById('tutorial-link');
  const guideTitle = document.getElementById('guide-title');
  const codeTypeTag = document.getElementById('code-type-tag');
  const codeSymbol = document.getElementById('code-symbol');
  const password = document.getElementById('password');
  const button = document.getElementById('submit-code');
  const loading = document.getElementById('loading');
  const loadingText = document.getElementById('loading-text');
  const progressBar = document.getElementById('loading-progress-bar');
  const cancelButton = document.getElementById('cancel-wait');
  const responseArea = document.getElementById('form-response');
  const clear = document.getElementById('clear-details');
  const tabs = Array.from(document.querySelectorAll('.picker a[data-code-type]'));
  const heading = document.querySelector('#code-heading');
  const typeInput = form?.querySelector('input[name="api_type"]');
  const csrfInput = form?.querySelector('input[name="csrf_token"]');
  if (!form || !email || !password || !button || !loading || !responseArea || !typeInput) return;

  const labels = {
    signin: 'Get Sign-In Code',
    verification: 'Get Verification Code',
    '2': 'Get Household Code'
  };
  const tutorialLinks = {
    signin: ['/tutorial/signin', 'How to get a Sign-In Code'],
    verification: ['/tutorial/verification', 'How to get a Verification Code'],
    '2': ['/tutorial/household', 'How to get a Household Code']
  };
  const typeMeta = {
    signin: ['4-DIGIT CODE', '⌁'],
    verification: ['6-DIGIT CODE', '◎'],
    '2': ['HOUSEHOLD', '⌂']
  };
  const emailKey = 'sinchan.form.email.v1';
  let busy = false;
  let currentRequest = null;
  let viewEpoch = 0;
  let requestTimeoutId = null;
  let loadingIntervalId = null;
  let postResponseWaitId = null;
  let finishPostResponseWait = null;
  let signInDelayActive = false;
  let signInDelayStartedAt = 0;
  const MAX_WAIT_MS = 60000;
  const SIGNIN_MIN_DISPLAY_MS = 5000;

  function rememberEmail() {
    try {
      if (email.value.trim()) sessionStorage.setItem(emailKey, email.value);
      else sessionStorage.removeItem(emailKey);
    } catch (_) { /* Storage might be unavailable. */ }
  }
  function restoreEmail() {
    try {
      if (!email.value) email.value = sessionStorage.getItem(emailKey) || '';
    } catch (_) { /* Leave the input unchanged. */ }
  }
  function clearResponse() {
    responseArea.replaceChildren();
  }
  function showNotice(message) {
    const node = document.createElement('p');
    node.className = 'notice';
    node.setAttribute('role', 'status');
    node.textContent = message;
    responseArea.replaceChildren(node);
  }
  function showError(message) {
    const node = document.createElement('p');
    node.className = 'error';
    node.setAttribute('role', 'alert');
    node.textContent = message;
    responseArea.replaceChildren(node);
  }
  function setLoading(active) {
    busy = active;
    loading.hidden = !active;
    button.disabled = active || button.dataset.configured !== 'true';
    if (progressBar) {
      if (active) {
        progressBar.classList.add('indeterminate');
        progressBar.style.width = '35%';
      } else {
        progressBar.classList.remove('indeterminate');
        progressBar.style.width = '0%';
      }
    }
    if (!active) signInDelayActive = false;
  }
  function stopWaitTimers() {
    if (requestTimeoutId !== null) clearTimeout(requestTimeoutId);
    if (loadingIntervalId !== null) clearInterval(loadingIntervalId);
    if (postResponseWaitId !== null) clearTimeout(postResponseWaitId);
    requestTimeoutId = loadingIntervalId = postResponseWaitId = null;
    if (finishPostResponseWait) {
      const settle = finishPostResponseWait;
      finishPostResponseWait = null;
      settle();
    }
  }
  function cancelActive(showMessage = false) {
    viewEpoch += 1;
    stopWaitTimers();
    if (currentRequest) currentRequest.abort();
    currentRequest = null;
    setLoading(false);
    if (showMessage) showNotice('Checking cancelled. Account details are still available above.');
  }
  function showElapsed(seconds) {
    if (!loadingText) return;
    if (signInDelayActive) {
      const elapsed = Math.min(5, Math.max(0, (Date.now() - signInDelayStartedAt) / 1000));
      loadingText.textContent = 'Preparing Sign-In Code… ' + elapsed.toFixed(1) + ' / 5 seconds';
      if (progressBar) {
        progressBar.classList.remove('indeterminate');
        progressBar.style.width = ((elapsed / 5) * 100) + '%';
      }
      return;
    }
    loadingText.textContent = 'Checking for a response… ' + Math.min(seconds, 60) + ' / 60 seconds';
    if (progressBar) {
      progressBar.classList.add('indeterminate');
      progressBar.style.width = '35%';
    }
  }
  function waitOnPage(milliseconds) {
    return new Promise(resolve => {
      finishPostResponseWait = resolve;
      postResponseWaitId = setTimeout(() => {
        postResponseWaitId = null;
        finishPostResponseWait = null;
        resolve();
      }, milliseconds);
    });
  }
  if (cancelButton) cancelButton.addEventListener('click', () => {
    if (busy) cancelActive(true);
  });
  function switchKind(kind, updateHistory = true) {
    if (!Object.hasOwn(labels, kind)) return;
    // Stop waiting for the previous tab's response; never display it on a new tab.
    cancelActive();
    rememberEmail();
    typeInput.value = kind;
    if (heading) heading.textContent = labels[kind];
    if (tutorialLink) tutorialLink.href = tutorialLinks[kind][0];
    if (guideTitle) guideTitle.textContent = tutorialLinks[kind][1];
    if (codeTypeTag) codeTypeTag.textContent = typeMeta[kind][0];
    if (codeSymbol) codeSymbol.textContent = typeMeta[kind][1];
    tabs.forEach(tab => {
      const active = tab.dataset.codeType === kind;
      tab.classList.toggle('active', active);
      if (active) tab.setAttribute('aria-current', 'page');
      else tab.removeAttribute('aria-current');
    });
    clearResponse();
    if (updateHistory) {
      const url = new URL(window.location.href);
      url.searchParams.set('type', kind);
      window.history.pushState({ kind }, '', url.pathname + url.search + url.hash);
    }
    // Both input elements are left untouched, so their contents remain in memory.
  }

  restoreEmail();
  // Credentials from an optional same-origin customer link are imported
  // once, never submitted automatically, and removed from the address bar.
  // No password is written to browser storage or to a query string.
  const entryUrl = new URL(window.location.href);
  const imported = entryUrl.hash ? new URLSearchParams(entryUrl.hash.slice(1)) : null;
  if (imported && (imported.has('email') || imported.has('password'))) {
    const importedEmail = imported.get('email') || '';
    const importedPassword = imported.get('password') || '';
    window.history.replaceState(window.history.state, '', entryUrl.pathname + entryUrl.search);
    if (importedEmail.trim() && importedEmail.length <= 254 &&
        importedPassword && importedPassword.length <= 1024) {
      email.value = importedEmail;
      password.value = importedPassword;
      rememberEmail();
      // Keep this live form open while viewing a tutorial. Do not pass
      // credentials to the tutorial or its embedded third-party player.
      if (tutorialLink) {
        tutorialLink.target = '_blank';
        tutorialLink.rel = 'noopener noreferrer';
      }
    }
  }
  const initialKind = typeInput.value in tutorialLinks ? typeInput.value : 'verification';
  if (tutorialLink) tutorialLink.href = tutorialLinks[initialKind][0];
  if (guideTitle) guideTitle.textContent = tutorialLinks[initialKind][1];
  email.addEventListener('input', rememberEmail);

  for (const tab of tabs) {
    tab.addEventListener('click', (event) => {
      if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      switchKind(tab.dataset.codeType);
    });
  }
  window.addEventListener('popstate', () => {
    const kind = new URL(window.location.href).searchParams.get('type') || 'verification';
    switchKind(Object.hasOwn(labels, kind) ? kind : 'verification', false);
  });

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (busy || button.dataset.configured !== 'true' || !form.reportValidity()) return;
    rememberEmail();
    clearResponse();
    setLoading(true);
    showElapsed(0);
    const epoch = ++viewEpoch;
    const submittedKind = typeInput.value;
    const startedAt = Date.now();
    signInDelayStartedAt = startedAt;
    signInDelayActive = false;
    const controller = new AbortController();
    currentRequest = controller;
    let timedOut = false;
    requestTimeoutId = setTimeout(() => {
      if (viewEpoch !== epoch || currentRequest !== controller) return;
      timedOut = true;
      controller.abort();
    }, MAX_WAIT_MS);
    loadingIntervalId = setInterval(() => {
      if (viewEpoch !== epoch) return;
      showElapsed(Math.floor((Date.now() - startedAt) / 1000));
    }, 100);
    try {
      // One browser POST per click. Verification retries are handled by the Flask backend;\n      // this page does not send parallel polling requests.
      const result = await fetch(window.location.pathname + window.location.search, {
        method: 'POST',
        body: new FormData(form),
        credentials: 'same-origin',
        cache: 'no-store',
        signal: controller.signal,
        headers: { 'Accept': 'text/html' }
      });
      if (epoch !== viewEpoch) return;
      if (!result.ok) {
        showError('Request failed (' + result.status + '). Please retry manually.');
        return;
      }
      const html = await result.text();
      if (epoch !== viewEpoch) return;
      const doc = new DOMParser().parseFromString(html, 'text/html');
      const reply = doc.querySelector('#form-response');
      const updatedCsrf = doc.querySelector('input[name="csrf_token"]');
      if (!reply) throw new Error('Unexpected response layout');
      if (updatedCsrf && csrfInput) csrfInput.value = updatedCsrf.value;
      if (submittedKind === 'signin') {
        // Keep a successful 4-digit Sign-In result hidden for at least five
        // seconds after the click. This is display timing only; it does not
        // send another request or change the server-side lookup.
        const returnedCodes = Array.from(reply.querySelectorAll('.result .code'));
        const hasFourDigitCode = returnedCodes.some(node => /^\d{4}$/.test(node.textContent.trim()));
        if (hasFourDigitCode) {
          const remaining = Math.max(0, SIGNIN_MIN_DISPLAY_MS - (Date.now() - startedAt));
          if (remaining) {
            signInDelayActive = true;
            showElapsed(Math.floor((Date.now() - startedAt) / 1000));
            await waitOnPage(remaining);
            signInDelayActive = false;
            if (epoch !== viewEpoch || controller.signal.aborted) return;
          }
        }
      }
      if (submittedKind === 'verification') {
        // Defensive presentation rule: never display a non-six-digit result in
        // Verification mode. The Flask backend already enforces this as well.
        const displayedCodes = Array.from(reply.querySelectorAll('.result .code'));
        const hasUnexpectedCode = displayedCodes.some(node => !/^\d{6}$/.test(node.textContent.trim()));
        const isPending = Boolean(reply.querySelector('.notice')) || hasUnexpectedCode;
        if (isPending) {
          // Allow up to five seconds FROM THE ORIGINAL CLICK for the user to
          // see a calm loading state. This is a visual delay, NOT an extra
          // request: the original provider cache and 5s request limit stay intact.
          const remaining = Math.max(0, 5000 - (Date.now() - startedAt));
          if (remaining) await waitOnPage(remaining);
          if (epoch !== viewEpoch || controller.signal.aborted) return;
          if (hasUnexpectedCode) {
            showNotice('No 6-digit verification code is available yet. Please try again shortly.');
            return;
          }
        }
      }
      responseArea.replaceChildren(...Array.from(reply.childNodes));
      // Do not replace the form or inputs; password stays only in the live page.
    } catch (error) {
      if (epoch !== viewEpoch) return;
      if (timedOut) showNotice('No response after 60 seconds. Please try again when ready.');
      else if (error?.name === 'AbortError') showNotice('Checking stopped. You can try again.');
      else showError('Could not load the response. Please retry manually.');
    } finally {
      if (epoch === viewEpoch) {
        stopWaitTimers();
        currentRequest = null;
        setLoading(false);
      }
    }
  });

  // Event delegation covers response elements added after a fetch.
  responseArea.addEventListener('click', async (event) => {
    const target = event.target.closest('button[data-copy]');
    if (!target) return;
    const originalText = target.textContent;
    try {
      await navigator.clipboard.writeText(target.dataset.copy || '');
      target.textContent = 'Copied!';
    } catch (_) {
      target.textContent = 'Select the code and copy manually';
    }
    setTimeout(() => { if (target.isConnected) target.textContent = originalText; }, 2000);
  });

  if (clear) clear.addEventListener('click', () => {
    cancelActive();
    email.value = '';
    password.value = '';
    rememberEmail();
    clearResponse();
    email.focus();
  });

  window.addEventListener('pageshow', () => {
    // Back-forward cache restores the same DOM; keep the password in memory.
    if (!busy) setLoading(false);
  });
})();
