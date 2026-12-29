document.querySelectorAll('.tutorial-thumbnail').forEach(function (img) {
  function fallback() { img.hidden = true; }
  img.addEventListener('error', fallback);
  if (img.complete && !img.naturalWidth) fallback();
});

(function () {
  const dialog = document.getElementById('guide-lightbox');
  if (!dialog || typeof dialog.showModal !== 'function') return;
  const image = dialog.querySelector('.guide-lightbox-image');
  const view = dialog.querySelector('.guide-lightbox-view');
  const zoom = dialog.querySelector('.guide-zoom');
  const close = dialog.querySelector('.guide-close');
  let opener = null;
  function resetZoom() {
    view.classList.remove('is-zoomed');
    zoom.textContent = 'Zoom +';
    zoom.setAttribute('aria-pressed', 'false');
    view.scrollTop = view.scrollLeft = 0;
  }
  document.querySelectorAll('.tutorial-picture a').forEach(function (link) {
    link.setAttribute('aria-haspopup', 'dialog');
    link.addEventListener('click', function (event) {
      if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      opener = link;
      if (!image.getAttribute('src')) image.src = link.href;
      resetZoom();
      dialog.showModal();
      document.body.classList.add('guide-modal-open');
    });
  });
  close.addEventListener('click', function () { dialog.close(); });
  dialog.addEventListener('click', function (event) { if (event.target === dialog) dialog.close(); });
  dialog.addEventListener('close', function () {
    document.body.classList.remove('guide-modal-open');
    resetZoom();
    if (opener) opener.focus();
  });
  zoom.addEventListener('click', function () {
    const enlarged = view.classList.toggle('is-zoomed');
    zoom.textContent = enlarged ? 'Zoom −' : 'Zoom +';
    zoom.setAttribute('aria-pressed', String(enlarged));
    if (!enlarged) view.scrollTop = view.scrollLeft = 0;
  });
})();
document.querySelectorAll('.tutorial-play-button').forEach(function (button) {
  button.addEventListener('click', function () {
    let url;
    try { url = new URL(button.dataset.youtubeUrl); } catch (_) { return; }
    let id = '';
    if (url.protocol === 'https:' && url.hostname === 'youtu.be') id = url.pathname.slice(1);
    if (url.protocol === 'https:' && ['www.youtube.com','youtube.com','m.youtube.com'].includes(url.hostname)) {
      id = url.pathname === '/watch' ? url.searchParams.get('v') : (url.pathname.match(/^\/(?:embed|shorts)\/([A-Za-z0-9_-]+)$/) || [])[1];
    }
    if (!/^[A-Za-z0-9_-]{11}$/.test(id || '')) return;
    const player = document.createElement('iframe');
    player.title = 'Video tutorial';
    player.src = 'https://www.youtube-nocookie.com/embed/' + id + '?autoplay=1&playsinline=1';
    player.allow = 'autoplay; encrypted-media; picture-in-picture; fullscreen';
    player.allowFullscreen = true;
    player.referrerPolicy = 'strict-origin-when-cross-origin';
    button.replaceWith(player);
    player.focus();
  });
});