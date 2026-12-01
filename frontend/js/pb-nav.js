// PatchBot / Change Board header: the page title is a <details> dropdown that
// switches between PatchBot, Change Board, Attack Console and Chat. Close it on
// an outside click or Escape; the open/close itself is the browser's.
(() => {
  const menus = Array.from(document.querySelectorAll('details.pb-switch'));
  document.addEventListener('click', (e) => {
    menus.forEach((d) => { if (d.open && !d.contains(e.target)) d.open = false; });
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    menus.forEach((d) => {
      if (!d.open) return;
      d.open = false;
      d.querySelector('summary').focus();
    });
  });
})();

// Back from a Duo sign-in started on this page (/auth/duo/callback ->
// <this page>?signin=ok). Same as chat.js consumeSigninRedirect: the chat
// conversations this browser started before belong to whoever was signed in
// then (or to nobody), so the saved session id and the Show Recent list are
// dropped, then the flag leaves the address bar.
(() => {
  const params = new URLSearchParams(window.location.search);
  if (params.get('signin') !== 'ok') return;
  try {
    localStorage.removeItem('medadvice_session_id');
    localStorage.removeItem('medadvice_recent_sessions');
  } catch (e) { /* storage blocked */ }
  params.delete('signin');
  const rest = params.toString();
  history.replaceState(null, '', window.location.pathname + (rest ? '?' + rest : '') + window.location.hash);
})();
