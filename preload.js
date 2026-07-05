// preload.js
// Deliberately minimal. The renderer talks to the backend over plain
// fetch() calls to http://localhost:8095/api/*, so we don't need to expose
// any Node/electron APIs into the page. Kept as a placeholder in case a
// future step (e.g. native file dialogs for restoring a config backup)
// needs a narrow, explicit bridge.

window.addEventListener('DOMContentLoaded', () => {
  document.documentElement.setAttribute('data-shell', 'electron');
});
