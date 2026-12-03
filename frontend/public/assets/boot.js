(() => {
  let saved;
  try { saved = localStorage.getItem('soclite-theme'); } catch { /* Usar el tema del sistema. */ }
  const dark = saved === 'dark' || (saved !== 'light' && matchMedia('(prefers-color-scheme: dark)').matches);
  const root = document.documentElement;
  try { root.lang = localStorage.getItem('soclite-language') === 'en' ? 'en' : 'es'; } catch { root.lang = 'es'; }
  root.dataset.theme = dark ? 'dark' : 'light';
  root.classList.toggle('dark', dark);
  root.style.colorScheme = root.dataset.theme;
  document.querySelector('meta[name="theme-color"]').content = dark ? '#0a101c' : '#f1f5f9';
  if (root.lang === 'en') {
    document.title = 'Cyber Soft · Security Operations Center';
    document.querySelector('meta[name="description"]').content = 'Cyber Soft security operations center for AI-assisted triage, alerts, incidents and auditing.';
  }
})();
