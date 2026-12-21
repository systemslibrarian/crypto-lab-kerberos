import './style.css';
import { renderApp } from './app';
import { mountKerberosChallenge } from './student-challenge';

function applyThemeButtonState(isLight: boolean): void {
  const button = document.getElementById('theme-toggle');
  if (!button) return;
  button.textContent = isLight ? '\u263E' : '\u2600';
  button.setAttribute('aria-label', isLight ? 'Switch to dark mode' : 'Switch to light mode');
}

async function bootstrap(): Promise<void> {
  const app = document.querySelector<HTMLElement>('#app');
  if (!app) throw new Error('Missing #app mount point');

  await renderApp(app);

  const root = document.documentElement;
  const isLight = (): boolean => root.getAttribute('data-theme') === 'light';
  applyThemeButtonState(isLight());

  const toggle = document.getElementById('theme-toggle');
  if (!toggle) return;

  toggle.addEventListener('click', () => {
    const next = isLight() ? 'dark' : 'light';
    root.setAttribute('data-theme', next);
    localStorage.setItem('theme', next);
    applyThemeButtonState(next === 'light');
  });
}

const rendered = bootstrap();

const challenge = document.getElementById('challenge');
if (challenge) {
  mountKerberosChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);

  // The exhibits above are filled in step by step after the page opens, and that pushes the
  // Challenge down. Keep it in view for a visitor who came by a link to it, until the exhibits
  // are complete or the visitor does something else.
  let keepInView = true;
  for (const input of ['wheel', 'touchmove', 'keydown', 'pointerdown']) {
    window.addEventListener(input, () => { keepInView = false; }, { passive: true });
  }
  window.addEventListener('hashchange', () => { keepInView = true; });
  const exhibits = new ResizeObserver(() => {
    if (keepInView && /^#(challenge$|share=)/.test(location.hash)) challenge.scrollIntoView({ block: 'start' });
  });
  exhibits.observe(document.querySelector('#app')!);
  void rendered.then(() => { setTimeout(() => exhibits.disconnect(), 3_000); });
}
