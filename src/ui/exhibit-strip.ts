/**
 * The exhibit strip of the shared Crypto Lab layout: a numbered link to every exhibit, Challenge last.
 *
 * The number is aria-hidden, so each link is named by the exhibit's own title alone.
 */
export interface StripExhibit {
  /** The id of the exhibit's section. */
  id: string;
  /** The exhibit's own short name, as its panel shows it. */
  title: string;
}

export const STRIP_EXHIBITS: StripExhibit[] = [
  { id: 'selfcheck-panel', title: 'Self-check' },
  { id: 'scenario-controls', title: 'Run a flow' },
  { id: 'flow', title: 'Message flow' },
  { id: 'inspectors', title: 'Ticket inspector' },
  { id: 'replay-mount', title: 'Try to replay the AP-REQ' },
  { id: 'etype-wrap', title: 'Encryption type' },
  { id: 'attacks-wrap', title: 'What can go wrong' },
  { id: 'scope-panel', title: 'What this demo is, and is not' },
  { id: 'challenge', title: 'Challenge' },
];

export function renderExhibitStrip(exhibits: StripExhibit[] = STRIP_EXHIBITS): string {
  const items = exhibits
    .map(
      (exhibit, i) =>
        `<li><a class="exhibit-strip-item" href="#${exhibit.id}"><span class="exhibit-strip-num" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span> ${exhibit.title}</a></li>`,
    )
    .join('\n      ');
  return `<nav class="exhibit-strip" aria-label="Exhibits">
    <ol role="list">
      ${items}
    </ol>
  </nav>`;
}

const isHidden = (el: HTMLElement): boolean => el.hasAttribute('hidden') || el.classList.contains('hidden');

/**
 * Make every link of the strip reach its exhibit, and mark the link of the part being read.
 *
 * The exhibits are drawn by this script after the page opens, so a link such as #flow named nothing when the
 * browser first read it: go there now that they exist. Ticket inspector, the replay panel, Encryption type and
 * What can go wrong belong to the Kerberos scenario alone and are hidden in the others, so a link to one of them
 * first runs that scenario.
 * The Challenge is left to src/main.ts, which already keeps a link to it in view.
 */
export function wireExhibitStrip(strip: HTMLElement, showKerberos: () => Promise<void>): void {
  const links = [...strip.querySelectorAll<HTMLAnchorElement>('a.exhibit-strip-item')];
  const targets = links.map((link) => document.getElementById(link.hash.slice(1)));

  const markCurrent = (): void => {
    // A part is current from the moment its top reaches the line just under the sticky top bar. Above the first
    // exhibit, where the strip itself is in view, the mark stays on the part that was read last.
    let current = -1;
    targets.forEach((target, i) => {
      if (target && !isHidden(target) && target.getBoundingClientRect().top <= 100) current = i;
    });
    if (current < 0) return;
    links.forEach((link, i) => {
      if (i === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };

  const reach = async (target: HTMLElement): Promise<void> => {
    if (isHidden(target)) await showKerberos();
    // The replay panel stays hidden when the clock is skewed so far that the service refused the login: go to the
    // message flow, which says why.
    const shown = isHidden(target) ? document.getElementById('flow') : target;
    if (!shown || isHidden(shown)) return;
    shown.scrollIntoView({ block: 'start' });
    markCurrent();
  };

  strip.addEventListener('click', (event) => {
    const link = (event.target as Element).closest<HTMLAnchorElement>('a.exhibit-strip-item');
    const target = link ? document.getElementById(link.hash.slice(1)) : null;
    // A visible exhibit: the browser follows the link itself.
    if (!link || !target || !isHidden(target)) return;
    event.preventDefault();
    history.pushState(null, '', link.hash);
    void reach(target);
  });

  const linked = targets.find((target) => target && target.id !== 'challenge' && `#${target.id}` === location.hash);
  if (linked) {
    // The self-check above the exhibits can still be filling in, and that moves them down. Keep the linked
    // exhibit in view for a few seconds, until the visitor does something else.
    let keep = true;
    const exhibits = new ResizeObserver(() => {
      if (keep && !isHidden(linked)) linked.scrollIntoView({ block: 'start' });
    });
    const stop = (): void => {
      keep = false;
      exhibits.disconnect();
    };
    for (const input of ['wheel', 'touchmove', 'keydown', 'pointerdown']) {
      window.addEventListener(input, stop, { passive: true, once: true });
    }
    void reach(linked).then(() => {
      const app = document.getElementById('app');
      if (keep && app) exhibits.observe(app);
      setTimeout(stop, 3_000);
    });
  }

  markCurrent();
  window.addEventListener('scroll', markCurrent, { passive: true });
}
