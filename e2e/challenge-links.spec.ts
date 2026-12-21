import { expect, test, type Page } from '@playwright/test';

/**
 * This lab fills in its exhibits after the page has opened, and that moves everything below them.
 * A link to the Challenge must still show the Challenge once the page is complete.
 */

/** The message flow and the self-check are the two parts that are filled in late. */
async function pageIsComplete(page: Page): Promise<void> {
  await expect(page.locator('#flow .swim').first()).toBeAttached();
  await expect(page.locator('#selfcheck .check').first()).toBeAttached();
}

const heading = (page: Page) => page.locator('#challenge h2').first();

for (const [name, width] of [['desktop', 1280], ['phone', 380]] as const) {
  test(`links to the Challenge still show it when the page is complete (${name})`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await page.goto('./#challenge');
    await pageIsComplete(page);
    await expect(heading(page)).toBeInViewport();

    await page.locator('#student-share').click();
    const share = new URL(await page.locator('#student-share-link').inputValue()).hash;
    for (const link of ['#attack-challenge', '#student-adversary', share]) {
      const other = await page.context().newPage();
      await other.goto(`./${link}`);
      await pageIsComplete(other);
      await expect(heading(other), link.slice(0, 20)).toBeInViewport();
      await other.close();
    }
  });
}

test('a visitor who scrolls away from the Challenge is not pulled back', async ({ page }) => {
  /** The scroll position after the page has been drawn twice, so after everything that follows a new layout. */
  const position = (): Promise<number> => page.evaluate(() => new Promise<number>((resolve) => {
    requestAnimationFrame(() => requestAnimationFrame(() => resolve(window.scrollY)));
  }));
  const height = (): Promise<number> => page.locator('#app').evaluate((node) => node.clientHeight);

  await page.goto('./#challenge');
  await pageIsComplete(page);
  expect(await position()).toBeGreaterThan(0);
  await page.mouse.wheel(0, -100_000);
  await expect.poll(position).toBe(0);

  // The Kerberos scenario adds more exhibits, so everything below them moves again.
  const before = await height();
  await page.locator('#scenario').selectOption('kerberos');
  await expect.poll(height).toBeGreaterThan(before);
  expect(await position()).toBe(0);
});
