import { expect, test } from '@playwright/test';

for (const width of [1280, 390, 320]) {
  test(`reading and default controls fit at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('./');
    const reading = page.locator('#further-reading');
    await expect(reading).toBeVisible();
    expect(await reading.evaluate((el) => el.closest('main, details, [hidden]'))).toBeNull();
    await expect(reading.locator('a[href^="https://doi.org/"]')).toHaveCount(2);
    for (const selector of ['#scenario', '#run', '.swim']) {
      const control = page.locator(selector).first();
      await expect(control).toBeVisible();
      const box = await control.boundingBox();
      expect(box).not.toBeNull();
      expect(box!.x).toBeGreaterThanOrEqual(0);
      expect(box!.x + box!.width).toBeLessThanOrEqual(width + 1);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
  });
}
