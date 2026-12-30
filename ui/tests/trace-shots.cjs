const { chromium } = require('playwright-core');
const { pathToFileURL } = require('node:url');
(async () => {
  const b = await chromium.launch();
  try {
    const page = await b.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
    page.setDefaultTimeout(2500);
    page.on('pageerror', (err) => console.error(err));
    await page.goto(pathToFileURL(process.cwd() + '/index.html').href + '#project=artery&view=receipt');
    const click = async (name) => page.getByRole('button', { name, exact: true }).click();
    const shot = async (name) => {
      await page.mouse.move(2, 2);
      await page.evaluate(() => document.fonts.ready);
      await page.evaluate(() => Promise.all(document.getAnimations().map((a) => a.finished.catch(() => {}))));
      await page.screenshot({ path: '.work/' + name + '.png', scale: 'css' });
      if (!name.startsWith('mobile')) await page.screenshot({ path: 'screenshots/' + name + '.png' });
    };
    await page.locator('.report').waitFor();
    await shot('receipt');
    await click('Import trace');
    await shot('import');
    await click('Use example');
    await click('Open trace');
    await page.locator('.recorded').first().waitFor();
    await shot('trace');
    await page.locator('.report .tabs button').nth(1).click();
    await page.locator('.recorded summary').first().click();
    await shot('omitted');
    await page.setViewportSize({ width: 390, height: 844 });
    await shot('mobile');
  } finally {
    await b.close();
  }
})();
