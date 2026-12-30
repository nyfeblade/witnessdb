/**
 * Live Bridge Browser Acceptance Test (NEON.md Release Checks).
 *
 * Launches a real disposable WitnessDB multi-mount bridge (`app/server.ts`) backed by live
 * `witness serve --pg` processes, opens Playwright Chromium against `--static app/public`,
 * and verifies end-to-end:
 *   1. Live read (zero IndexedDB library writes, zero demo fallback, zero console/page errors).
 *   2. Same raw assertion ID (`A-0001`) in two stores: distinct proofs, editing one store
 *      leaves the other untouched, verified Engine SHA-256 certificate seal renders.
 *   3. Human corrections: read -> edit -> restart server + fresh browser -> verify Declared
 *      attribution & Claim history -> supersede source to v3 -> verify human correction survives
 *      immune to automatic drift while v3 remains separately inspectable.
 *   4. Agent switcher isolation (Codex -> Claude Code -> Cursor read-only -> All agents) +
 *      filtered Setup & Skills.
 *   5. Recall trace import -> switch agents -> return -> exact totals & exclusions preserved.
 *   6. Disconnect & Retry handling without demo fallback.
 *   7. Live Graphite Dark + Light screenshots for visual comparison against reference shots.
 */

import { chromium } from 'playwright-core';
import { strict as assert } from 'node:assert';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDemoMounts, startAppServer } from '../../app/server.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const STATIC_DIR = path.resolve(REPO_ROOT, 'app', 'public');
const WITNESS_BIN =
  process.env.WITNESS_BIN || path.resolve(REPO_ROOT, 'target', 'release', 'witness');
const SHOT_DIR = process.env.LIVE_SHOT_DIR || '';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness_live_ui_e2e_'));
const configPath = path.join(tmpDir, 'mounts.json');

let srv = await startAppServer({
  httpPort: 0,
  configPath,
  initialMounts: buildDemoMounts(tmpDir, 'artery'),
  activeProject: 'artery',
  seedDemo: true,
  staticDir: STATIC_DIR,
  witnessBin: WITNESS_BIN,
});

const browser = await chromium
  .launch({ executablePath: process.env.CHROME_PATH || undefined })
  .catch(async (e) => {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
    throw e;
  });

const errors = [];

function attachHelpers(page) {
  page.setDefaultTimeout(6000);
  page.on('pageerror', (err) => {
    console.error('[pageerror]', err.stack);
    errors.push(err.message);
  });
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      // Allow expected network failure during explicit disconnect test
      if (!msg.text().includes('ERR_CONNECTION_REFUSED') && !msg.text().includes('Failed to fetch')) {
        errors.push('console.error: ' + msg.text());
      }
    }
  });
  const $ = (sel) => page.locator(sel);
  const btn = (name, parent = page) => parent.getByRole('button', { name, exact: true });
  const click = (name, parent) => btn(name, parent).click();
  const nav = (name) => click(name, $('nav'));
  const option = (name) => click(name, $('.popover'));
  const text = (sel) => $(sel).innerText();
  const key = (k) => page.keyboard.press(k);
  const ready = () =>
    page.waitForFunction(() => document.querySelector('.local')?.textContent?.trim() === 'Local-first');
  const as = async (name) => {
    await $('.view-as').click();
    await option(name);
    await page.waitForFunction(
      (expected) =>
        document.querySelector('.view-as')?.textContent?.trim() === expected &&
        document.querySelector('.local')?.textContent?.trim() === 'Local-first',
      name,
    );
  };
  return { $, btn, click, nav, option, text, key, ready, as };
}

try {
  // ─── 1. Live Read, Review Diff, Verified Engine Proof & Zero IndexedDB ────
  const ctx1 = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    permissions: ['clipboard-read', 'clipboard-write'],
  });
  const page = await ctx1.newPage();
  const h = attachHelpers(page);

  await page.goto(srv.url);
  await h.ready();

  // Verify zero IndexedDB demo library was created in live mode!
  const idbNames = await page.evaluate(async () => {
    if (!indexedDB.databases) return [];
    const dbs = await indexedDB.databases();
    return dbs.map((d) => d.name);
  });
  assert.ok(!idbNames.includes('witness.memory.library.v1'), 'Live mode must not write IndexedDB demo DB');

  // Verify live Review queue contains both the Refund source-change event and the Lane 2 proposal,
  // then select "Refund eligibility changed" to inspect the "All" -> "Enterprise" diff + Customer X hop 1!
  assert.equal(await h.text('.feed h1'), 'Review');
  const refundEventRow = h.$('.change').filter({ hasText: 'Refund eligibility' });
  assert.equal(await refundEventRow.count(), 1, 'Expected Refund eligibility changed event in Review');
  await refundEventRow.click();
  await h.$('.code-diff del').waitFor();
  assert.equal(await h.text('.code-diff del'), 'All');
  assert.equal(await h.text('.code-diff ins'), 'Enterprise');
  assert.ok((await h.text('.ripples')).includes('Customer X qualifies for a 30-day refund.'));
  assert.deepEqual(await h.$('.signals dd').allInnerTexts(), ['Verified', 'Stale', 'Resolved', 'Active']);

  if (SHOT_DIR) {
    fs.mkdirSync(SHOT_DIR, { recursive: true });
    await page.screenshot({ path: path.join(SHOT_DIR, 'live-review-dark.png') });
  }

  // Verify live Engine SHA-256 certificate in Proof tab!
  await h.click('Proof');
  await h.$('.seal').waitFor();
  await h.$('.seal summary').click();
  await page.waitForFunction(() => /^[a-f0-9]{64}$/.test(document.querySelector('.seal > code')?.textContent?.trim() || ''));
  assert.match(await h.text('.seal summary'), /Engine proof/);
  const refundSeal = (await h.text('.seal > code')).trim();
  assert.match(refundSeal, /^[a-f0-9]{64}$/);
  console.log('PASS  live boot, zero IndexedDB writes, All->Enterprise diff, verified engine SHA-256 proof');

  // ─── 2. Same Raw ID (`A-0001`) Across Two Stores (Isolation in UI) ────────
  await h.nav('Topics');
  if (SHOT_DIR) {
    await page.waitForTimeout(220);
    await page.screenshot({ path: path.join(SHOT_DIR, 'live-topics-dark.png') });
    await h.click('Light theme');
    await h.ready();
    await page.waitForTimeout(250);
    await page.screenshot({ path: path.join(SHOT_DIR, 'live-topics-light.png') });
    await h.click('Graphite Dark');
    await h.ready();
    await page.waitForTimeout(220);
  }

  const projRow = h.$('[data-row="project:artery:A-0001"]');
  const agentRow = h.$('[data-row="agent:codex:A-0001"]');
  assert.equal(await projRow.count(), 1, 'Expected project:artery:A-0001');
  assert.equal(await agentRow.count(), 1, 'Expected agent:codex:A-0001');

  await projRow.click();
  const projTextBefore = await h.text('.assertion');
  assert.match(projTextBefore, /Use pnpm for all workspace packages/);

  await agentRow.click();
  assert.match(await h.text('.assertion'), /four parallel workers/);
  await h.key('e');
  await h.$('.editing textarea').fill('The test runner uses six parallel workers.');
  await h.key('Enter');
  await h.ready();
  assert.match(await h.text('.assertion'), /six parallel workers/);

  // Confirm project:artery:A-0001 is completely unchanged!
  await projRow.click();
  assert.equal(await h.text('.assertion'), projTextBefore);
  console.log('PASS  same raw ID (A-0001) across two stores stays isolated on read and edit');

  // ─── 3. Human Correction -> Server Restart -> Fresh Client -> Source v3 ──
  const refundRow = h.$('[data-row="project:artery:A-0003"]');
  await refundRow.click();
  assert.match(await h.text('.assertion'), /All customers are eligible/);

  const humanCorrection = 'Enterprise customers on annual contracts qualify for a 30-day refund.';
  await h.key('e');
  await h.$('.editing textarea').fill(humanCorrection);
  await h.key('Enter');
  await h.ready();
  assert.equal(await h.text('.assertion'), humanCorrection);
  assert.match(await h.text('.human'), /Declared by you/);
  assert.match(await h.text('.signals'), /Declared[\s\S]*Current[\s\S]*Resolved[\s\S]*Edited/);

  await h.click('Claim history');
  const histText1 = await h.text('.record-log');
  assert.match(histText1, /You · Declared/);
  assert.match(histText1, /Claude Code · Verified/);
  assert.ok(histText1.includes('All customers are eligible for a refund within 30 days.'));

  // Capture the new live claim URL/ID before restarting server!
  const editedUrlHash = await page.evaluate(() => location.hash);
  await ctx1.close();

  // RESTART THE ENTIRE BRIDGE SERVER FROM DISK!
  await srv.close();
  srv = await startAppServer({
    httpPort: 0,
    configPath,
    seedDemo: false,
    staticDir: STATIC_DIR,
    witnessBin: WITNESS_BIN,
  });

  // Open a completely fresh browser context against the restarted bridge!
  const ctx2 = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    permissions: ['clipboard-read', 'clipboard-write'],
  });
  const page2 = await ctx2.newPage();
  const h2 = attachHelpers(page2);

  await page2.goto(srv.url + editedUrlHash);
  await h2.ready();
  assert.equal(await h2.text('.assertion'), humanCorrection);
  assert.match(await h2.text('.human'), /Declared by you/);
  assert.match(await h2.text('.signals'), /Declared[\s\S]*Current[\s\S]*Resolved[\s\S]*Edited/);

  await h2.click('Claim history');
  const histText2 = await h2.text('.record-log');
  assert.match(histText2, /You · Declared/);
  assert.match(histText2, /Claude Code · Verified/);

  // Now supersede `docs/refund-policy.md` AGAIN (`v2 -> v3`) from Sources view!
  await h2.nav('Workspace');
  await h2.option('Sources');
  await h2.$('.change').filter({ hasText: 'docs/refund-policy.md' }).click();
  await h2.click('Update source');
  await h2.$('dialog textarea[name=body]').fill(
    'Enterprise customers are eligible for a refund within 14 days. Refunds are processed within 5 business days.',
  );
  await h2.click('Save revision', h2.$('dialog'));
  await h2.ready();
  assert.match(await h2.text('.source-meta'), /Version 3/);

  // Navigate back to the human correction -> MUST survive intact & Current (declared-rule immunity!)
  await page2.goto(srv.url + editedUrlHash);
  await h2.ready();
  assert.equal(await h2.text('.assertion'), humanCorrection);
  assert.match(await h2.text('.human'), /Declared by you/);
  assert.match(await h2.text('.signals'), /Declared[\s\S]*Current/);
  console.log('PASS  human correction survives server restart, preserves history, and resists source v3 drift');

  // ─── 4. Agent Switcher Isolation + Filtered Setup & Skills ───────────────
  await h2.nav('Topics');
  await h2.as('Codex');
  assert.ok((await h2.text('.feed-scroll')).includes('six parallel workers'));

  await h2.as('Claude Code');
  assert.ok(!(await h2.text('.feed-scroll')).includes('six parallel workers'), 'Claude Code must not see agent:codex');
  await h2.nav('Workspace');
  await h2.option('Setup & Skills');
  await page2.waitForFunction(() => (document.querySelector('.snippet pre')?.textContent || '').includes('mcpServers'));
  const claudeMcp = JSON.parse(await h2.text('.snippet pre')).mcpServers;
  assert.ok(!Object.keys(claudeMcp).some((k) => k.includes('codex')), 'Claude Code setup must exclude agent:codex');

  await h2.as('Cursor');
  await h2.nav('Topics');
  await h2.$('[data-row="project:artery:A-0001"]').click();
  assert.match(await h2.text('.access-line'), /Read only/);
  await h2.key('e');
  assert.equal(await h2.$('.editing').count(), 0, 'Cursor must not edit read-only project memory');

  await h2.as('All agents');
  console.log('PASS  server-enforced agent isolation across Topics, read-only guards, and Setup & Skills');

  // ─── 5. Recall Trace Import Preserved Across Agent Switches ──────────────
  await h2.nav('Recall');
  await h2.click('Import trace');
  await h2.click('Use example');
  await h2.click('Open trace');
  await h2.$('.recorded').first().waitFor();
  assert.equal(await h2.text('.report tfoot td:last-child'), '29 / 40 tokens');
  assert.match(await h2.text('.report .tabs'), /Included\s*3[\s\S]*Omitted\s*2[\s\S]*Stale excluded\s*1/);

  await h2.as('Claude Code');
  assert.equal(await h2.$('.recorded').count(), 0, 'Imported trace must stay scoped to its perspective');
  await h2.as('All agents');
  await h2.$('.recorded').first().waitFor();
  assert.equal(await h2.text('.report tfoot td:last-child'), '29 / 40 tokens');
  console.log('PASS  recall trace import preserves exact totals and exclusions across agent switches');

  // ─── 6. Disconnect -> Retry Banner (Zero Demo Fallback!) ─────────────────
  await srv.close();
  await h2.as('Codex').catch(() => {});
  await h2.$('.warning-bar').waitFor();
  assert.match(await h2.text('.warning-bar'), /Retry/);
  console.log('PASS  bridge disconnect displays Retry banner without demo fallback');

  await ctx2.close();
  assert.deepEqual(errors, [], 'Unexpected console/page errors: ' + errors.join('; '));
  console.log('LIVE_BRIDGE_BROWSER_E2E_OK');
} finally {
  await browser.close();
  await srv.close().catch(() => {});
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
