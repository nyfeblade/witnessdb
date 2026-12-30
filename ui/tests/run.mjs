import { testReview } from './review.mjs';
import { testTopics } from './topics.mjs';
import { testImport } from './import-trace.mjs';
import { chromium } from 'playwright-core';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { strict as assert } from 'node:assert';
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
const server = spawn(process.execPath, ['serve.mjs'], { env: { ...process.env, PORT: '0' } });
const [data] = await once(server.stdout, 'data');
const url = data.toString().trim().split(' ').at(-1);
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH || undefined }).catch((e) => {
  server.kill();
  throw e;
});
const errors = [];
const page = await browser.newPage({
  viewport: { width: 1440, height: 900 },
  permissions: ['clipboard-read', 'clipboard-write'],
});
page.setDefaultTimeout(3500);
page.on('pageerror', (err) => {
  console.log(err.stack);
  errors.push(err.message);
});
const $ = (selector) => page.locator(selector);
const btn = (name, parent = page) => parent.getByRole('button', { name, exact: true });
const click = (name, parent) => btn(name, parent).click();
const nav = (name) => click(name, $('nav'));
const modal = (name) => click(name, $('dialog'));
const esc = () => page.keyboard.press('Escape');
const text = (sel) => $(sel).innerText();
const row = (id) => $('[data-row="' + id + '"]');
const key = (k) => page.keyboard.press(k);
const command = async (q) => {
  await key('Control+k');
  await $('.palette input').fill(q);
  await key('Enter');
};
const open = async (id) => {
  if (await row(id).count()) await row(id).click();
  else await command(id);
};
const ready = () =>
  page.waitForFunction(() => document.querySelector('.local')?.textContent === 'Local-first');
const reload = async () => {
  await ready();
  await page.reload();
  await ready();
};
async function agentMarks(selector) {
  const marks = await $(selector + ' img.agent-mark').evaluateAll(async (nodes) =>
    Promise.all(
      nodes.map(async (img) => {
        await img.decode();
        return [img.dataset.agent, img.naturalWidth > 0 && img.src.startsWith('data:image/svg+xml')];
      }),
    ),
  );
  assert.deepEqual(Object.fromEntries(marks), { Codex: true, 'Claude Code': true, Cursor: true });
}
const option = (name) => click(name, $('.popover'));
const workspace = async (name) => {
  await nav('Workspace');
  await option(name);
};
const verdict = async (action, note) => {
  await click(action);
  await $('dialog textarea[name=reason]').fill(note);
  await modal('Mark ' + action.toLowerCase());
};
try {
  await page.goto(url);
  await ready();
  assert.equal(await text('.feed h1'), 'Review');
  assert.equal(await $('.nav-items button').count(), 4);
  assert.equal(await $('nav .tree').count(), 0);
  assert.equal(await $('.tree').count(), 0);
  await $('.view-as').click();
  assert.equal(await $('.popover .tree button').count(), 5);
  await agentMarks('.agent-picker');
  await esc();
  assert.equal(await $('.tree').count(), 0);
  assert.ok(await $('.view-as').evaluate((el) => el === document.activeElement));
  assert.equal(await text('.branch code'), 'main');
  assert.equal(await $('.branch button').count(), 0);
  assert.equal(await $('.change').count(), 5);
  assert.equal(await $('.change.active').getAttribute('data-row'), 'A-0001');
  assert.equal(await text('.code-diff del'), 'All');
  assert.equal(await text('.code-diff ins'), 'Enterprise');
  assert.equal(await $('.ripple').count(), 4);
  assert.equal(await $('.signals dd').count(), 4);
  assert.deepEqual(await $('.signals dd').allInnerTexts(), ['Verified', 'Stale', 'Resolved', 'Active']);
  assert.equal(await btn('Promote').isDisabled(), true);
  for (const kind of ['Derived', 'Structural', 'Empirical'])
    assert.ok((await text('.ripples')).includes(kind));
  await click('Split diff');
  await $('.split').waitFor();
  assert.equal(await $('html').getAttribute('data-theme'), 'graphite');
  await click('Light theme');
  await reload();
  assert.equal(await $('html').getAttribute('data-theme'), 'light');
  await $('.view-as').click();
  await agentMarks('.agent-picker');
  await esc();
  await key('Control+k');
  await $('.palette input').fill('view as');
  await agentMarks('.palette');
  assert.deepEqual(await $('.palette .option .cut').allTextContents(), [
    'View as All agents',
    'View as Codex',
    'View as Claude Code',
    'View as Cursor',
  ]);
  await key('ArrowDown');
  await key('Enter');
  assert.equal(await text('.view-as'), 'Codex');
  await command('view as all agents');
  assert.equal(await text('.view-as'), 'All agents');
  await $('.split').waitFor();
  await click('Graphite Dark');
  await click('Unified diff');
  await key('j');
  assert.equal(await $('.active.change').getAttribute('data-row'), 'A-0006');
  await key('k');
  await $('.ripple').last().click();
  assert.equal(await text('.file-meta .type'), 'Empirical');
  await $('.upstream').click();
  await click('Proof');
  await $('.seal summary').click();
  assert.match(await text('.seal>code'), /^[a-f0-9]{64}$/);
  await click('Source claim');
  await open('A-0006');
  assert.equal(await text('.difference'), 'Contradiction');
  await key('/');
  await page.keyboard.type('feature/auth');
  assert.equal(await $('.change').count(), 1);
  await esc();
  assert.equal(await $('.change').count(), 5);
  await nav('Topics');
  assert.equal(await $('.change').count(), 21);
  for (const [id, kind, diff] of [
    ['A-0001', 'Direct', 'Version change'],
    ['A-0002', 'Derived'],
    ['A-0003', 'Direct', 'Branch difference'],
    ['A-0005', 'Declared'],
    ['A-0006', 'Direct', 'Contradiction'],
    ['A-0009', 'Empirical', 'Environment difference'],
    ['A-0012', 'Structural'],
  ]) {
    await open(id);
    assert.equal(await text('.file-meta .type'), kind);
    if (diff) assert.equal(await text('.difference'), diff);
  }
  await nav('History');
  await $('.snapshot').waitFor();
  assert.match(await text('main'), /Ephemeral run/);
  await $('.snapshot .asset').first().click();
  assert.match(await text('.inspector-head'), /Commit/);
  assert.equal(await $('.actions').count(), 0);
  await click('Open current claim');
  assert.equal(await text('.feed h1'), 'All topics');
  console.log(
    'PASS  Review, navigation, themes, diff modes, affected claims, four axes, commits and swarm runs',
  );
  await nav('Recall');
  assert.equal(await $('.report tbody tr').count(), 5);
  const tokenCounts = await $('.report tbody tr td:last-child').allInnerTexts();
  const sum = tokenCounts.reduce((a, b) => a + Number(b), 0);
  assert.ok(sum > 0 && sum <= 1200);
  assert.equal(await text('.report tfoot td:last-child'), sum + ' / 1200 tokens');
  await click('Copy recall receipt');
  const receipt = JSON.parse(await page.evaluate(() => navigator.clipboard.readText()));
  assert.equal(receipt.entries.length, 21);
  assert.equal(receipt.entries.filter((e) => e.decision === 'Stale excluded').length, 5);
  assert.ok(
    receipt.entries.filter((e) => e.decision !== 'Included').every((e) => !e.payload && e.tokens === 0),
  );
  await testImport(page, receipt);
  await $('.report .tabs button').last().click();
  assert.equal(await $('.report .asset').count(), 5);
  await page.getByLabel('Token budget').selectOption('400');
  assert.ok(parseInt(await text('.report tfoot td:last-child')) <= 400);
  await $('.report .tabs button').last().click();
  await $('.report .asset').first().click();
  await $('.signals .stale').waitFor();
  await command('Recall');
  await $('.report').waitFor();
  console.log('PASS  local estimate, budget changes and links back to claims');
  await nav('Topics');
  await click('Filter claims');
  await $('select[name=scope]').selectOption('artery/subproject/billing');
  await $('select[name=agent]').selectOption('Cursor');
  await $('select[name=health]').selectOption('disputed');
  await modal('Apply filters');
  assert.equal(await $('.change').count(), 1);
  await click('Save filters');
  await $('dialog input').fill('Investigate TTL');
  await modal('Create');
  await nav('Topics');
  await click('All topics');
  await option('Investigate TTL');
  assert.equal(await $('.change').count(), 1);
  await nav('Review');
  await open('A-0007');
  await click('Promote');
  await modal('Promote memory');
  assert.match(await text('.identity'), /artery/);
  assert.match(await text('.signals'), /Edited/);
  assert.equal(await $('.change').count(), 22);
  await nav('Review');
  assert.equal(await row('A-0007').count(), 0);
  await open('A-0014');
  await key('a');
  await modal('Accept');
  assert.equal(await row('A-0014').count(), 0);
  await open('A-0001');
  await verdict('Refuted', 'Free tier is no longer covered.');
  await nav('Topics');
  await open('A-0001');
  assert.match(await text('.signals'), /Refuted/);
  await open('A-0004');
  await key('e');
  await $('textarea').fill('Use pnpm in every package.');
  await key('Enter');
  await reload();
  assert.match(await text('.assertion'), /every package/);
  await click('Claim history');
  await click('Restore wording');
  assert.match(await text('.assertion'), /workspace packages/);
  await click('Source');
  await $('.path').click();
  await click('Update source');
  await $('textarea[name=body]').fill('Use pnpm in all packages.');
  await modal('Save revision');
  await $('.asset').first().click();
  assert.match(await text('.signals'), /Stale/);
  await verdict('Still backed', 'Confirmed the latest revision.');
  assert.match(await text('.signals'), /Declared[\s\S]*Current/);
  await click('Claim actions');
  await option('Recheck memory…');
  await modal('Disputed');
  await $('dialog textarea[name=reason]').fill('Conflicting instructions.');
  await modal('Mark disputed');
  assert.match(await text('.signals'), /Disputed/);
  console.log('PASS  filters, saved selections, promotion, proposals, corrections, revisions and verdicts');
  await open('A-0008');
  await key('e');
  assert.equal(await $('.editing').count(), 0);
  await $('.view-as').click();
  await $('.stack-switch').click();
  await option('Isolated Session…');
  await modal('Create & switch');
  assert.equal(await $('.change').count(), 0);
  await key('Control+k');
  await $('.palette input').fill('refund');
  assert.equal(await $('.results .option').count(), 0);
  await esc();
  await workspace('Sources');
  assert.equal(await $('.change').count(), 0);
  await nav('History');
  assert.equal(await $('.change').count(), 0);
  await nav('Topics');
  await nav('New memory');
  assert.equal(await $('dialog .memory-options').evaluate((el) => el.open), false);
  await $('dialog .memory-options summary').click();
  assert.equal(await $('dialog input[name=agent]').inputValue(), 'You');
  await $('dialog .memory-options summary').click();
  await $('textarea[name=text]').fill('Preserve this session only.');
  await modal('Add memory');
  await click('Claim actions');
  await option('Move to trash');
  await modal('Move to trash');
  await workspace('Trash');
  await click('Restore claim');
  assert.equal(await $('.change').count(), 1);
  await workspace('Setup & Skills');
  const json = JSON.parse(await text('.snippet pre'));
  assert.deepEqual(Object.keys(json.mcpServers), ['witness-session']);
  await click('Copy config');
  assert.deepEqual(JSON.parse(await page.evaluate(() => navigator.clipboard.readText())), json);
  await click('SKILL.md');
  assert.match(await text('.snippet pre'), /Isolated Session/);
  assert.doesNotMatch(await text('.snippet pre'), /witness-global/);
  await $('.view-as').click();
  await $('.stack-switch').click();
  await option('Multi-Agent Shared');
  assert.match(await text('.snippet pre'), /witness-global/);
  await click('Harness config');
  const cfg = JSON.parse(await text('.snippet pre')).mcpServers;
  assert.equal(Object.keys(cfg).length, 5);
  assert.equal(cfg['witness-global'].command, 'node');
  assert.equal(cfg['witness-project'].args.at(-1), 'mcp');
  await click('Read adapter');
  assert.match(await text('.snippet pre'), /trace_lineage/);
  await page.getByLabel('Harness format').selectOption('Codex TOML');
  await click('Harness config');
  assert.match(await text('.snippet pre'), /mcp_servers.witness-global/);
  await page.getByLabel('Harness format').selectOption('Stdio commands');
  assert.match(await text('.snippet pre'), /--role/);
  await click('Paths');
  await $('input[name=root]').fill('/test/workspace');
  await modal('Save');
  assert.match(await text('.snippet pre'), /test\/workspace/);
  await $('.project').click();
  await option('openweld');
  await key('Control+k');
  await $('.palette input').fill('view as');
  assert.deepEqual(await $('.results h5').allTextContents(), ['Agents']);
  await esc();
  assert.equal(await $('.empty').count(), 1);
  await click('Browse topics');
  assert.equal(await $('.memories').count(), 1);
  assert.equal(await $('.actions').count(), 0);
  await click('Find memory (/)');
  await $('.lookup input').fill('replay');
  await esc();
  await $('.view-as').click();
  await $('.view-as').click();
  assert.equal(await $('.agent-picker').count(), 0);
  assert.equal(await $('.change').count(), 8);
  await open('A-0021');
  await $('.proof-link code').waitFor();
  const prefix = await text('.proof-link code');
  const signature = await $('.proof-mark path').getAttribute('d');
  assert.ok(signature.length > 0);
  await click('Copy quote');
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), await text('.citation-text pre'));
  await click('Inspect local proof');
  assert.ok(await $('.seal>code').isVisible());
  await $('.seal .proof-mark').waitFor();
  assert.equal((await text('.seal>code')).slice(0, 8), prefix);
  assert.equal(await $('.proof-mark path').getAttribute('d'), signature);
  await click('Source');
  await key('f');
  assert.ok((await $('.feed').isHidden()) && (await $('nav').isHidden()));
  await key('j');
  assert.notEqual(await text('.copy-id code'), 'A-0021');
  await key('k');
  assert.equal(await text('.copy-id code'), 'A-0021');
  await key('e');
  await $('textarea').fill('Draft in focus');
  await esc();
  assert.equal(await $('.editing').count(), 0);
  assert.ok(await $('.feed').isHidden());
  await esc();
  assert.ok((await $('.feed').isVisible()) && (await $('nav').isVisible()));
  await btn('Edit claim').hover();
  await $('.tip').waitFor();
  assert.equal(await text('.tip kbd'), 'E');
  await page.mouse.move(3, 3);
  await $('.tip').waitFor({ state: 'hidden' });
  console.log(
    'PASS  quote copy, proof fingerprint, keyboard hints, focus mode, navigation and draft cancellation',
  );
  await $('.view-as').click();
  await option('Edit scope stack');
  await page.getByLabel('Project access', { exact: true }).selectOption('R');
  await modal('Save changes');
  await reload();
  await $('.view-as').click();
  assert.equal(await $('.tree .access').nth(1).innerText(), 'R');
  await esc();
  assert.ok(!(await text('main')).includes('Stripe'));
  console.log(
    'PASS  read-only, isolation, create, trash, restore, setup, repo switching and persisted mounts',
  );
  await testTopics(browser, url);
  await testReview(browser, url);
  await page.goto(pathToFileURL(resolve('index.html')).href);
  await $('.code-diff').waitFor();
  await open('A-0001');
  for (const width of [1440, 1280, 1100, 1040, 900, 768, 390]) {
    await page.setViewportSize({ width, height: 800 });
    const bad = await page.evaluate(() =>
      [
        ...document.querySelectorAll(
          'main,.app,.feed,.feed-scroll,.rail,.actions,.inspect-scroll,.code-diff,.proof-tabs',
        ),
      ]
        .filter((el) => el.scrollWidth > el.clientWidth + 2)
        .map((el) => el.className),
    );
    assert.deepEqual(bad, [], 'Overflow at ' + width + 'px ' + bad);
  }
  await click('Back to list');
  await $('.feed').waitFor();
  assert.deepEqual(errors, []);
  console.log('PASS  offline file launch and seven viewport sizes');
  const binary = resolve(process.env.WITNESS_BIN || '../target/release/witness');
  if (existsSync(binary)) {
    mkdirSync('.work', { recursive: true });
    const path = mkdtempSync('.work/test-mcp-');
    try {
      const input =
        ['initialize', 'tools/list', 'list_gaps', 'assert_fact', 'wql', 'ingest_source', 'branch_op']
          .map((name, id) =>
            JSON.stringify({
              jsonrpc: '2.0',
              method: id < 2 ? name : 'tools/call',
              id,
              params: id < 2 ? {} : { name, arguments: {} },
            }),
          )
          .join('\n') + '\n';
      const pipe = spawnSync(
        process.execPath,
        ['src/witness-read.mjs', binary, resolve(path, 'memory.witnessdb')],
        { input, timeout: 6000, encoding: 'utf8' },
      );
      assert.equal(pipe.status, 0, pipe.stderr);
      const results = pipe.stdout
        .trim()
        .split('\n')
        .map((s) => JSON.parse(s))
        .sort((a, b) => a.id - b.id);
      assert.deepEqual(results[1].result.tools.map((t) => t.name).sort(), [
        'aggregate',
        'ask',
        'get',
        'list_gaps',
        'trace_lineage',
      ]);
      assert.equal(results[2].result.isError, false);
      assert.equal(results.length, 7);
      for (const blocked of results.slice(3)) assert.equal(blocked.error.code, -32601);
      console.log('PASS  real Witness MCP tool discovery, read and write boundaries');
    } finally {
      rmSync(path, { recursive: true, force: true });
    }
  } else console.log('SKIP  MCP smoke test requires WITNESS_BIN');
} catch (e) {
  console.error(errors, (await text('body')).slice(-360));
  throw e;
} finally {
  await browser.close();
  server.kill();
}
