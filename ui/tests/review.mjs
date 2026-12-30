import { strict as assert } from 'node:assert';

export async function testReview(browser, url) {
  const p = await browser.newPage({
    viewport: { width: 1360, height: 824 },
    permissions: ['clipboard-read', 'clipboard-write'],
  });
  const errors = [];
  p.on('pageerror', (e) => errors.push(e.message));
  p.setDefaultTimeout(3500);
  const $ = (sel) => p.locator(sel),
    click = (name, parent = p) => parent.getByRole('button', { name, exact: true }).click();
  const text = (sel) => $(sel).innerText(),
    nav = (name) => click(name, $('nav')),
    key = (k) => p.keyboard.press(k);
  const as = async (name) => {
    await $('.view-as').click();
    await click(name, $('.popover'));
  };
  const save = () => p.waitForFunction(() => document.querySelector('.local')?.textContent === 'Local-first');
  const verdict = async (action) => {
    await click(action);
    await $('dialog textarea[name=reason]').fill('Read the revised policy and the supporting evidence.');
    await click('Mark ' + action.toLowerCase(), $('dialog'));
    await save();
  };
  const copy = async () => {
    await click('Copy recall receipt');
    return JSON.parse(await p.evaluate(() => navigator.clipboard.readText()));
  };
  try {
    await p.goto(url);
    await save();
    assert.equal(await text('.rail-link code'), '5');
    assert.equal(await $('.change').count(), 5);
    assert.match(await text('.active.change'), /4 affected/);
    await click('Show full source');
    assert.match(await text('.code-diff'), /original payment method/);
    await click('Show changed lines');
    assert.doesNotMatch(await text('.code-diff'), /original payment method/);
    for (const [name, count] of [
      ['Stale', 2],
      ['Conflicts', 1],
      ['Requests', 2],
      ['All', 5],
    ]) {
      await click(name, $('.queue-tabs'));
      assert.equal(await $('.change').count(), count);
    }
    await click('Find event (/)');
    await $('.lookup input').fill('customer x');
    assert.equal(await $('.change').count(), 1);
    assert.match(await text('.assertion'), /Customer X/);
    await key('Escape');
    await key(']');
    assert.match(await text('.file-meta'), /A-0002/);
    await key(']');
    assert.match(await text('.file-meta'), /A-0018/);
    await $('.upstream').first().click();
    assert.match(await text('.file-meta'), /A-0002/);
    await key('[');
    assert.match(await text('.file-meta'), /A-0001/);
    await as('Codex');
    await $('.recall-link').click();
    assert.match(await text('.report .asset.pressed'), /A-0001[\s\S]*Source changed/);
    await nav('Review');
    await $('.view-as').click();
    await click('Access details');
    assert.match(await text('dialog'), /pnpm --offline/);
    await $('.override-link').click();
    assert.match(await text('.assertion'), /--offline/);
    assert.equal(await $('[data-row="A-0004"]').count(), 0);
    await $('.access-line summary').click();
    assert.match(await text('.access-line'), /workspace packages/);
    await nav('Recall');
    const codex = await copy();
    const rule = codex.entries.find((e) => e.id === 'A-0004');
    assert.equal(rule.decision, 'Omitted');
    assert.match(rule.why, /Overridden/);
    assert.equal(rule.tokens, 0);
    assert.equal(codex.agent, 'Codex');
    assert.ok(codex.entries.some((e) => e.payload?.context.includes('--offline')));
    await click('Import trace');
    await click('Use example');
    await click('Open trace');
    await $('.recorded').first().waitFor();
    await as('Claude Code');
    assert.equal(await $('.recorded').count(), 0);
    const claude = await copy();
    assert.equal(claude.agent, 'Claude Code');
    assert.equal(claude.entries.find((e) => e.id === 'A-0004').decision, 'Included');
    assert.equal(
      claude.entries.some((e) => ['A-0005', 'A-0009', 'A-0012', 'A-0016', 'A-0026'].includes(e.id)),
      false,
    );
    await as('Codex');
    await $('.recorded').first().waitFor();
    await as('Claude Code');
    await nav('Review');
    assert.equal(await $('.change').count(), 4);
    await $('.view-as').click();
    assert.equal(await $('.tree button').count(), 3);
    assert.equal(await text('.tree button:last-child .access'), 'R');
    await click('Access details');
    assert.equal(await $('.access-layer:disabled').count(), 2);
    await key('Escape');
    await nav('History');
    assert.doesNotMatch(await text('.feed-scroll'), /run-042|Staging API port|Local package installs/);
    await key('Control+k');
    await $('.palette input').fill('staging-check');
    assert.equal(await $('.results .option').count(), 0);
    await key('Escape');
    await nav('Workspace');
    await click('Setup & Skills', $('.popover'));
    const servers = JSON.parse(await text('.snippet pre')).mcpServers;
    assert.equal(Object.keys(servers).length, 3);
    assert.equal(servers['witness-subproject'].command, 'node');
    await as('Cursor');
    await nav('Review');
    assert.match(await text('.access-line'), /Inherited from artery · Read only/);
    await key('e');
    assert.equal(await $('.editing').count(), 0);
    assert.equal(await $('main .actions').getByText('Still backed').count(), 0);
    await click('Claim actions');
    assert.equal(await $('.popover').getByRole('button', { name: 'Pin memory' }).isDisabled(), true);
    await key('Escape');
    await p.reload();
    await save();
    assert.equal(await text('.view-as'), 'Cursor');
    await as('All agents');
    assert.equal(await $('.change').count(), 5);
    console.log(
      'PASS  agent perspectives, overrides, read-only claims, private sessions, history, filtered setup and trace isolation',
    );

    // Work through a complete source event, preserving each separate decision.
    await click('Edit claim');
    await $('.editing textarea').fill('Enterprise customers are eligible for a refund within 30 days.');
    await key('Enter');
    await save();
    await verdict('Still backed');
    assert.match(await text('.file-meta'), /A-0002/);
    assert.match(await text('.active.change'), /4 remaining/);
    await p.reload();
    await save();
    assert.equal(await text('.code-diff del'), 'All');
    assert.equal(await text('.code-diff ins'), 'Enterprise');
    await verdict('Refuted');
    assert.match(await text('.file-meta'), /A-0018/);
    await verdict('Refuted');
    assert.match(await text('.file-meta'), /Structural/);
    await verdict('Still backed');
    assert.match(await text('.file-meta'), /Empirical/);
    await verdict('Still backed');
    assert.equal(await $('.change').count(), 4);
    assert.equal(await $('[data-row="A-0001"]').count(), 0);
    await nav('Topics');
    await $('[data-row="A-0001"]').click();
    assert.match(await text('.signals'), /Declared[\s\S]*Current/);
    await click('Claim history');
    assert.match(await text('.record-log'), /All customers are eligible/);
    await click('Source');
    await $('.path').click();
    await click('Update source');
    await $('textarea[name=body]').fill('Enterprise customers are eligible for a refund within 14 days.');
    await click('Save revision', $('dialog'));
    await save();
    await nav('Review');
    assert.equal(await $('.change').count(), 5);
    assert.match(await text('.file-head'), /v2[\s\S]*v3/);
    assert.match(await text('.code-diff'), /14 days/);
    assert.match(await text('.assertion'), /30 days/);
    assert.match(await text('.signals'), /Declared[\s\S]*Stale/);
    assert.equal(await $('.ripple').count(), 2);
    assert.deepEqual(errors, []);
    console.log(
      'PASS  event search, claim traversal, independent verdicts, completed reviews, new revisions and preserved corrections',
    );
  } finally {
    await p.close();
  }
}
