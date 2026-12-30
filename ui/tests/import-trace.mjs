import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { encode } from 'gpt-tokenizer/encoding/cl100k_base';
export async function testImport(page, replay) {
  const $ = (selector) => page.locator(selector);
  const click = (name) => page.getByRole('button', { name, exact: true }).click();
  const tab = (n) => $('.report .tabs button').nth(n).click();
  const total = () => $('.report tfoot td:last-child').innerText();
  const source = () => $('.feed [data-row]:not([data-row="-1"])');
  const paste = async (text) => {
    await click('Import trace');
    await page.getByLabel('Paste trace').fill(text);
    await click('Open trace');
  };
  const example = JSON.parse(readFileSync('src/trace-example.json', 'utf8'));
  for (const item of example.entries) {
    assert.equal(encode(item.text).length, item.cost);
    assert.equal(item.tokens, item.decision === 'included' ? item.cost : 0);
  }
  const external = [];
  const watch = (req) => {
    if (new URL(req.url()).origin !== new URL(page.url()).origin) external.push(req.url());
  };
  page.on('request', watch);
  await click('Import trace');
  await page.getByLabel('Trace file').setInputFiles('src/trace-example.json');
  await click('Open trace');
  await $('.recorded').first().waitFor();
  assert.equal(await total(), example.tokens_used + ' / ' + example.token_budget + ' tokens');
  assert.equal(await $('.recorded').count(), 3);
  assert.equal(await page.getByLabel('Token budget').count(), 0);
  assert.match(await $('.recorded').first().innerText(), /Use pnpm/);
  assert.doesNotMatch(await $('.report').innerText(), /eligible for a refund/);
  await tab(1);
  await $('.recorded summary').first().click();
  assert.match(await $('.recorded[open]').innerText(), /Needs 18 tokens/);
  assert.match(await $('.recorded[open]').innerText(), /Candidate cost[\s\S]*18 tokens/);
  await tab(2);
  assert.equal(await $('.recorded').count(), 1);
  assert.match(await $('.recorded').innerText(), /build guide changed/);
  await page.reload();
  await $('.recorded').first().waitFor();
  assert.equal(await total(), '29 / 40 tokens');
  await paste('{bad json');
  assert.match(await $('[role=alert]').innerText(), /Invalid JSON/);
  await click('Cancel');
  assert.equal(await total(), '29 / 40 tokens');
  await paste('{"usage":{"input_tokens":20000}}');
  assert.match(await $('[role=alert]').innerText(), /No recall decisions/);
  await click('Cancel');
  await paste(JSON.stringify({ entries: [{ id: 'mem', decision: 'included', tokens: -5 }] }));
  assert.match(await $('[role=alert]').innerText(), /non-negative/);
  await click('Cancel');
  const run = [
    { type: 'recall_start', trace_id: 'one', agent: 'test', token_budget: 256 },
    {
      type: 'recall_decision',
      trace_id: 'one',
      memory_id: 'not-in-seed',
      decision: 'include',
      reason: '<img src="https://invalid.example/leak">',
      tokens: 187,
      group: 'Pinned',
    },
    { type: 'unrelated', text: 'NOT_FOR_EXPORT', usage: { total_tokens: 99999 } },
    {
      type: 'recall_decision',
      trace_id: 'one',
      memory_id: 'other-memory',
      decision: 'exclude',
      reason: 'Not relevant',
      tokens: 88,
    },
    { type: 'recall_decision', trace_id: 'two', memory_id: 'secondary', included: true },
    { type: 'recall_end', trace_id: 'one', tokens_used: 190 },
    { type: 'recall_end', trace_id: 'two', tokens_used: 56 },
  ];
  await paste(run.map((v) => JSON.stringify(v)).join('\n'));
  await $('.trace-note').waitFor();
  assert.match(await $('.trace-note').innerText(), /account for 187/);
  assert.equal(await total(), '190 / 256 tokens');
  assert.equal(await $('.report img').count(), 0);
  await click('Copy recall receipt');
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  assert.doesNotMatch(copied, /NOT_FOR_EXPORT/);
  const normalized = JSON.parse(copied);
  assert.equal(normalized.entries[1].tokens, 0);
  assert.equal(normalized.entries[1].cost, 88);
  await source().nth(1).click();
  assert.equal(await total(), '56 tokens');
  assert.match(await $('.recorded').innerText(), /Reason not recorded/);
  assert.match(await $('.trace-note').innerText(), /not recorded/);
  await $('.feed [data-row="-1"]').click();
  assert.equal(await page.getByLabel('Token budget').count(), 1);
  await paste(JSON.stringify(replay));
  assert.match(await $('.receipt-meta').innerText(), /Imported estimate/);
  assert.equal(await total(), replay.used + ' / ' + replay.limit + ' tokens');
  await paste(
    JSON.stringify({
      type: 'response_item',
      payload: { type: 'function_call_output', output: JSON.stringify({ recall_receipt: example }) },
    }),
  );
  assert.equal(await total(), '29 / 40 tokens');
  await paste(
    JSON.stringify({
      included: [{ memory_id: 'remote', category: 'Pinned', tokens: 65, reason: 'Manual pick' }],
      excluded: [{ id: 121, reason_code: 'stale' }],
    }),
  );
  assert.equal(await total(), '65 tokens');
  await tab(2);
  assert.match(await $('.recorded').innerText(), /121/);
  await click('Remove imported trace');
  assert.equal(await source().count(), 0);
  await page.reload();
  await $('.report tbody').waitFor();
  assert.equal(await $('.recorded').count(), 0);
  await page.keyboard.press('Control+k');
  await $('.palette input').fill('import trace');
  await page.keyboard.press('Enter');
  await click('Use example');
  await click('Open trace');
  assert.equal(await total(), '29 / 40 tokens');
  await page.locator('.project').click();
  await click('openweld');
  await click('Recall');
  assert.equal(await source().count(), 0);
  await page.locator('.project').click();
  await click('artery');
  await click('Recall');
  assert.equal(await total(), '29 / 40 tokens');
  await click('Remove imported trace');
  assert.deepEqual(external, []);
  page.off('request', watch);
  console.log(
    'PASS  file and pasted traces, measured tokens, JSONL, mismatches, partial data, tool results, local isolation and removal',
  );
}
