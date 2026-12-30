// Run a small local recall against disposable Witness data. No model request.
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import assert from 'node:assert/strict';
import { encode } from 'gpt-tokenizer/encoding/cl100k_base';
const binary = process.env.WITNESS_BIN || 'witness';
mkdirSync('.work', { recursive: true });
const path = resolve(mkdtempSync('.work/recall-'));
const call = (cmd, args, input) =>
  execFileSync(binary, ['--db', path, cmd, ...args], { encoding: 'utf8', input });
const candidates = [
  [
    'manager',
    'Pinned',
    'pnpm',
    'Use pnpm for all workspace packages.',
    'Project rule pinned by the maintainer.',
  ],
  [
    'runner',
    'Verified',
    'vitest',
    'Run tests with Vitest in the package being changed.',
    'The task needs the workspace test command.',
  ],
  [
    'build',
    'Verified',
    'turbo',
    'Build packages with Turbo before running tests.',
    'The build step is a prerequisite for testing.',
  ],
  [
    'suite',
    'Session',
    'billing',
    'Run the billing suite before opening this pull request.',
    'This session is working on the billing package.',
  ],
  [
    'lint',
    'Verified',
    'eslint',
    'Check lint results for every workspace and attach the output to the pull request before requesting review.',
    'Required before review.',
  ],
  [
    'release',
    'Verified',
    'changeset',
    'Add a changeset before publishing the package.',
    'Release instructions only apply when publishing.',
  ],
];
try {
  for (const [name, , value, text] of candidates)
    call('sql', [
      "REGISTER SOURCE 'adr:" +
        name +
        "' NAME '" +
        name +
        "' BODY '" +
        text +
        "'; PROPOSE workspace." +
        name +
        " = '" +
        value +
        "' SOURCE 'adr:" +
        name +
        "' QUOTE '" +
        text +
        "' LANE 1;",
    ]);
  call('sql', [
    "SUPERSEDE SOURCE 'adr:build' WITH 'adr:build-v2' BODY 'Run tests directly without a build.';",
  ]);
  const budget = 40;
  const entries = [];
  let used = 0;
  for (const [attribute, group, , , rule] of candidates) {
    const request = {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'get', arguments: { entity: 'workspace', attribute } },
    };
    const answer = JSON.parse(call('mcp', [], JSON.stringify(request) + '\n')).result;
    assert.equal(answer.isError, false);
    const result = JSON.parse(answer.content[0].text);
    const cited = result.cited[0];
    const text = cited.quote,
      cost = encode(text).length;
    let decision = 'included',
      reason = rule;
    if (cited.premise_tainted || result.verdict === 'NEEDS_RECHECK') {
      decision = 'stale_excluded';
      reason = 'The build guide changed. The original quote is no longer supported.';
    } else if (attribute === 'release') decision = 'omitted';
    else if (cost > budget - used) {
      decision = 'omitted';
      reason = 'Needs ' + cost + ' tokens. Only ' + (budget - used) + ' remain.';
    }
    const tokens = decision === 'included' ? cost : 0;
    used += tokens;
    entries.push({
      memory_id: cited.id,
      text,
      source: cited.source_ids[0],
      group,
      decision,
      reason,
      tokens,
      cost,
    });
  }
  assert.ok(entries.some((e) => e.decision === 'stale_excluded'));
  assert.ok(entries.some((e) => e.reason.startsWith('Needs ')));
  const receipt = {
    type: 'recall_receipt',
    trace_id: 'billing-check',
    agent: 'Local test harness',
    timestamp: new Date().toISOString(),
    tokenizer: 'cl100k_base',
    token_budget: budget,
    tokens_used: used,
    entries,
  };
  writeFileSync('src/trace-example.json', JSON.stringify(receipt, null, 2) + '\n');
  console.log(used, 'tokens across', entries.length, 'decisions');
} finally {
  rmSync(path, { recursive: true, force: true });
}
