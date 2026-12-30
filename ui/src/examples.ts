import { event, newID, type Library, type Mem } from './model';
import { place } from './pages';
import { state } from './signals';

// Extend only the bundled example library. Preserve user claims, IDs, and edits from earlier prototypes.
function reviewExamples(db: Library) {
  if (db.reviewExamples) return;
  db.reviewExamples = true;
  const project = db.projects.find((p) => p.id === 'artery');
  const policy = db.mem.find((m) => m.id === 'A-0001' && m.source === 'src-A-0001');
  if (!project || !policy) return;
  const details: Record<string, [string, string, string?]> = {
    'A-0001': ['Refund eligibility', 'main'],
    'A-0002': ['Customer X eligibility', 'main'],
    'A-0018': ['Refund escalation', 'main'],
    'A-0006': ['Session token lifetime', 'feature/auth'],
    'A-0007': ['Payment retry policy', 'agent/run-1'],
    'A-0003': ['Stripe API version', 'main'],
    'A-0004': ['Workspace package manager', 'main'],
    'A-0005': ['Pre-merge integration tests', 'main'],
    'A-0008': ['Commit size', 'main'],
    'A-0010': ['Timestamp storage', 'main'],
    'A-0011': ['Release notes length', 'main'],
    'A-0012': ['Test worker count', 'main'],
    'A-0013': ['Card number redaction', 'main'],
    'A-0015': ['Interface capitalization', 'main'],
    'A-0017': ['API versioning', 'main'],
    'A-0019': ['Shared replay fixtures', 'main'],
    'A-0020': ['Artifact retention', 'main'],
    'A-0021': ['Replay before merge', 'main'],
    'A-0022': ['Default workspace permissions', 'main'],
    'A-0023': ['Calibration profile location', 'main'],
    'A-0009': ['Staging API port', 'agent/run-042', 'run-042'],
    'A-0016': ['Deployment freeze', 'agent/run-042', 'run-042'],
    'A-0014': ['Mobile build runtime', 'agent/mobile'],
  };
  for (const m of db.mem) {
    if (!details[m.id] || m.source !== 'src-' + m.id) continue;
    const [summary, branch, swarm] = details[m.id];
    const sampleEdit =
      m.text === 'Freeze deployments during the cutover.' ||
      m.text === 'Run integration tests before opening a PR.';
    Object.assign(m, { summary: m.declaredAt && !sampleEdit ? undefined : summary, branch, swarm });
    if (m.id === 'A-0006' && m.difference?.type === 'contradiction') {
      m.difference = {
        ...m.difference,
        left: m.difference.left.replace(/^main · auth/, 'feature/auth · auth'),
        right: m.difference.right.replace(/^main · auth/, 'feature/auth · auth'),
      };
    }
    for (const e of db.events) if (e.mem.id === m.id) Object.assign(e.mem, { summary, branch, swarm });
  }
  const retry = db.mem.find((m) => m.id === 'A-0007' && m.source === 'src-A-0007');
  if (
    retry &&
    retry.status === 'verified' &&
    !retry.trashed &&
    !db.mem.some((m) => m.scope === project.id && m.text === retry.text)
  ) {
    retry.promotion = project.id;
    event(
      db,
      retry,
      'Promotion requested',
      'Share the billing retry rule with the project.',
      retry.agent,
      retry.at + 8 * 60000,
    );
  }
  if (
    policy.trashed ||
    policy.status !== 'needs_recheck' ||
    policy.declaredAt ||
    db.sources.find((s) => s.id === policy.source)?.revs.length !== 2
  )
    return;
  const evidence = [
    [
      'structural',
      'Refund route guard',
      'Codex',
      'services/billing/refunds.ts',
      'The refund route checks the purchase date only.',
      'return daysSincePurchase <= 30;',
    ],
    [
      'empirical',
      'Free plan refund test',
      'Cursor',
      'runs/refunds.spec.log',
      'The Free plan refund test passes without an override.',
      'PASS  refunds.spec.ts  ·  free plan within 30 days  (42 ms)',
    ],
  ] as const;
  const first = project.pages?.find((p) => p.id === 'billing')?.sections[0]?.id || 'billing-0';
  for (const [proofType, summary, agent, path, text, quote] of evidence) {
    const id = newID(db),
      scope = 'artery/subproject/billing';
    if (db.sources.some((s) => s.scope === scope && s.path === path)) continue;
    const at = policy.at - 1800000;
    const m: Mem = {
      id,
      summary,
      agent,
      branch: 'agent/run-1',
      swarm: 'run-1',
      status: 'verified',
      kind: 'Fact',
      source: 'src-' + id,
      at,
      scope,
      quote,
      rev: 0,
      text,
      proofType,
      evidence: 'Verified',
      parent: policy.id,
      watch: proofType === 'structural' ? path : undefined,
    };
    Object.assign(m, state(m));
    db.sources.push({ id: m.source, path, scope, revs: [{ at, body: quote }] });
    db.mem.push(m);
    place(project, m.id, 'billing', first);
    event(db, m, 'Remembered', path, agent, at);
    m.freshness = 'Stale';
    m.status = 'premise_tainted';
    event(db, m, 'Premise changed', 'A-0001 changed in docs/refund-policy.md.', 'WitnessDB', policy.at);
  }
  db.events.sort((a, b) => b.at - a.at);
}

export function addReviewExamples(db: Library) {
  reviewExamples(db);
  if (db.eventExamples) return;
  db.eventExamples = true;
  const project = db.projects.find((p) => p.id === 'artery');
  if (!project) return;
  // Reconstruct open source changes in older local libraries, even after the
  // original claim has been checked while its dependents are still pending.
  for (const s of db.sources) {
    if (s.revs.length < 2) continue;
    const to = s.revs.length - 1,
      at = s.revs[to].at;
    for (const root of db.mem.filter((m) => m.source === s.id)) {
      const impact = {
        title: root.summary || s.path.split('/').at(-1),
        key: s.id + '@' + to,
        root: root.id,
        at,
        from: to - 1,
        to,
      };
      const queue = [root.id],
        seen = new Set(queue);
      while (queue.length) {
        const id = queue.shift()!;
        const member = db.mem.find((m) => m.id === id)!;
        if (!member.impact || member.impact.at < at) member.impact = { ...impact };
        for (const child of db.mem)
          if (child.parent === id && !seen.has(child.id)) {
            queue.push(child.id);
            seen.add(child.id);
          }
      }
    }
  }
  const shared = db.mem.find((m) => m.id === 'A-0004' && m.source === 'src-A-0004');
  if (
    !shared ||
    shared.trashed ||
    shared.declaredAt ||
    shared.text !== 'Use pnpm for all workspace packages.'
  )
    return;
  const scope = 'artery/agent/codex',
    path = 'codex/install.md';
  if (db.sources.some((s) => s.scope === scope && s.path === path)) return;
  const id = newID(db),
    at = shared.at - 60000,
    text = 'Use pnpm --offline for local installs.';
  const m: Mem = {
    id,
    at,
    scope,
    subject: shared.id,
    kind: 'Preference',
    branch: 'main',
    agent: 'Codex',
    summary: 'Local package installs',
    status: 'verified',
    source: 'src-' + id,
    quote: text,
    rev: 0,
    text,
    pin: true,
  };
  Object.assign(m, state(m));
  db.sources.push({ id: m.source, path, scope, revs: [{ at, body: text }] });
  db.mem.push(m);
  place(project, id, 'development', 'development-0');
  event(db, m, 'Remembered', path, m.agent, at);
  db.events.sort((a, b) => b.at - a.at);
}
