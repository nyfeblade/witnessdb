import { type Signals, seedSignals, state } from './signals';
export const kinds = ['Fact', 'Decision', 'Preference'] as const;
export const labels = {
  verified: 'Verified',
  needs_recheck: 'Needs recheck',
  disputed: 'Disputed',
  edited: 'Edited',
  refuted: 'Refuted',
  premise_tainted: 'Premise tainted',
  proposal: 'Proposal',
};
export type Status = keyof typeof labels;
export type Kind = (typeof kinds)[number];
export const levels = ['Global', 'Project', 'Subproject', 'Agent', 'Session'] as const;
export type Level = (typeof levels)[number];
export type Access = 'R' | 'RW';
export type Mount = {
  level: Level;
  name: string;
  access: Access;
  mountId?: string;
  dbPath?: string;
  storeId?: string;
};
export type Stack = { id: string; name: string; mounts: Mount[]; sessionOwner?: string };
export const presets = ['Single Agent', 'Multi-Agent Shared', 'Monorepo Sub-Projects', 'Isolated Session'];
// All direct citations of a revision and their downstream checks share one cause.
export type Impact = { title?: string; key: string; root: string; at: number; from?: number; to?: number };
export type Mem = Partial<Signals> & {
  id: string;
  rawId?: string;
  mountId?: string;
  entity?: string;
  attribute?: string;
  rawSourceId?: string;
  rootClaimId?: string;
  predecessorId?: string;
  storeId?: string;
  provenanceQuote?: string;
  provenanceSource?: string;
  provenanceAgent?: string;
  provenanceClaim?: string;
  topic?: string;
  section?: string;
  needsRecheckInfo?: {
    old_source_id: string;
    new_source_id: string;
    old_clause: string;
    new_clause: string;
    minimal_diff: string;
    reason: string;
  };
  premiseTainted?: string;
  shadowedByUid?: string;
  impact?: Impact;
  subject?: string;
  lane?: 0 | 1;
  historical?: boolean;
  declaredAt?: number;
  branch?: string;
  summary?: string;
  promotion?: string;
  swarm?: string;
  scope: string;
  kind: Kind;
  text: string;
  agent: string;
  status: Status;
  at: number;
  source: string;
  rev: number;
  quote: string;
  parent?: string;
  pin?: boolean;
  trashed?: boolean;
};
export type Source = {
  id: string;
  scope: string;
  path: string;
  revs: { at: number; body: string }[];
  mountId?: string;
  rootSourceId?: string;
  latestSourceId?: string;
  revIds?: string[];
  virtual?: boolean;
};
export type Entry = {
  id: string;
  at: number;
  action: string;
  note: string;
  mem: Mem;
  who: string;
  claimEvent?: boolean;
  commitHash?: string;
  shortHash?: string;
  mountId?: string;
};
export const displayId = (m: Pick<Mem, 'id' | 'rawId'>) => m.rawId || m.id;
export type Filters = { kind: string; scope: string; agent: string; health: string; q: string; sort: string };
export type Project = {
  id: string;
  name: string;
  pages?: import('./pages').Topic[];
  stacks: Stack[];
  active: string;
  views: { id: string; name: string; filters: Filters }[];
};
export type Library = {
  revision: string;
  eventExamples?: boolean;
  reviewExamples?: boolean;
  projects: Project[];
  mem: Mem[];
  sources: Source[];
  events: Entry[];
};
export const uid = () => crypto.randomUUID();
export const scope = (project: string, m: Mount) =>
  m.mountId
    ? m.mountId
    : m.level === 'Global'
      ? 'global'
      : m.level === 'Project'
        ? project
        : project + '/' + m.level.toLowerCase() + '/' + m.name;
export const slug = (s: string) =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
export const needs = (m: Mem) =>
  !!m.promotion ||
  state(m).agreement === 'Disputed' ||
  state(m).lifecycle === 'Proposal' ||
  (state(m).freshness !== 'Current' && state(m).lifecycle !== 'Refuted');
export const baseFilters: Filters = { kind: '', scope: '', agent: '', health: '', q: '', sort: 'Recent' };
export function preset(
  project: string,
  n: number,
  agent = 'codex',
  sub = 'billing',
  session = 'run-042',
): Stack {
  const names = ['Personal', project, sub, agent, session];
  const modes = [
    ['R', 'RW', '', 'RW', ''],
    ['R', 'RW', 'RW', 'RW', 'RW'],
    ['R', 'R', 'RW', 'RW', ''],
    ['', '', '', '', 'RW'],
  ][n];
  return {
    id: uid(),
    name: presets[n],
    mounts: levels.flatMap((level, i) =>
      modes[i] ? [{ level, name: names[i], access: modes[i] as Access }] : [],
    ),
  };
}
export function makeProject(id: string): Project {
  const stack = preset(id, 1);
  return { id, name: id, active: stack.id, stacks: [stack], views: [] };
}
export function event(db: Library, m: Mem, action: string, note = '', who = 'You', at = Date.now()) {
  m.at = at;
  db.events.unshift({ id: uid(), action, note, at, who, mem: { ...m } });
}
export function newID(db: Library) {
  return 'A-' + String(1 + Math.max(0, ...db.mem.map((m) => Number(m.id.slice(2))))).padStart(4, '0');
}
export function cascade(db: Library, m: Mem) {
  const previous = m.impact;
  const ongoing = previous && db.mem.some((x) => !x.trashed && x.impact?.key === previous.key && needs(x));
  if (!ongoing && db.mem.some((x) => x.parent === m.id && !x.trashed && x.status !== 'refuted')) {
    m.impact = { key: uid(), root: m.id, at: m.at };
  }
  const queue = [m],
    seen = new Set([m.id]);
  while (queue.length) {
    const upstream = queue.shift()!;
    const parent = upstream.id;
    for (const dep of db.mem) {
      if (dep.parent !== parent || seen.has(dep.id) || dep.trashed || dep.status === 'refuted') continue;
      seen.add(dep.id);
      queue.push(dep);
      // A descendant with its own unresolved source diff retains that review.
      if (!(dep.impact?.root === dep.id && needs(dep) && dep.impact.to !== undefined))
        dep.impact = upstream.impact && { ...upstream.impact };
      dep.freshness = 'Stale';
      if (dep.status === 'proposal') continue;
      dep.status = 'premise_tainted';
      event(db, dep, 'Premise changed', parent + ' needs a fresh review.', 'WitnessDB');
    }
  }
}
export function revise(db: Library, id: string, body: string) {
  const src = db.sources.find((s) => s.id === id)!;
  src.revs.push({ at: Date.now(), body });
  const affected = db.mem.filter((m) => m.source === id && !m.trashed && m.status !== 'refuted');
  const key = uid();
  for (const m of affected) {
    m.impact = {
      key,
      root: m.id,
      title:
        m.summary ||
        db.events.find((e) => e.mem.id === m.id && e.mem.summary)?.mem.summary ||
        src.path.split('/').at(-1),
      at: src.revs.at(-1)!.at,
      from: src.revs.length - 2,
      to: src.revs.length - 1,
    };
    m.freshness = 'Stale';
    if (!m.difference || m.difference.type === 'historical_diff') {
      m.difference = {
        type: 'historical_diff',
        left: 'v' + (m.rev + 1) + ' · Cited revision',
        right: 'v' + src.revs.length + ' · Current revision',
      };
    }
    if (m.status !== 'proposal') m.status = 'needs_recheck';
    event(db, m, 'Source changed', 'v' + (src.revs.length - 1) + ' → v' + src.revs.length, 'WitnessDB');
    cascade(db, m);
  }
}
export function seed() {
  const projects = ['artery', 'openweld'].map(makeProject);
  const db: Library = { revision: uid(), projects, mem: [], sources: [], events: [] };
  const now = Date.now(),
    minute = (v: number) => now - v * 60000;
  const root = 'All customers are eligible for a refund within 30 days.';
  const defs: [string, Kind, number, string, Status, number, string, string?, string?][] = [
    [root, 'Fact', 1, 'Claude Code', 'needs_recheck', 3, 'docs/refund-policy.md'],
    [
      'Customer X qualifies for a full refund.',
      'Fact',
      1,
      'Claude Code',
      'premise_tainted',
      3,
      'support/customer-x.md',
      'Customer X is on the Free tier and purchased 12 days ago.',
      'A-0001',
    ],
    [
      'Keep the billing service on Stripe API v3.',
      'Decision',
      2,
      'Cursor',
      'verified',
      26,
      'decisions/stripe-version.md',
      'Keep the billing service on Stripe API v3. Revisit after migration.',
    ],
    [
      'Use pnpm for all workspace packages.',
      'Preference',
      1,
      'Codex',
      'verified',
      12,
      'AGENTS.md',
      'Use pnpm for all workspace packages. Never commit a second lockfile.',
    ],
    [
      'Run integration tests before opening a PR.',
      'Preference',
      3,
      'Codex',
      'edited',
      42,
      'codex/instructions.md',
      'Run the unit tests before opening a PR.',
    ],
    [
      'Session tokens expire after 24 hours.',
      'Fact',
      2,
      'Cursor',
      'disputed',
      58,
      'auth/session.ts',
      'export const SESSION_TTL_HOURS = 24;',
    ],
    [
      'Route payment retries through the job queue.',
      'Decision',
      2,
      'Claude Code',
      'verified',
      112,
      'docs/retry-policy.md',
    ],
    ['Prefer small, focused commits.', 'Preference', 0, 'Codex', 'verified', 164, 'preferences.md'],
    [
      'The staging API listens on port 8080.',
      'Fact',
      4,
      'Codex',
      'verified',
      210,
      'runs/staging-check.log',
      'GET /health 200 · staging · listening on :8080',
    ],
    ['Use UTC for all stored timestamps.', 'Decision', 1, 'Cursor', 'verified', 320, 'engineering/dates.md'],
    [
      'Keep release notes under 200 words.',
      'Preference',
      0,
      'Claude Code',
      'verified',
      370,
      'personal/writing.md',
    ],
    [
      'The test runner uses four parallel workers.',
      'Fact',
      3,
      'Codex',
      'verified',
      470,
      'vitest.config.ts',
      'maxWorkers: 4,',
    ],
    [
      'Redact card numbers from application logs.',
      'Decision',
      2,
      'Claude Code',
      'verified',
      800,
      'security/logging.md',
    ],
    ['Mobile builds require Node 22.', 'Fact', 1, 'Cursor', 'proposal', 920, 'mobile/README.md'],
    [
      'Use sentence case for interface labels.',
      'Preference',
      0,
      'Cursor',
      'verified',
      1160,
      'style-guide.md',
    ],
    [
      'Freeze deployments during the cutover.',
      'Decision',
      4,
      'Codex',
      'edited',
      1500,
      'session/cutover.md',
      'Pause deployment during migration.',
    ],
    [
      'The first API release used versioned URL paths.',
      'Fact',
      1,
      'Claude Code',
      'verified',
      2130,
      'https://example.org/api/versioning',
      'All public endpoints use /v1/ as the path prefix.',
    ],
    [
      'The refund can be issued without escalation.',
      'Decision',
      1,
      'Claude Code',
      'premise_tainted',
      3,
      'support/triage.md',
      'Eligible refunds need no escalation.',
      'A-0002',
    ],
    ['Use the same fixtures for replay and CI.', 'Decision', 1, 'Codex', 'verified', 3300, 'contributing.md'],
    [
      'The build artifacts expire after seven days.',
      'Fact',
      1,
      'Cursor',
      'verified',
      3800,
      'ci/release.yml',
      'retention-days: 7',
    ],
    [
      'Merge patches after a successful replay.',
      'Decision',
      1,
      'Claude Code',
      'verified',
      4120,
      'docs/review.md',
    ],
    ['The default workspace has no write access.', 'Fact', 1, 'Cursor', 'verified', 4460, 'docs/access.md'],
    [
      'Keep calibration profiles next to the model.',
      'Preference',
      3,
      'Codex',
      'verified',
      4710,
      'codex/notes.md',
    ],
  ];
  defs.forEach(([text, kind, idx, agent, status, min, path, quote = text, parent], i) => {
    const p = projects[i < 18 ? 0 : 1],
      target = scope(p.id, p.stacks[0].mounts[idx]),
      id = 'A-' + String(i + 1).padStart(4, '0'),
      source = 'src-' + id;
    const at = minute(min),
      original = i === 0 ? minute(4280) : minute(min + 200);
    const body =
      i === 0
        ? '# Refund policy\n\n' + root + '\n\nRefunds are issued to the original payment method.'
        : quote;
    const revs = [{ at: original, body }];
    if (i === 0) revs.push({ at, body: body.replace('All', 'Enterprise') });
    db.sources.push({ id: source, scope: target, path, revs });
    const m: Mem = {
      id,
      lane: id === 'A-0002' ? 0 : 1,
      scope: target,
      kind,
      agent,
      text,
      status,
      at,
      source,
      rev: 0,
      quote,
      parent,
    };
    seedSignals(m);
    db.mem.push(m);
    if (['edited', 'needs_recheck', 'disputed', 'premise_tainted'].includes(status)) {
      event(
        db,
        {
          ...m,
          text: status === 'edited' ? quote : text,
          status: 'verified',
          freshness: 'Current',
          agreement: 'Resolved',
          lifecycle: 'Active',
          difference: undefined,
        },
        'Remembered',
        path,
        agent,
        original,
      );
      if (status === 'edited') m.declaredAt = at;
      if (!i)
        event(
          db,
          { ...m, status: 'verified', freshness: 'Current', difference: undefined },
          'Verified',
          'Checked the policy against v1.',
          'You',
          minute(1850),
        );
      event(
        db,
        m,
        (
          {
            edited: 'Edited',
            disputed: 'Disputed',
            needs_recheck: 'Source changed',
            premise_tainted: 'Premise changed',
          } as Record<string, string>
        )[status],
        !i
          ? 'v1 → v2'
          : parent ||
              (status === 'disputed' ? 'The session guide says 12 hours.' : 'Updated the instruction.'),
        status === 'edited' ? 'You' : 'WitnessDB',
        at,
      );
    } else event(db, m, status === 'proposal' ? 'Proposed' : 'Remembered', path, agent, at);
  });
  db.events.sort((a, b) => b.at - a.at);
  projects[0].views.push(
    {
      id: uid(),
      name: 'Billing decisions',
      filters: { ...baseFilters, kind: 'Decision', scope: 'artery/subproject/billing' },
    },
    { id: uid(), name: 'My preferences', filters: { ...baseFilters, kind: 'Preference' } },
  );
  return db;
}
