/**
 * Typed Live Bridge Adapter for WitnessDB Desktop UI.
 *
 * Strictly separate from the offline prototype (`seed()` / IndexedDB).
 * Communicates with the local Node bridge (`app/server.ts`) using per-instance
 * `X-Witness-Token` and server-enforced `X-Witness-Agent` headers.
 *
 * Guarantees:
 *   - Never falls back to demo/sample data or IndexedDB on disconnect or empty stores.
 *   - Uses mount-qualified `uid` internally while keeping `rawId` and `mountId` distinct
 *     for display and every bridge API call.
 *   - Discards stale responses via request sequence guards on agent/stack switches.
 */

import type { Entry, Impact, Kind, Level, Library, Mem, Mount, Source, Stack, Status } from './model';
import type { Topic } from './pages';
import type { Difference, ProofType } from './signals';

export interface LiveCapabilities {
  binaryPath: string;
  showAssertions: boolean;
  showSources: boolean;
  showLog: boolean;
  auditCertificateJson: boolean;
  replaceAssertion: boolean;
  declaredRuleImmunity: boolean;
  nativeRecallReceipt: boolean;
  nativeTopics: boolean;
  native4AxisEngineColumns: boolean;
  swarmRunsRecorded: boolean;
}

export interface LivePerspectiveLayer {
  mountId: string;
  label: string;
  scope: 'global' | 'project' | 'subproject' | 'agent' | 'session';
  baseMode: 'R' | 'RW';
  effectiveMode: 'R' | 'RW' | null;
  excluded: boolean;
  assertionCount: number;
}

export interface LiveStoreMount {
  mountId: string;
  label: string;
  scope: 'global' | 'project' | 'subproject' | 'agent' | 'session';
  mode: 'R' | 'RW';
  baseMode: 'R' | 'RW';
  order: number;
  enabled: boolean;
  dbPath: string;
  repoPath: string | null;
  storeId: string;
  pgPort: number;
  branch: string;
  headCommit: string;
  assertionCount: number;
  sourceCount: number;
  commitCount: number;
}

export interface LiveNeedsRecheck {
  old_source_id: string;
  new_source_id: string;
  old_clause: string;
  new_clause: string;
  minimal_diff: string;
  reason: string;
}

export interface LiveProvenance {
  sourceId: string | null;
  quote: string | null;
  agent: string | null;
  claim: string | null;
  derivedFrom: string[];
}

export interface LiveAssertion {
  uid: string;
  id: string;
  mountId: string;
  mountLabel: string;
  scope: 'global' | 'project' | 'subproject' | 'agent' | 'session';
  mode: 'R' | 'RW';
  dbPath: string;
  storeId: string;
  branch: string;
  kind: Kind;
  entity: string;
  attribute: string;
  value: string;
  claim: string;
  text: string;
  status: string;
  uiStatus: Status | 'rejected';
  evidence: 'Verified' | 'Inferred' | 'Declared';
  freshness: 'Current' | 'Stale' | 'Expired';
  agreement: 'Resolved' | 'Disputed';
  lifecycle: 'Active' | 'Edited' | 'Proposal' | 'Refuted' | 'Archived';
  proofType: ProofType;
  difference: { type: Difference; left: string; right: string } | null;
  topic: string | null;
  section: string | null;
  watch: string | null;
  summary: string | null;
  declaredAt: number | null;
  predecessorId: string | null;
  rootClaimId: string;
  provenance: LiveProvenance | null;
  promotion: string | null;
  trashed: boolean;
  lane: string;
  author: string;
  quote: string | null;
  source_ids: string[];
  derived_from: string[];
  sourceGroupUid: string | null;
  sourceRevIndex: number;
  latestSourceId: string | null;
  latestSourceRevIndex: number;
  clause_text: string | null;
  clause_hash: string | null;
  needs_recheck: LiveNeedsRecheck | null;
  premise_tainted: string | null;
  recheck_resolution: string | null;
  conflicts_with: string[];
  hedged: string;
  tx_time_ms: number;
  pinned: boolean;
  effective: boolean;
  shadowed: boolean;
  shadowedBy: {
    mountId: string;
    mountLabel: string;
    scope: string;
    assertionId: string;
    uid: string;
  } | null;
}

export interface LiveSourceGroup {
  uid: string;
  rootId: string;
  latestId: string;
  mountId: string;
  mountLabel: string;
  scope: 'global' | 'project' | 'subproject' | 'agent' | 'session';
  mode: 'R' | 'RW';
  storeId: string;
  path: string;
  revisions: Array<{
    id: string;
    content_hash: string;
    body: string;
    at: number;
    citing_count: number;
  }>;
}

export interface LiveLogEntry {
  mountId: string;
  mountLabel: string;
  scope: 'global' | 'project' | 'subproject' | 'agent' | 'session';
  storeId: string;
  commit_hash: string;
  short_hash: string;
  tree_root: string;
  parents: string[];
  author: string;
  role: string;
  message: string;
  timestamp_ms: number;
  branch: string;
}

export interface LiveClaimEvent {
  uid: string;
  id: string;
  mountId: string;
  mountLabel: string;
  scope: string;
  assertionId: string;
  rootClaimId: string;
  at: number;
  action: string;
  note: string;
  who: string;
  text: string;
  evidence: 'Verified' | 'Inferred' | 'Declared';
  proofType: ProofType;
  sourceId: string | null;
  quote: string | null;
  branch: string;
  commitHash?: string;
}

export interface LiveTopic {
  id: string;
  title: string;
  mountId: string;
  scope: string;
  sections: Array<{ id: string; title: string }>;
}

export interface LiveStateResponse {
  activeProject: string;
  perspective: {
    activeAgent: string;
    lockedAgent: string | null;
    availableAgents: string[];
    layers: LivePerspectiveLayer[];
  };
  capabilities: LiveCapabilities;
  mounts: LiveStoreMount[];
  assertions: LiveAssertion[];
  effectiveAssertions: LiveAssertion[];
  sourceGroups: LiveSourceGroup[];
  log: LiveLogEntry[];
  claimEvents: LiveClaimEvent[];
  topics: LiveTopic[];
}

export interface LiveAuditResponse {
  mountId: string;
  scope: string;
  verdict?: string;
  values?: string;
  commit_hash?: string;
  tree_root?: string;
  sources?: string;
  verified_quotes?: string;
  certificate_hash?: string;
  certificate?: { body: Record<string, unknown>; certificate_hash: string } | null;
  seal_verified: boolean;
  seal_error?: string | null;
  recomputed_hash?: string | null;
}

export interface LiveHarnessBundle {
  target: string;
  roleProfile: string;
  witnessBin: string;
  readAdapterPath: string;
  hasReadOnlyMounts: boolean;
  projectName: string;
  agent?: string;
  bindings: Array<{
    mountId: string;
    serverName: string;
    label: string;
    scope: string;
    mode: 'R' | 'RW';
    role: string;
    command: string;
    args: string[];
    dbPath: string;
    repoPath: string | null;
    storeId: string;
    order: number;
  }>;
  mcpJson: string;
  codexToml: string;
  stdioCommands: string;
  gitHookCommands: string[];
  readAdapterSource: string;
  skillMarkdown: string;
}

export interface LiveRecallResponse {
  engineReceiptAvailable: boolean;
  agent: string;
  budget: number;
  reason?: string;
  recall?: Record<string, unknown> | null;
  receipt?: Record<string, unknown> | null;
}

export interface LiveRuntimeMeta {
  activeAgent: string;
  lockedAgent: string | null;
  availableAgents: string[];
  layers: LivePerspectiveLayer[];
  capabilities: LiveCapabilities;
  mountsById: Map<string, LiveStoreMount>;
  branch: string;
  rawState: LiveStateResponse;
}

const scopeToLevel: Record<string, Level> = {
  global: 'Global',
  project: 'Project',
  subproject: 'Subproject',
  agent: 'Agent',
  session: 'Session',
};

const topicTitles: Record<string, string> = {
  billing: 'Billing & refunds',
  development: 'Development',
  infrastructure: 'Infrastructure',
  writing: 'Writing style',
  releases: 'Build & release',
  workspace: 'Workspace',
  preferences: 'Preferences',
};

function readMetaToken(): string {
  if (typeof document === 'undefined') return '';
  return document.querySelector<HTMLMetaElement>('meta[name="witness-bridge-token"]')?.content?.trim() || '';
}

export function isBridgeAvailableHint(): boolean {
  if (typeof window === 'undefined') return false;
  if (window.location.protocol === 'file:') return false;
  return Boolean(readMetaToken());
}

export async function probeBridgeHealth(): Promise<{ ok: boolean; lockedAgent: string | null; capabilities?: LiveCapabilities } | null> {
  if (typeof window === 'undefined' || window.location.protocol === 'file:') return null;
  try {
    const res = await fetch('/api/health', { cache: 'no-store' });
    if (!res.ok) return null;
    if (res.headers.get('x-witnessdb-bridge') !== '1') return null;
    const data = (await res.json()) as {
      ok?: boolean;
      mode?: string;
      lockedAgent?: string | null;
      capabilities?: LiveCapabilities;
    };
    if (data.ok && data.mode === 'live') {
      return {
        ok: true,
        lockedAgent: data.lockedAgent ?? null,
        capabilities: data.capabilities,
      };
    }
    return null;
  } catch {
    return null;
  }
}

export async function apiRequest<T>(
  pathUrl: string,
  opts?: {
    method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    agent?: string;
    body?: Record<string, unknown>;
    signal?: AbortSignal;
  },
): Promise<T> {
  const token = readMetaToken();
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (token) headers['X-Witness-Token'] = token;
  if (opts?.agent) headers['X-Witness-Agent'] = opts.agent;
  if (opts?.body !== undefined) headers['Content-Type'] = 'application/json';

  let url = pathUrl;
  if (opts?.agent) {
    const sep = url.includes('?') ? '&' : '?';
    url += `${sep}as=${encodeURIComponent(opts.agent)}`;
  }

  const res = await fetch(url, {
    method: opts?.method ?? 'GET',
    headers,
    body: opts?.body !== undefined ? JSON.stringify(opts.body) : undefined,
    cache: 'no-store',
    signal: opts?.signal,
  });
  let data: unknown = null;
  try {
    data = await res.json();
  } catch {
    // Non-JSON response
  }
  if (!res.ok) {
    const msg =
      data && typeof data === 'object' && 'error' in data && typeof (data as { error: unknown }).error === 'string'
        ? (data as { error: string }).error
        : `Request failed (${res.status})`;
    const err = new Error(msg) as Error & { status?: number };
    err.status = res.status;
    throw err;
  }
  return data as T;
}

export function fetchLiveState(agent: string, signal?: AbortSignal): Promise<LiveStateResponse> {
  return apiRequest<LiveStateResponse>('/api/state', { agent, signal });
}

export function fetchLiveAudit(
  params: { mountId: string; entity: string; attribute: string; commit?: string; valid?: string },
  agent: string,
  signal?: AbortSignal,
): Promise<LiveAuditResponse> {
  const qs = new URLSearchParams({
    mountId: params.mountId,
    entity: params.entity,
    attribute: params.attribute,
  });
  if (params.commit) qs.set('commit', params.commit);
  if (params.valid) qs.set('valid', params.valid);
  return apiRequest<LiveAuditResponse>(`/api/audit?${qs.toString()}`, { agent, signal });
}

export function fetchLiveGraph(
  params: { mountId: string; start: string; maxHops?: number },
  agent: string,
  signal?: AbortSignal,
): Promise<{ mountId: string; start: string; nodes: Record<string, string | null>[] }> {
  const qs = new URLSearchParams({
    mountId: params.mountId,
    start: params.start,
    maxHops: String(params.maxHops ?? 3),
  });
  return apiRequest(`/api/graph?${qs.toString()}`, { agent, signal });
}

export function fetchLiveSetup(
  params: { target?: string; roleProfile?: string; bin?: string; readAdapterPath?: string },
  agent: string,
  signal?: AbortSignal,
): Promise<LiveHarnessBundle> {
  const qs = new URLSearchParams();
  if (params.target) qs.set('target', params.target);
  if (params.roleProfile) qs.set('roleProfile', params.roleProfile);
  if (params.bin) qs.set('bin', params.bin);
  if (params.readAdapterPath) qs.set('readAdapterPath', params.readAdapterPath);
  return apiRequest<LiveHarnessBundle>(`/api/setup/harness?${qs.toString()}`, { agent, signal });
}

export function fetchLiveRecall(
  params: { q?: string; budget: number },
  agent: string,
  signal?: AbortSignal,
): Promise<LiveRecallResponse> {
  const qs = new URLSearchParams({ budget: String(params.budget) });
  if (params.q) qs.set('q', params.q);
  return apiRequest<LiveRecallResponse>(`/api/recall?${qs.toString()}`, { agent, signal });
}

function prettyTopicTitle(slug: string): string {
  if (topicTitles[slug]) return topicTitles[slug];
  return slug
    .split(/[-_]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

function mapStatus(a: LiveAssertion): Status {
  if (a.uiStatus === 'rejected') return 'refuted';
  return a.uiStatus;
}

/**
 * Convert the bridge's `LiveStateResponse` into Astra's presentation `Library` + `LiveRuntimeMeta`.
 * Zero synthetic sample records, zero synthesized swarm runs, exact mount-qualified UIDs.
 */
export function mapLiveState(state: LiveStateResponse): {
  library: Library;
  meta: LiveRuntimeMeta;
} {
  const projectId = state.activeProject || 'workspace';
  const mountsById = new Map(state.mounts.map((m) => [m.mountId, m]));

  // Build effective stack from server-resolved layers (permitted mounts ONLY in `stack`, full layers in `meta.layers`)
  const effectiveMounts: Mount[] = state.mounts
    .filter((m) => m.enabled)
    .sort((a, b) => a.order - b.order)
    .map((m) => ({
      level: scopeToLevel[m.scope] ?? 'Project',
      name: m.label,
      access: m.mode,
      mountId: m.mountId,
      dbPath: m.dbPath,
      storeId: m.storeId,
    }));

  const baseMounts: Mount[] = state.perspective.layers.map((l) => ({
    level: scopeToLevel[l.scope] ?? 'Project',
    name: l.label,
    access: l.baseMode,
    mountId: l.mountId,
  }));

  const stack: Stack = {
    id: 'live-stack',
    name: state.perspective.activeAgent
      ? `${projectId} · ${state.perspective.activeAgent}`
      : `${projectId} stack`,
    mounts: effectiveMounts,
  };
  const baseStack: Stack = {
    id: 'live-base-stack',
    name: `${projectId} stack`,
    mounts: baseMounts,
  };

  // Map source groups (each immutable revision chain becomes one `Source` with ordered `revs`)
  const sources: Source[] = state.sourceGroups.map((g) => ({
    id: g.uid,
    scope: g.mountId,
    path: g.path,
    revs: g.revisions.map((r) => ({ at: r.at, body: r.body })),
    mountId: g.mountId,
    rootSourceId: g.rootId,
    latestSourceId: g.latestId,
    revIds: g.revisions.map((r) => r.id),
  }));
  const sourceById = new Map(sources.map((s) => [s.id, s]));

  // Filter out replaced shells from active list (they remain in Claim history via claimEvents)
  const visibleRaw = state.assertions.filter(
    (a) => a.status !== 'replaced' && a.status !== 'superseded',
  );
  // Build raw -> uid lookup per mount so `derived_from` resolves cleanly within the same store
  const uidByMountRaw = new Map<string, string>();
  for (const a of visibleRaw) {
    uidByMountRaw.set(`${a.mountId}:${a.id}`, a.uid);
  }
  // Also map replaced assertions to their replacement so downstream `derived_from` stays linked
  const latestByRoot = new Map<string, string>();
  for (const a of visibleRaw) {
    latestByRoot.set(`${a.mountId}:${a.rootClaimId}`, a.uid);
  }

  // Group `needs_recheck` events by `(mountId, old_source_id, new_source_id)` -> one Review event per revision pair!
  const impactByRevisionKey = new Map<string, Impact>();
  const impactByClaimUid = new Map<string, Impact>();

  // First pass: direct `needs_recheck` claims
  for (const a of visibleRaw) {
    if (!a.needs_recheck || a.trashed || a.lifecycle === 'Refuted') continue;
    const revKey = `${a.mountId}:${a.needs_recheck.old_source_id}->${a.needs_recheck.new_source_id}`;
    let imp = impactByRevisionKey.get(revKey);
    if (!imp) {
      const grp = a.sourceGroupUid ? sourceById.get(a.sourceGroupUid) : undefined;
      const fromIdx = grp?.revIds?.indexOf(a.needs_recheck.old_source_id) ?? a.sourceRevIndex;
      const toIdx = grp?.revIds?.indexOf(a.needs_recheck.new_source_id) ?? a.latestSourceRevIndex;
      const at =
        (toIdx >= 0 ? grp?.revs[toIdx]?.at : undefined) ??
        a.tx_time_ms ??
        Date.now();
      imp = {
        key: revKey,
        root: a.uid,
        title: a.summary || grp?.path.split('/').at(-1) || a.needs_recheck.old_source_id,
        at,
        from: fromIdx >= 0 ? fromIdx : undefined,
        to: toIdx >= 0 ? toIdx : undefined,
      };
      impactByRevisionKey.set(revKey, imp);
    }
    impactByClaimUid.set(a.uid, imp);
  }

  // Second pass: cascade impact along `derived_from` chains within the same mount
  let changed = true;
  while (changed) {
    changed = false;
    for (const a of visibleRaw) {
      if (impactByClaimUid.has(a.uid) || a.trashed || a.lifecycle === 'Refuted') continue;
      for (const depRaw of a.derived_from) {
        const depUid =
          uidByMountRaw.get(`${a.mountId}:${depRaw}`) ??
          latestByRoot.get(`${a.mountId}:${depRaw}`);
        if (depUid && impactByClaimUid.has(depUid)) {
          impactByClaimUid.set(a.uid, { ...impactByClaimUid.get(depUid)! });
          changed = true;
          break;
        }
      }
    }
  }

  const mem: Mem[] = visibleRaw.map((a) => {
    let sourceUid = a.sourceGroupUid ?? '';
    let rev = a.sourceRevIndex;

    // Ensure every claim has an inspectable source entry without ever presenting a stale quote as proof
    if (!sourceUid || !sourceById.has(sourceUid)) {
      const synthId = `${a.mountId}:note:${a.id}`;
      if (!sourceById.has(synthId)) {
        const noteSource: Source = {
          id: synthId,
          scope: a.mountId,
          path: a.declaredAt ? `Declared by you · ${a.id}` : `notes/${a.id}.md`,
          revs: [{ at: a.declaredAt ?? (a.tx_time_ms || Date.now()), body: a.text }],
          mountId: a.mountId,
          virtual: true,
        };
        sources.push(noteSource);
        sourceById.set(synthId, noteSource);
      }
      sourceUid = synthId;
      rev = 0;
    }

    const parentRaw = a.derived_from[0] ?? a.provenance?.derivedFrom?.[0];
    const parentUid = parentRaw
      ? uidByMountRaw.get(`${a.mountId}:${parentRaw}`) ??
        latestByRoot.get(`${a.mountId}:${parentRaw}`)
      : undefined;

    // For human-declared corrections, NEVER show the old quote as proof of the new sentence!
    const isHumanDeclared = a.proofType === 'declared' && a.source_ids.length === 0;
    const displayQuote = isHumanDeclared ? '' : a.quote ?? '';

    const status = mapStatus(a);
    const laneNum: 0 | 1 = a.lane.toLowerCase().includes('lane0') ? 0 : 1;

    return {
      id: a.uid,
      rawId: a.id,
      mountId: a.mountId,
      entity: a.entity,
      attribute: a.attribute,
      rawSourceId: a.source_ids[0] ?? a.provenance?.sourceId ?? undefined,
      rootClaimId: a.rootClaimId,
      predecessorId: a.predecessorId ?? undefined,
      storeId: a.storeId,
      provenanceQuote: a.provenance?.quote ?? undefined,
      provenanceSource: a.provenance?.sourceId ?? undefined,
      provenanceAgent: a.provenance?.agent ?? undefined,
      provenanceClaim: a.provenance?.claim ?? undefined,
      subject: `${a.entity.toLowerCase()}::${a.attribute.toLowerCase()}`,
      scope: a.mountId,
      kind: a.kind,
      text: a.text,
      agent: a.author,
      status,
      at: a.declaredAt ?? (a.tx_time_ms || Date.now()),
      source: sourceUid,
      rev,
      quote: displayQuote,
      parent: parentUid,
      pin: a.pinned,
      trashed: a.trashed,
      lane: laneNum,
      branch: a.branch || 'main',
      summary: a.summary ?? undefined,
      promotion: a.promotion ?? undefined,
      declaredAt: a.declaredAt ?? undefined,
      watch: a.watch ?? undefined,
      topic: a.topic ?? undefined,
      section: a.section ?? undefined,
      proofType: a.proofType,
      evidence: a.evidence,
      freshness: a.freshness,
      agreement: a.agreement,
      lifecycle: a.lifecycle,
      difference: a.difference ?? undefined,
      impact: impactByClaimUid.get(a.uid),
      needsRecheckInfo: a.needs_recheck ?? undefined,
      premiseTainted: a.premise_tainted ?? undefined,
      shadowedByUid: a.shadowedBy?.uid ?? undefined,
    };
  });

  const memByUid = new Map(mem.map((m) => [m.id, m]));
  const memByRoot = new Map<string, Mem>();
  for (const m of mem) {
    if (m.mountId && m.rootClaimId) {
      memByRoot.set(`${m.mountId}:${m.rootClaimId}`, m);
    }
    if (m.mountId && m.rawId) {
      memByRoot.set(`${m.mountId}:${m.rawId}`, m);
    }
  }

  // Build durable Claim History + Workspace Commit Log entries (zero fabricated swarm runs!)
  const events: Entry[] = [];
  const seenEventIds = new Set<string>();

  // 1. Durable per-claim events from WitnessDB Prolly `wdb_claim_events`
  for (const ce of state.claimEvents) {
    const currentMem =
      memByRoot.get(`${ce.mountId}:${ce.rootClaimId}`) ??
      memByUid.get(`${ce.mountId}:${ce.assertionId}`);
    if (!currentMem) continue;
    const eid = `ce:${ce.uid}`;
    if (seenEventIds.has(eid)) continue;
    seenEventIds.add(eid);
    events.push({
      id: eid,
      at: ce.at,
      action: ce.action,
      note: ce.note,
      who: ce.who,
      claimEvent: true,
      mem: {
        ...currentMem,
        text: ce.text || currentMem.text,
        evidence: ce.evidence,
        proofType: ce.proofType,
        quote: ce.quote ?? currentMem.quote,
        branch: ce.branch || currentMem.branch,
      },
    });
  }

  // 2. Ensure every live claim that hasn't had explicit claim events yet has a truthful baseline origin event
  for (const a of visibleRaw) {
    const currentMem = memByUid.get(a.uid);
    if (!currentMem) continue;
    const hasClaimEvts = events.some(
      (e) => e.claimEvent && e.mem.id === currentMem.id,
    );
    if (!hasClaimEvts) {
      events.push({
        id: `origin:${a.uid}`,
        at: a.tx_time_ms || Date.now(),
        action: a.lifecycle === 'Proposal' ? 'Proposed' : a.declaredAt ? 'Edited' : 'Remembered',
        note: a.source_ids[0] ?? a.provenance?.sourceId ?? a.mountLabel,
        who: a.author,
        claimEvent: true,
        mem: currentMem,
      });
    }
  }

  // 3. Real engine commit log entries (`state.log`) for the History view!
  for (const l of state.log) {
    // Skip internal app metadata checkpoints so the commit list reflects real memory operations
    if (l.message.startsWith('checkpoint')) continue;
    // Match the most relevant claim on that mount for context/audit
    const mentionedId = l.message.match(/\bA-\d+\b/)?.[0];
    const matchedMem =
      (mentionedId && memByRoot.get(`${l.mountId}:${mentionedId}`)) ||
      mem.find((m) => m.mountId === l.mountId);
    const placeholderMem: Mem = matchedMem
      ? { ...matchedMem, branch: l.branch || matchedMem.branch }
      : {
          id: `${l.mountId}:commit:${l.short_hash}`,
          rawId: l.short_hash,
          mountId: l.mountId,
          scope: l.mountId,
          kind: 'Fact',
          text: l.message,
          agent: l.author || 'WitnessDB',
          status: 'verified',
          at: l.timestamp_ms,
          source: sources.find((s) => s.mountId === l.mountId)?.id ?? `${l.mountId}:note:commit`,
          rev: 0,
          quote: '',
          branch: l.branch || 'main',
        };
    if (!sourceById.has(placeholderMem.source)) {
      const s: Source = {
        id: placeholderMem.source,
        scope: l.mountId,
        path: `${l.mountLabel} (${l.short_hash})`,
        revs: [{ at: l.timestamp_ms, body: l.message }],
        mountId: l.mountId,
        virtual: true,
      };
      sources.push(s);
      sourceById.set(s.id, s);
    }
    events.push({
      id: `${l.mountId}:${l.commit_hash}`,
      at: l.timestamp_ms,
      action: l.role ? `${l.role} commit` : 'Commit',
      note: l.message,
      who: l.author && l.author !== 'witness' ? l.author : 'WitnessDB',
      commitHash: l.commit_hash,
      shortHash: l.short_hash,
      mountId: l.mountId,
      mem: placeholderMem,
    });
  }

  events.sort((a, b) => b.at - a.at);

  // Build dynamic Topics from persisted `state.topics` + any topic tags present on live assertions!
  const topicMap = new Map<string, Topic>();
  for (const t of state.topics) {
    topicMap.set(t.id, {
      id: t.id,
      title: t.title,
      scope: t.mountId,
      sections:
        t.sections.length > 0
          ? t.sections.map((s) => ({ id: s.id, title: s.title, scope: t.mountId, ids: [] }))
          : [{ id: `${t.id}-0`, title: '', scope: t.mountId, ids: [] }],
    });
  }
  for (const m of mem) {
    if (m.trashed || !m.topic) continue;
    const tid = m.topic;
    let topic = topicMap.get(tid);
    if (!topic) {
      topic = {
        id: tid,
        title: prettyTopicTitle(tid),
        sections: [{ id: `${tid}-0`, title: '', ids: [] }],
      };
      topicMap.set(tid, topic);
    }
    const sec =
      (m.section ? topic.sections.find((s) => s.id === m.section) : undefined) ?? topic.sections[0];
    if (!sec.ids.includes(m.id)) sec.ids.push(m.id);
  }

  const projectBranch =
    state.mounts.find((m) => m.scope === 'project')?.branch ??
    state.mounts[0]?.branch ??
    'main';

  const library: Library = {
    revision: `live-${Date.now()}`,
    eventExamples: true,
    reviewExamples: true,
    projects: [
      {
        id: projectId,
        name: projectId,
        pages: [...topicMap.values()],
        stacks: [stack, baseStack],
        active: stack.id,
        views: [],
      },
    ],
    mem,
    sources,
    events,
  };

  return {
    library,
    meta: {
      activeAgent: state.perspective.activeAgent,
      lockedAgent: state.perspective.lockedAgent,
      availableAgents: state.perspective.availableAgents,
      layers: state.perspective.layers,
      capabilities: state.capabilities,
      mountsById,
      branch: projectBranch,
      rawState: state,
    },
  };
}
