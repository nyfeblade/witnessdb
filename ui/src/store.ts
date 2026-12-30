import { agents, perspective, overrides } from './perspective';
import { addReviewExamples } from './examples';
import { visiblePages, place, defaultPages, type Topic } from './pages';
import { matches, state, seedSignals } from './signals';
import { useSyncExternalStore, type ReactNode } from 'react';
import { produce } from 'immer';
import {
  type Source,
  type Library,
  type Mem,
  type Mount,
  type Filters,
  baseFilters,
  seed,
  uid,
  scope,
  needs,
  event,
  cascade,
} from './model';
import {
  apiRequest,
  fetchLiveState,
  isBridgeAvailableHint,
  mapLiveState,
  probeBridgeHealth,
  type LiveRuntimeMeta,
  type LiveStateResponse,
} from './live';

export const views = {
  explore: 'Topics',
  review: 'Review',
  sources: 'Sources',
  history: 'History',
  setup: 'Setup & Skills',
  receipt: 'Recall',
  pinned: 'Pinned',
  trash: 'Trash',
};
export type View = keyof typeof views;
type Route = Filters & {
  queue: string;
  as: string;
  project: string;
  view: View;
  page: string;
  proof: string;
  source: string;
  saved: string;
  item: string;
};
const initial: Route = {
  queue: '',
  as: '',
  project: 'artery',
  view: 'review',
  item: '',
  page: '',
  proof: '',
  source: '',
  saved: '',
  ...baseFilters,
};
const prefKey = 'witness.memory.ui.v1',
  dbKey = 'witness.memory.library.v1';
export const feedWidth = 288;
const defaults = {
  compact: false,
  theme: 'graphite',
  split: false,
  feed: feedWidth,
  customFeed: false,
  collapsed: false,
  reduced: false,
  root: '/Users/lukehorn/.witness',
  binary: 'witness',
  harness: 'MCP JSON',
};
function read<T>(key: string, otherwise: T): T {
  try {
    return JSON.parse(localStorage.getItem(key) || 'null') ?? otherwise;
  } catch {
    return otherwise;
  }
}
export let prefs = { ...defaults, ...read<typeof defaults>(prefKey, defaults) };
// Migrate the old standard width once, preserving manually resized layouts.
if (prefs.feed === 320 && !prefs.customFeed) prefs.feed = feedWidth;
type Prefs = typeof defaults;

export let liveMode = false;
export let liveMeta: LiveRuntimeMeta | null = null;
export let liveError = '';
export let liveConnected = false;
export let liveLoading = false;
let liveReqSeq = 0;
let liveAbort: AbortController | null = null;
const liveSavedViews = new Map<string, { id: string; name: string; filters: Filters }[]>();

export let db: Library,
  loc: Route = initial;

export const isLive = () => liveMode;
export const lockedAgent = () => liveMeta?.lockedAgent ?? null;
export const liveBranch = () => liveMeta?.branch || 'main';
export const availableAgents = () =>
  liveMode ? (liveMeta?.availableAgents ?? []) : agents(baseStack());
export const canEditMounts = () => !liveMode || (!liveMeta?.lockedAgent && !loc.as);

function emptyLiveLibrary(projectId = 'workspace'): Library {
  const stack = { id: 'live-stack', name: `${projectId} stack`, mounts: [] as Mount[] };
  return {
    revision: 'live-empty',
    eventExamples: true,
    reviewExamples: true,
    projects: [{ id: projectId, name: projectId, pages: [], stacks: [stack, stack], active: stack.id, views: [] }],
    mem: [],
    sources: [],
    events: [],
  };
}

export const project = () => db.projects.find((p) => p.id === loc.project) || db.projects[0];
export const baseStack = () => {
  const p = project();
  if (liveMode) return p.stacks[1] || p.stacks[0];
  return p.stacks.find((s) => s.id === p.active) || p.stacks[0];
};
export const stack = () => {
  if (liveMode) return project().stacks[0];
  return perspective(baseStack(), loc.as);
};
export const key = (m: Mount) => scope(loc.project, m);
export const mount = (id: string) => stack().mounts.find((m) => key(m) === id);
export const writable = (id: string) => mount(id)?.access === 'RW';

// Immer replaces the memory list on write. A perspective can share these
// indices until the records, stack, repository or agent change.
function indexForPerspective() {
  const stackNow = liveMode ? stack() : baseStack();
  const order = stack().mounts.map(key),
    scopes = new Set(order);
  const readable = db.mem.filter((m) => scopes.has(m.scope));
  const hidden = loc.as ? overrides(readable, order) : new Map<string, Mem>();
  const visible = readable.filter((m) => !hidden.has(m.id) || m.trashed);
  const byId = new Map(visible.map((m) => [m.id, m]));
  return { readable, hidden, visible, byId, mem: db.mem, stackNow, project: loc.project, as: loc.as };
}
let index: ReturnType<typeof indexForPerspective> | undefined;
function records() {
  const curStack = liveMode ? stack() : baseStack();
  if (
    !index ||
    index.mem !== db.mem ||
    index.stackNow !== curStack ||
    index.project !== loc.project ||
    index.as !== loc.as
  )
    index = indexForPerspective();
  return index;
}
export const readable = () => records().readable;
export const shadowed = () => records().hidden;
export const mounted = () => records().visible;
export const sources = () => db.sources.filter((s) => !s.virtual && mount(s.scope));
let sourceState: Library['sources'] | undefined;
let byID = new Map<string, Source>();
export function src(id: string) {
  if (sourceState !== db.sources) {
    sourceState = db.sources;
    byID = new Map(sourceState.map((s) => [s.id, s]));
  }
  const source = byID.get(id);
  return (source && mount(source.scope) ? source : undefined)!;
}
export const memory = (id: string) => records().byId.get(id);
export const parent = (m: Mem) => stack().mounts[stack().mounts.findIndex((mt) => key(mt) === m.scope) - 1];
export const active = () => mounted().filter((m) => !m.trashed);
export function rows() {
  const r = loc;
  return mounted()
    .filter((m) => {
      if (
        !!m.trashed !== (r.view === 'trash') ||
        (r.view === 'pinned' && !m.pin) ||
        (r.view === 'review' && !needs(m))
      )
        return false;
      if (
        (r.scope && r.scope !== m.scope) ||
        (r.agent && r.agent !== m.agent) ||
        (r.health && !matches(m, r.health))
      )
        return false;
      const text = [
        m.summary,
        m.impact ? 'changed' : '',
        m.impact?.title,
        m.promotion ? 'promotion requested' : '',
        m.difference?.type,
        m.branch,
        m.text,
        m.rawId,
        m.id,
        m.kind,
        m.agent,
        m.quote,
        m.provenanceQuote,
        src(m.source)?.path,
        mount(m.scope)?.name,
      ]
        .join(' ')
        .toLowerCase();
      return r.q
        .toLowerCase()
        .split(/\s+/)
        .every((t) => text.includes(t));
    })
    .sort((a, b) =>
      r.sort === 'Oldest'
        ? a.at - b.at
        : r.sort === 'A–Z'
          ? a.text.localeCompare(b.text)
          : r.sort === 'Agent'
            ? a.agent.localeCompare(b.agent)
            : b.at - a.at,
    );
}
export const pages = () => visiblePages(project(), stack().mounts.map(key), active());
export const filtered = (r: Filters = loc) => !!(r.scope || r.agent || r.health || r.q || r.kind);
export const currentPage = () => pages().find((p) => p.id === loc.page);
export function arrange(fn: (pages: Topic[]) => void) {
  if (liveMode) return;
  update((d) => {
    const p = d.projects.find((p) => p.id === loc.project)!;
    fn((p.pages ??= defaultPages(p.id)));
  });
}
export function attach(d: Library, id: string, page: string, section?: string) {
  if (page)
    place(
      d.projects.find((p) => p.id === loc.project)!,
      id,
      page,
      section,
    );
}
export function normalize(r: Partial<Route>): Route {
  const next = { ...initial, proof: '', ...r };
  const p = db.projects.find((p) => p.id === next.project) || db.projects[0];
  next.project = p.id;
  if (next.view !== 'review' || !['stale', 'conflicts', 'requests'].includes(next.queue)) next.queue = '';
  if (!Object.hasOwn(views, next.view)) next.view = 'explore';
  if (liveMode) {
    if (liveMeta?.lockedAgent) {
      next.as = liveMeta.lockedAgent;
    } else if (next.as && liveMeta && !liveMeta.availableAgents.includes(next.as)) {
      next.as = '';
    }
    const ids = stack().mounts.map((m) => scope(p.id, m));
    const available = db.mem.filter((m) => ids.includes(m.scope));
    const override = next.as ? overrides(available, ids).get(next.proof) : undefined;
    if (override && next.view !== 'trash') next.proof = override.id;
    if (!db.mem.some((m) => m.id === next.proof && ids.includes(m.scope))) next.proof = '';
    if (!db.sources.some((s) => !s.virtual && s.id === next.source && ids.includes(s.scope))) next.source = '';
    if (!ids.includes(next.scope)) next.scope = '';
    if (next.view === 'explore') {
      const topics = visiblePages(
        p,
        ids,
        db.mem.filter((m) => !m.trashed && ids.includes(m.scope)),
      );
      if (!topics.some((t) => t.id === next.page)) next.page = '';
    } else next.page = '';
    return next;
  }
  const base = p.stacks.find((s) => s.id === p.active)!;
  if (!agents(base).includes(next.as)) next.as = '';
  const ids = perspective(base, next.as).mounts.map((m) => scope(p.id, m));
  const available = db.mem.filter((m) => ids.includes(m.scope));
  const override = next.as ? overrides(available, ids).get(next.proof) : undefined;
  if (override && next.view !== 'trash') next.proof = override.id;
  if (!db.mem.some((m) => m.id === next.proof && ids.includes(m.scope))) next.proof = '';
  if (!db.sources.some((s) => s.id === next.source && ids.includes(s.scope))) next.source = '';
  if (!ids.includes(next.scope)) next.scope = '';
  if (next.view === 'explore') {
    const topics = visiblePages(
      p,
      ids,
      db.mem.filter((m) => !m.trashed && ids.includes(m.scope)),
    );
    if (!topics.some((t) => t.id === next.page)) next.page = '';
  } else next.page = '';
  return next;
}
export function url(r = loc) {
  return (
    '#' +
    new URLSearchParams(
      Object.entries(r).filter(([k, v]) => v && !(k === 'sort' && v === 'Recent')),
    ).toString()
  );
}
export function claimUrl(m: Mem) {
  return (
    location.href.split('#')[0] +
    url({ ...initial, project: loc.project, as: loc.as, view: m.trashed ? 'trash' : 'explore', proof: m.id })
  );
}
export function route(patch: Partial<Route>, replace = false) {
  const prevAs = loc.as;
  loc = normalize({ ...loc, ...patch });
  pop = null;
  modal = null;
  mobileNav = false;
  if (!replace && location.hash !== url()) window.history.pushState({}, '', url());
  else window.history.replaceState({}, '', url());
  pulse();
  if (liveMode && loc.as !== prevAs && !liveMeta?.lockedAgent) {
    void refreshLive(loc.as, true);
  }
}
export function viewAs(name: string) {
  if (liveMode) {
    if (liveMeta?.lockedAgent && name !== liveMeta.lockedAgent) {
      notify('Agent access is locked by the local bridge');
      return;
    }
    const prevM = memory(loc.proof);
    pop = null;
    modal = null;
    mobileNav = false;
    void refreshLive(name, true, prevM?.subject);
    return;
  }
  const { view, proof, page, item, source } = loc;
  const current = memory(proof);
  const nextScopes = perspective(baseStack(), name).mounts.map(key);
  const counterpart =
    current && !nextScopes.includes(current.scope)
      ? db.mem.find(
          (m) =>
            !m.trashed &&
            nextScopes.includes(m.scope) &&
            (m.subject || m.id) === (current.subject || current.id),
        )
      : undefined;
  go(view, { as: name, proof: counterpart?.id || proof, page, source, item: view === 'history' ? item : '' });
}
export function go(view: View, patch: Partial<Route> = {}) {
  route({ view, queue: '', item: '', page: '', proof: '', source: '', saved: '', ...baseFilters, ...patch });
}
export const filter = (patch: Partial<Filters>, replace = false) =>
  route({ ...patch, item: '', proof: '', saved: '' }, replace);
export const proof = (proof: string, replace = false) => route({ proof }, replace);

export function applyLiveResponse(
  stateResp: LiveStateResponse,
  preserveRoute = true,
  fallbackSubject?: string,
  routePatch?: Partial<Route>,
) {
  const { library, meta } = mapLiveState(stateResp);
  const saved = liveSavedViews.get(library.projects[0].id);
  if (saved) library.projects[0].views = saved;
  db = library;
  liveMeta = meta;
  liveConnected = true;
  liveError = '';
  index = undefined;
  sourceState = undefined;

  const baseRoute: Partial<Route> = preserveRoute
    ? { ...loc, as: meta.activeAgent, project: library.projects[0].id, ...(routePatch ?? {}) }
    : { ...initial, as: meta.activeAgent, project: library.projects[0].id, ...(routePatch ?? {}) };

  if (fallbackSubject && baseRoute.proof && !db.mem.some((m) => m.id === baseRoute.proof)) {
    const counterpart = db.mem.find((m) => !m.trashed && m.subject === fallbackSubject);
    if (counterpart) baseRoute.proof = counterpart.id;
  }

  loc = normalize(baseRoute);
  window.history.replaceState({}, '', url());
  pulse();
}

export async function refreshLive(
  agentOverride?: string,
  preserveRoute = true,
  fallbackSubject?: string,
): Promise<boolean> {
  if (!liveMode) return false;
  const seq = ++liveReqSeq;
  liveAbort?.abort();
  const ctrl = new AbortController();
  liveAbort = ctrl;
  liveLoading = true;
  pulse();
  const requestedAgent = liveMeta?.lockedAgent ?? agentOverride ?? loc.as;
  try {
    const stateResp = await fetchLiveState(requestedAgent, ctrl.signal);
    if (seq !== liveReqSeq) return false; // Discard stale response!
    applyLiveResponse(stateResp, preserveRoute, fallbackSubject);
    return true;
  } catch (err) {
    if (ctrl.signal.aborted || seq !== liveReqSeq) return false;
    liveConnected = false;
    liveError = err instanceof Error ? err.message : 'Unable to reach WitnessDB local bridge.';
    pulse();
    return false;
  } finally {
    if (seq === liveReqSeq) {
      liveLoading = false;
      pulse();
    }
  }
}

export async function retryLive(): Promise<void> {
  if (!liveMode) return;
  const ok = await refreshLive(loc.as, true);
  if (ok) notify('Connected to WitnessDB');
}

export async function liveMutate<T extends { state?: LiveStateResponse }>(
  endpoint: string,
  body: Record<string, unknown>,
  opts?: {
    method?: 'POST' | 'PATCH' | 'DELETE';
    routePatch?: (res: T) => Partial<Route> | void;
  },
): Promise<T> {
  saving = true;
  pulse();
  try {
    const res = await apiRequest<T>(endpoint, {
      method: opts?.method ?? 'POST',
      agent: loc.as,
      body,
    });
    if (res.state) {
      liveReqSeq++; // Invalidate any older background refresh
      liveAbort?.abort();
      const patch = opts?.routePatch ? opts.routePatch(res) || undefined : undefined;
      applyLiveResponse(res.state, true, undefined, patch);
    }
    return res;
  } finally {
    saving = false;
    pulse();
  }
}

export function saveLiveFilterView(name: string, filters: Filters) {
  const pid = project().id;
  const list = [...(liveSavedViews.get(pid) ?? []), { id: uid(), name, filters }];
  liveSavedViews.set(pid, list);
  project().views = list;
  pulse();
}

export function removeLiveFilterView(id: string) {
  const pid = project().id;
  const list = (liveSavedViews.get(pid) ?? []).filter((v) => v.id !== id);
  liveSavedViews.set(pid, list);
  project().views = list;
  pulse();
}

export const change = (id: string, action: string, note: string, patch: Partial<Mem>, invalidate = false) => {
  const original = memory(id);
  if (!original || !writable(original.scope)) {
    notify('Read-only scope');
    return;
  }
  if (liveMode) {
    // Live mode routes all mutations through explicit bridge endpoints rather than local Immer edits.
    notify('Use explicit bridge command for this action');
    return;
  }
  update((d) => {
    const m = d.mem.find((x) => x.id === id)!;
    const before = state(m);
    // A promotion or dispute opened after completion is a separate event.
    const cause = m.impact;
    if (cause && !d.mem.some((x) => !x.trashed && x.impact?.key === cause.key && needs(x)))
      m.impact = undefined;
    if (patch.trashed === undefined) {
      if (patch.status === 'edited') m.lifecycle = 'Edited';
      if (patch.status === 'verified') {
        m.agreement = 'Resolved';
        m.freshness = 'Current';
        m.lifecycle = 'Active';
        m.evidence =
          before.proofType === 'declared'
            ? 'Declared'
            : before.proofType === 'derived'
              ? 'Inferred'
              : 'Verified';
      }
      if (patch.status === 'disputed') {
        m.agreement = 'Disputed';
        if (!m.difference && note) m.difference = { type: 'contradiction', left: m.text, right: note };
      }
      if (patch.status === 'refuted') {
        m.lifecycle = 'Refuted';
        m.promotion = undefined;
        m.agreement = 'Resolved';
      }
      if (patch.status === 'needs_recheck') {
        m.freshness = 'Stale';
        if (before.lifecycle === 'Proposal') m.lifecycle = 'Active';
      }
    } else if (patch.status === 'needs_recheck') m.freshness = 'Stale';
    // User wording supersedes the inference, while the original citation stays attached for review.
    if (patch.text !== undefined && patch.text !== original.text) {
      m.proofType = 'declared';
      m.evidence = 'Declared';
      m.declaredAt = Date.now();
      m.summary = undefined;
      m.promotion = undefined;
    }
    Object.assign(m, patch);
    event(d, m, action, note);
    if (invalidate) cascade(d, m);
    if (m.status === 'verified' && original.status !== 'verified') {
      for (const child of d.mem.filter(
        (n) => n.parent === id && !n.trashed && n.status === 'premise_tainted',
      )) {
        child.status = 'needs_recheck';
        event(
          d,
          child,
          'Premise verified',
          id + ' was checked. Confirm this memory separately.',
          'WitnessDB',
        );
      }
    }
  });
};

export async function rewrite(
  m: Mem,
  text: string,
  opts?: { action?: string; note?: string },
): Promise<boolean> {
  text = text.trim();
  if (!text || text === m.text || !writable(m.scope)) return false;
  if (liveMode) {
    const res = await liveMutate<{ uid?: string; newId?: string; state?: LiveStateResponse }>(
      '/api/memory/edit',
      {
        mountId: m.mountId,
        id: m.rawId,
        claim: text,
        expectedText: m.text,
        action: opts?.action ?? 'Edited',
        note: opts?.note,
      },
      {
        routePatch: (r) => (r.uid ? { proof: r.uid } : undefined),
      },
    );
    if (res.uid) {
      notify(
        opts?.action === 'Restored wording'
          ? 'Wording restored'
          : 'Declared by you · Previous wording saved in History',
      );
      return true;
    }
    return false;
  }
  const note =
    opts?.note ??
    (state(m).evidence === 'Inferred'
      ? 'Replaces an inference from ' + m.agent + '.'
      : 'Previous wording retained.');
  change(m.id, opts?.action ?? 'Edited', note, { text, status: m.status === 'proposal' ? 'proposal' : 'edited' }, true);
  notify(
    opts?.action === 'Restored wording'
      ? 'Wording restored'
      : 'Declared by you · Previous wording saved in History',
  );
  return true;
}

export function backup() {
  const payload = liveMode && liveMeta ? liveMeta.rawState : db;
  download('witness-memory.json', JSON.stringify(payload, null, 2), 'application/json');
}
export const date = (n: number) =>
  new Date(n).toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
export function age(n: number) {
  const min = Math.floor((Date.now() - n) / 60000);
  return min < 1
    ? 'now'
    : min < 60
      ? min + 'm ago'
      : min < 1440
        ? Math.floor(min / 60) + 'h ago'
        : Math.floor(min / 1440) + 'd ago';
}
const listeners = new Set<() => void>();
let version = 0;
export function pulse() {
  version++;
  listeners.forEach((f) => f());
}
function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}
export const useLive = () => useSyncExternalStore(subscribe, () => version);
export let banner = '',
  saving = false,
  toastText = '',
  modal: ReactNode = null;
export let pop: { box: DOMRect; content: ReactNode; owner: HTMLElement } | null = null;
export let mobileNav = false;
let timer: number, connection: IDBDatabase, channel: BroadcastChannel | undefined;
let pending = 0,
  diskRevision = 'initial';
export function notify(message: string) {
  toastText = message;
  clearTimeout(timer);
  timer = window.setTimeout(() => {
    toastText = '';
    pulse();
  }, 2600);
  pulse();
}
export function show(node: ReactNode) {
  pop = null;
  modal = node;
  mobileNav = false;
  pulse();
}
export function hide() {
  pop = null;
  modal = null;
  pulse();
}
export function popup(owner: HTMLElement, content: ReactNode, replace = false) {
  if (pop?.owner === owner && !replace) return dismiss();
  pop = { box: owner.getBoundingClientRect(), owner, content };
  pulse();
}
export function dismiss() {
  const owner = pop?.owner;
  pop = null;
  pulse();
  owner?.focus({ preventScroll: true });
}
export function rail(open: boolean) {
  mobileNav = open;
  pulse();
}
export function preference(next: Partial<Prefs>) {
  prefs = { ...prefs, ...next, ...(next.feed === undefined ? {} : { customFeed: true }) };
  try {
    localStorage.setItem(prefKey, JSON.stringify(prefs));
  } catch {
    notify('Unable to save preferences on this device');
  }
  pulse();
}
export function download(name: string, text: string, mime = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type: mime })),
    a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export async function copy(s: string) {
  try {
    await navigator.clipboard.writeText(s);
    notify('Copied to clipboard');
    return true;
  } catch {
    notify('Clipboard access unavailable');
    return false;
  }
}
const readDisk = () =>
  new Promise<Library | undefined>((resolve, reject) => {
    const r = connection.transaction('db').objectStore('db').get('library');
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
function write(next: Library) {
  if (liveMode || banner || !connection) return;
  saving = true;
  pending++;
  const tx = connection.transaction('db', 'readwrite'),
    table = tx.objectStore('db'),
    r = table.get('library');
  let conflict = false;
  r.onsuccess = () => {
    if (banner || (r.result && r.result.revision !== diskRevision)) {
      conflict = true;
      tx.abort();
      return;
    }
    table.put(next, 'library');
  };
  tx.oncomplete = () => {
    diskRevision = next.revision;
    saving = --pending !== 0;
    channel?.postMessage(diskRevision);
    pulse();
  };
  tx.onabort = () => {
    saving = --pending !== 0;
    banner = conflict
      ? 'A second tab saved newer changes. Export this copy before reloading.'
      : 'Storage failed. Export a copy before leaving this window.';
    pulse();
  };
}
export function update(fn: (library: Library) => void) {
  if (liveMode) return;
  db = produce(db, (x) => {
    fn(x);
    x.revision = uid();
  });
  write(db);
  pulse();
}

export async function boot() {
  const hashRoute = () =>
    location.hash
      ? (Object.fromEntries(new URLSearchParams(location.hash.slice(1))) as Partial<Route>)
      : {};

  // Detect live WitnessDB bridge cleanly without ever falling back to demo data if bridge is present
  const bridgeHint = isBridgeAvailableHint();
  const health = bridgeHint ? { ok: true, lockedAgent: null as string | null } : await probeBridgeHealth();

  if (bridgeHint || health?.ok) {
    liveMode = true;
    db = emptyLiveLibrary();
    const fromHash = hashRoute();
    const requestedAgent = health?.lockedAgent ?? fromHash.as ?? '';
    loc = { ...initial, ...fromHash, as: requestedAgent };

    try {
      const stateResp = await fetchLiveState(requestedAgent);
      applyLiveResponse(stateResp, true);
    } catch (err) {
      liveConnected = false;
      liveError = err instanceof Error ? err.message : 'Unable to connect to WitnessDB local bridge.';
      loc = normalize(loc);
      pulse();
    }

    addEventListener('popstate', () => {
      modal = null;
      pop = null;
      const nextHash = hashRoute();
      const prevAs = loc.as;
      loc = normalize(nextHash);
      pulse();
      if (loc.as !== prevAs && !liveMeta?.lockedAgent) {
        void refreshLive(loc.as, true);
      }
    });

    // Refresh silently on window focus / visibilitychange without clobbering unsaved drafts or open dialogs
    const safeFocusRefresh = () => {
      if (document.visibilityState === 'hidden') return;
      if (saving || modal || document.activeElement?.matches('input,textarea,[contenteditable]')) return;
      void refreshLive(loc.as, true);
    };
    addEventListener('focus', safeFocusRefresh);
    document.addEventListener('visibilitychange', safeFocusRefresh);
    addEventListener('beforeunload', (e) => {
      if (saving) {
        e.preventDefault();
        e.returnValue = true;
      }
    });
    return;
  }

  // Standalone offline prototype mode (IndexedDB + seed() untouched)
  try {
    connection = await new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open(dbKey, 1);
      r.onupgradeneeded = () => r.result.createObjectStore('db');
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    const stored = await readDisk();
    db = stored || seed();
    if (stored)
      for (const m of db.mem)
        if (!m.proofType && Number(m.id.slice(2)) <= 23) {
          const pinned = m.pin;
          seedSignals(m);
          if (pinned !== undefined) m.pin = pinned;
        }
    // Earlier builds recorded edits as events before they tracked human authorship.
    if (stored)
      for (const m of db.mem) {
        if (m.declaredAt) continue;
        const edit = db.events.find(
          (e) =>
            e.mem.id === m.id &&
            e.who === 'You' &&
            ['Edited', 'Restored wording'].includes(e.action) &&
            e.mem.text === m.text,
        );
        if (edit) {
          m.declaredAt = edit.at;
          m.proofType = 'declared';
          m.evidence = 'Declared';
        }
      }
    const upgrade = !db.eventExamples;
    addReviewExamples(db);
    diskRevision = db.revision;
    if (!stored || upgrade) {
      db.revision = uid();
      write(db);
    }
    if (window.BroadcastChannel) {
      channel = new BroadcastChannel(dbKey);
      channel.onmessage = async () => {
        const stored = await readDisk();
        if (!stored || stored.revision === diskRevision || pending || banner) return;
        if (modal || document.activeElement?.matches('input,textarea,[contenteditable]')) {
          banner = 'Another tab changed this workspace. Export your edits or reload the latest copy.';
          pulse();
          return;
        }
        db = stored;
        addReviewExamples(db);
        diskRevision = stored.revision;
        loc = normalize(loc);
        pulse();
      };
    }
  } catch {
    db = seed();
    addReviewExamples(db);
    banner = 'Device storage is unavailable. Export your memory before closing.';
  }
  const readRoute = () =>
    normalize(
      location.hash ? (Object.fromEntries(new URLSearchParams(location.hash.slice(1))) as Route) : initial,
    );
  loc = readRoute();
  window.history.replaceState({}, '', url());
  addEventListener('popstate', () => {
    modal = null;
    pop = null;
    loc = readRoute();
    pulse();
  });
  addEventListener('beforeunload', (e) => {
    if (saving || banner) {
      e.preventDefault();
      e.returnValue = true;
    }
  });
}
