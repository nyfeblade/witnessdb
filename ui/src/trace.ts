// Only normalized recall data crosses this boundary. Never retain the enclosing conversation.
export const buckets = ['Pinned', 'Verified', 'Historical', 'Disputes', 'Session'] as const;
export type Decision = 'Included' | 'Omitted' | 'Stale excluded';
export type Entry = {
  id: string;
  group: string;
  decision: Decision;
  why: string;
  tokens: number | null;
  cost?: number | null;
  text?: string;
  source?: string;
  scope?: string;
  payload?: { context?: string };
};
export type Report = {
  agent?: string;
  project?: string;
  stack?: string;
  session?: string;
  timestamp?: string;
  trace_id?: string;
  tokenizer?: string;
  basis: string;
  limit: number | null;
  used: number | null;
  entries: Entry[];
};
type Obj = Record<string, unknown>;
export const MAX_BYTES = 8 * 1024 * 1024;
const object = (v: unknown): v is Obj => v !== null && typeof v === 'object' && !Array.isArray(v);
const field = (v: Obj, ...keys: string[]) => keys.map((k) => v[k]).find((x) => x !== undefined && x !== null);
function str(x: unknown) {
  if (typeof x === 'string') return x.trim() || undefined;
  if (typeof x === 'number' && Number.isSafeInteger(x)) return String(x);
}
const norm = (v: unknown) => (str(v) || '').toLowerCase().replace(/[ .-]+/g, '_');
function count(v: unknown, where: string): number | null {
  if (v == null) return null;
  const n = typeof v === 'string' && /^\d+$/.test(v) ? Number(v) : v;
  if (typeof n !== 'number' || !Number.isSafeInteger(n) || n < 0)
    throw Error(where + ' must be a non-negative whole number.');
  return n;
}
export function subtotal(entries: Entry[]) {
  let value = 0;
  for (const e of entries) {
    if (e.decision !== 'Included') continue;
    if (e.tokens === null) return null;
    value += e.tokens;
    if (!Number.isSafeInteger(value)) throw Error('The total token count is too large.');
  }
  return value;
}
function entry(value: unknown, idx: number, defaultDecision?: string): Entry {
  const at = 'Memory ' + (idx + 1);
  if (!object(value)) throw Error(at + ' needs a memory ID and a decision.');
  const memory = object(value.memory) ? value.memory : object(value.payload) ? value.payload : {};
  const id = str(field(value, 'memory_id', 'memoryId', 'belief_id', 'id')) || str(memory.id);
  if (!id) throw Error(at + ' is missing its memory ID.');
  const action = norm(
    field(value, 'decision', 'outcome') ??
      defaultDecision ??
      (value.included === true
        ? 'included'
        : value.included === false
          ? 'excluded'
          : field(value, 'action', 'status')),
  );
  const why =
    str(
      field(value, 'reason', 'why', 'explanation', 'reason_code', 'exclusion_reason', 'inclusion_reason'),
    ) || (Array.isArray(value.reasons) ? value.reasons.map(str).filter(Boolean).join(' · ') : '');
  const stale =
    value.stale === true ||
    norm(value.freshness) === 'stale' ||
    /^(stale|source_changed|needs_recheck|stale_excluded|premise_tainted|stale_source)$/.test(
      norm(value.reason_code ?? why),
    );
  let decision: Decision;
  if (['include', 'included', 'selected', 'injected', 'used'].includes(action)) decision = 'Included';
  else if (['stale', 'stale_excluded', 'excluded_stale', 'skipped_stale', 'needs_recheck'].includes(action))
    decision = 'Stale excluded';
  else if (
    ['omit', 'omitted', 'excluded', 'exclude', 'rejected', 'skipped', 'filtered', 'dropped'].includes(action)
  )
    decision = stale ? 'Stale excluded' : 'Omitted';
  else throw Error(at + ' needs an included, omitted, excluded or stale_excluded decision.');
  const reported = count(
    field(
      value,
      'tokens_used',
      'tokensUsed',
      'used_tokens',
      'actual_tokens',
      'tokens',
      'token_count',
      'tokenCount',
    ),
    at + ' token count',
  );
  const cost = count(
    field(value, 'cost', 'candidate_tokens', 'token_cost', 'tokenCost'),
    at + ' candidate cost',
  );
  const category = str(field(value, 'group', 'bucket', 'category', 'section')) || 'Other';
  const group = buckets.find((b) => b.toLowerCase() === category.toLowerCase()) || category;
  return {
    id,
    group,
    decision,
    why,
    tokens: decision === 'Included' ? reported : 0,
    cost: cost ?? (decision !== 'Included' && reported ? reported : undefined),
    text:
      str(field(value, 'text', 'context', 'claim', 'title', 'content')) ||
      str(field(memory, 'text', 'context', 'claim', 'title', 'content')) ||
      str(value.memory),
    source: str(field(value, 'source', 'source_ref', 'sourceRef')) || str(memory.source),
    scope: str(value.scope) || str(memory.scope),
  };
}
function runId(v: Obj) {
  return str(field(v, 'recall_id', 'recallId', 'trace_id', 'traceId', 'run_id', 'runId', 'request_id'));
}
function report(v: Obj, entries: Entry[]): Report {
  const budget = field(v, 'token_budget', 'tokenBudget', 'budget_tokens', 'budget', 'limit', 'max_tokens');
  const limit = count(object(budget) ? field(budget, 'limit', 'max', 'total') : budget, 'Token budget');
  const used = count(
    field(v, 'tokens_used', 'tokensUsed', 'used_tokens', 'total_tokens', 'totalTokens', 'used') ??
      (object(budget) ? budget.used : null),
    'Reported total',
  );
  const estimated =
    v.estimated === true ||
    v.is_estimate === true ||
    v.actual === false ||
    /estimat|replay|approx/i.test(String(v.basis ?? v.count_type ?? v.token_source ?? ''));
  const agent = object(v.agent)
    ? str(v.agent.name)
    : str(field(v, 'agent', 'agent_id', 'agent_name', 'harness'));
  const session = str(field(v, 'session', 'session_id', 'sessionId'));
  subtotal(entries);
  return {
    agent,
    session,
    trace_id: runId(v),
    project: str(v.project),
    stack: str(v.stack),
    tokenizer: str(v.tokenizer),
    timestamp: str(field(v, 'timestamp', 'created_at', 'time')),
    basis: estimated ? 'Imported estimate' : 'Harness trace',
    limit,
    used,
    entries,
  };
}
const isRecall = (v: Obj) =>
  [v.type, v.event, v.name].some((t) =>
    /^(witness(db)?_)?(memory_)?recall(_(receipt|result|decision|start|end|summary|item))?$/.test(norm(t)),
  );
function parseText(input: string): unknown {
  const raw = input.replace(/^\uFEFF/, '').trim();
  if (!raw) throw Error('Choose a file or paste a recall trace.');
  if (new TextEncoder().encode(raw).length > MAX_BYTES) throw Error('Use a trace smaller than 8 MB.');
  try {
    return JSON.parse(raw);
  } catch {
    const lines = raw.split(/\r?\n/);
    if (lines.length === 1) throw Error('Invalid JSON. Check the quotes and brackets.');
    return lines.flatMap((s, i) => {
      if (!s.trim()) return [];
      try {
        return [JSON.parse(s)];
      } catch {
        throw Error('Could not read line ' + (i + 1) + '. Use a JSON document or one JSON object per line.');
      }
    });
  }
}
export function parseTrace(input: string): Report[] {
  const traces: Report[] = [];
  const streams = new Map<string, { meta: Obj; entries: Entry[] }>();
  let rows = 0;
  function add(list: Entry[], value: unknown, def?: string) {
    if (++rows > 20000) throw Error('Split the trace into files with at most 20,000 memory decisions.');
    list.push(entry(value, list.length, def));
  }
  function visit(value: unknown, parent: Obj = {}, depth = 0) {
    if (depth > 10) throw Error('The trace is nested too deeply. Export just the recall events.');
    const next = (obj: unknown, meta = parent) => visit(obj, meta, depth + 1);
    if (Array.isArray(value)) {
      for (const item of value) next(item);
      return;
    }
    if (!object(value)) return;
    const meta = { ...parent, ...value };
    if (runId(value)) meta.trace_id = runId(value);
    const list = field(value, 'entries', 'memories', 'decisions', 'items', 'candidates');
    const split = ['included', 'omitted', 'excluded', 'stale_excluded'].filter((k) =>
      Array.isArray(value[k]),
    );
    if (
      (Array.isArray(list) &&
        (isRecall(value) || !value.type || value.entries || value.decisions || value.memories)) ||
      split.length
    ) {
      const items: Entry[] = [];
      if (Array.isArray(list)) for (const item of list) add(items, item);
      else for (const type of split) for (const item of value[type] as unknown[]) add(items, item, type);
      if (items.length || isRecall(value) || value.entries) traces.push(report(meta, items));
      return;
    }
    // Logs can interleave recall events with unrelated provider requests and tool output.
    const context = {
      basis: meta.basis,
      estimated: meta.estimated,
      token_budget: meta.token_budget ?? meta.tokenBudget ?? meta.budget ?? meta.limit,
      trace_id: runId(meta),
      agent: meta.agent,
      project: meta.project,
      session: meta.session ?? meta.session_id,
      timestamp: meta.timestamp,
      stack: meta.stack,
      tokenizer: meta.tokenizer,
    };
    const nested = field(value, 'recall_receipt', 'recallReceipt', 'receipt', 'receipts', 'events', 'traces');
    if (object(nested) || Array.isArray(nested)) {
      next(nested, context);
      return;
    }
    if (typeof nested === 'string' && nested.trim().startsWith('{')) {
      next(parseText(nested), context);
      return;
    }
    if (value.type === 'response_item' && object(value.payload)) {
      next(value.payload, context);
      return;
    }
    const single =
      'decision' in value ||
      typeof value.included === 'boolean' ||
      'outcome' in value ||
      'memory_id' in value ||
      'memoryId' in value;
    if (!single) {
      const record = field(value, 'data', 'payload', 'attributes', 'result');
      if (
        object(record) &&
        (isRecall(value) ||
          isRecall(record) ||
          record.recall_receipt ||
          record.receipt ||
          Array.isArray(record.entries))
      ) {
        next({ ...record, type: 'recall' }, context);
        return;
      }
    }
    if (
      value.type === 'function_call_output' ||
      value.type === 'tool_result' ||
      value.role === 'tool' ||
      object(value.result)
    ) {
      const output = object(value.result) ? value.result.content : (value.output ?? value.content);
      for (const part of Array.isArray(output) ? output : [output]) {
        const content = object(part) && part.type === 'text' ? part.text : part;
        if (typeof content === 'string') {
          let payload: unknown;
          try {
            payload = JSON.parse(content);
          } catch {
            continue;
          }
          if (
            object(payload) &&
            (isRecall(payload) || payload.recall_receipt || payload.receipt || Array.isArray(payload.entries))
          )
            next(payload, context);
        } else if (object(content) && (isRecall(content) || content.recall_receipt || content.receipt))
          next(content, context);
      }
      return;
    }
    if (!isRecall(value) && (!single || (!value.memory_id && !value.memoryId && !value.id && !value.memory)))
      return;
    if (!single && value.type === 'recall_receipt')
      throw Error('This receipt has no memory decisions. Include an entries array.');
    const id = runId(value) || runId(meta) || '';
    let stream = streams.get(id);
    if (!stream) {
      stream = { meta: {}, entries: [] };
      streams.set(id, stream);
    }
    if (single) {
      if (!stream.entries.length) stream.meta = { ...context, ...stream.meta, trace_id: id };
      for (const key of ['token_budget', 'tokenBudget', 'budget', 'limit', 'basis', 'estimated', 'tokenizer'])
        if (value[key] != null) stream.meta[key] = value[key];
      add(stream.entries, value);
    } else
      stream.meta = {
        ...stream.meta,
        ...Object.fromEntries(Object.entries(meta).filter(([, v]) => v != null)),
      };
  }
  visit(parseText(input));
  for (const stream of streams.values())
    if (stream.entries.length) traces.push(report(stream.meta, stream.entries));
  if (!traces.length)
    throw Error(
      'No recall decisions found. Include a memory ID and decision for each item. Request totals alone cannot explain individual memories.',
    );
  if (traces.length > 500) throw Error('Choose a file with at most 500 recalls.');
  return traces;
}
