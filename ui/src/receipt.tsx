import { useMemo, useState, useEffect } from 'react';
import {
  ChevronRight,
  Copy,
  ReceiptText,
  Download,
  X,
  ChevronDown,
  Pin,
  ShieldCheck,
  History,
  TriangleAlert,
  Terminal,
} from 'lucide-react';
import { Btn, Tabs, Empty, Select } from './ui';
import { displayId, type Mem } from './model';
import { state, axes } from './signals';
import * as S from './store';
import { fetchLiveRecall, type LiveRecallResponse } from './live';
import { traceBatch, setBatch } from './trace-import';
import { type Entry, type Report, type Decision, buckets, subtotal } from './trace';
type Bucket = (typeof buckets)[number];
const reason: Record<Bucket, string> = {
  Pinned: 'Explicitly prioritized',
  Verified: 'Current, verified evidence',
  Historical: 'Dated context only',
  Disputes: 'Conflict warning only',
  Session: 'Current session context',
};
function bucket(m: Mem): Bucket {
  if (state(m).agreement === 'Disputed') return 'Disputes';
  if (m.pin) return 'Pinned';
  if (S.mount(m.scope)?.level === 'Session') return 'Session';
  if (m.historical) return 'Historical';
  return 'Verified';
}
export function receipt(limit: number): Report {
  let used = 0;
  const hidden = S.shadowed();
  const candidates = S.readable()
    .filter((m) => !m.trashed)
    .slice()
    .sort((a, b) => buckets.indexOf(bucket(a)) - buckets.indexOf(bucket(b)) || b.at - a.at);
  const entries = candidates.map((m) => {
    const group = bucket(m),
      s = state(m);
    const path = S.src(m.source).path;
    const context =
      group === 'Disputes'
        ? 'Unresolved conflict in ' + path + '. Do not rely on this claim. Request a review.'
        : group === 'Historical'
          ? 'Historical context only. ' + m.text
          : m.text;
    const excerpt = group === 'Disputes' ? '' : m.quote;
    const payload = JSON.stringify({
      id: m.id,
      scope: m.scope,
      agent: m.agent,
      kind: m.kind,
      group,
      context,
      source: path,
      revision: m.rev + 1,
      excerpt,
      state: axes(m),
      difference: m.difference?.type,
    });
    const cost = Math.ceil(new TextEncoder().encode(payload).length / 4);
    let decision: Decision = 'Included',
      why = reason[group];
    const replacement = hidden.get(m.id);
    if (replacement) {
      decision = 'Omitted';
      why = 'Overridden by ' + replacement.id + ' in ' + S.mount(replacement.scope)!.name;
    } else if (s.freshness === 'Stale') {
      decision = 'Stale excluded';
      why = m.status === 'premise_tainted' ? 'Upstream premise changed' : 'Source changed';
    } else if (s.freshness === 'Expired') {
      decision = 'Omitted';
      why = 'Expired';
    } else if (s.lifecycle === 'Refuted' || s.lifecycle === 'Proposal') {
      decision = 'Omitted';
      why = s.lifecycle === 'Proposal' ? 'Unaccepted proposal' : 'Refuted';
    } else if (s.lifecycle === 'Edited') {
      decision = 'Omitted';
      why = 'Edit awaits verification';
    } else if (group === 'Verified' && s.evidence !== 'Verified') {
      decision = 'Omitted';
      why = 'Outside the verified context';
    } else if (used + cost > limit) {
      decision = 'Omitted';
      why = 'Insufficient budget';
    } else used += cost;
    return {
      id: m.id,
      group,
      why,
      decision,
      tokens: decision === 'Included' ? cost : 0,
      cost,
      payload: decision === 'Included' ? JSON.parse(payload) : undefined,
    };
  });
  return {
    project: S.loc.project,
    stack: S.stack().name,
    agent: S.loc.as || 'All agents',
    basis: 'Local replay · estimated at 4 UTF-8 bytes per token',
    limit,
    used,
    entries,
  };
}
export function showDecision(m: Mem) {
  const b = traceBatch();
  if (b && b.selected !== -1) setBatch({ ...b, selected: -1 });
  S.go('receipt', { proof: m.id, item: '-1' });
}
export function Receipt() {
  const batch = traceBatch(),
    index = batch?.selected ?? -1;
  return <Inspection key={(batch?.key || S.stack().id) + ':' + index} trace={batch?.reports[index]} />;
}
function recorded(n: number | null) {
  return n === null ? '—' : String(n);
}
function Inspection({ trace }: { trace?: Report }) {
  const batch = traceBatch();
  const [limit, set] = useState(1200);
  const [engineRecall, setEngineRecall] = useState<LiveRecallResponse | null>(null);
  const isLive = S.isLive();

  useEffect(() => {
    if (!isLive || trace) {
      setEngineRecall(null);
      return;
    }
    const ctrl = new AbortController();
    fetchLiveRecall({ budget: limit }, S.loc.as, ctrl.signal)
      .then((r) => {
        if (!ctrl.signal.aborted) setEngineRecall(r);
      })
      .catch(() => {
        if (!ctrl.signal.aborted) setEngineRecall(null);
      });
    return () => ctrl.abort();
  }, [isLive, trace, limit, S.loc.as, S.db]);

  const result = useMemo(() => trace || receipt(limit), [trace, limit, S.db, S.loc.project]);
  const { entries } = result;
  const included = entries.filter((e) => e.decision === 'Included');
  const omitted = entries.filter((e) => e.decision === 'Omitted');
  const stale = entries.filter((e) => e.decision === 'Stale excluded');
  const sum = subtotal(included);
  const used = result.used ?? sum;
  const target = !trace && S.loc.proof ? entries.find((e) => e.id === S.loc.proof) : undefined;
  const [tab, select] = useState<string>(
    target?.decision ??
      (included.length
        ? 'Included'
        : omitted.length
          ? 'Omitted'
          : stale.length
            ? 'Stale excluded'
            : 'Included'),
  );
  useEffect(() => {
    if (target) document.querySelector('.report .asset.pressed')?.scrollIntoView({ block: 'nearest' });
  }, [target]);
  const [group, pick] = useState(''),
    [page, more] = useState(target ? Math.max(40, entries.indexOf(target) + 1) : 40);
  const groupIcons: Record<string, typeof Pin> = {
    Pinned: Pin,
    Verified: ShieldCheck,
    Historical: History,
    Disputes: TriangleAlert,
    Session: Terminal,
  };
  const items = entries.filter((e) => e.decision === tab && (!group || e.group === group));
  const slices = new Map<string, Entry[]>();
  for (const b of buckets) if (!trace || included.some((e) => e.group === b)) slices.set(b, []);
  for (const e of included) {
    if (!slices.has(e.group)) slices.set(e.group, []);
    slices.get(e.group)!.push(e);
  }
  const exportText = () => JSON.stringify(result, null, 2);
  function change(v: string, b = '') {
    select(v);
    pick(b);
    more(40);
    if (S.loc.proof) S.proof('');
  }
  const missing = included.some((e) => e.tokens === null);
  const note = missing
    ? 'Some token counts were not recorded.'
    : sum !== used
      ? 'The harness reported ' + used + ' tokens. The listed memories account for ' + sum + '.'
      : '';
  const time = trace?.timestamp;
  const stamp =
    time && /^\d{4}-\d{2}-\d{2}T/.test(time) && Number.isFinite(Date.parse(time))
      ? S.date(Date.parse(time))
      : time;
  const meta = [trace ? result.basis : 'Local estimate', result.agent, result.stack, result.tokenizer]
    .filter(Boolean)
    .join(' · ');
  return (
    <div className="content scroll receipt">
      <div className="report">
        <div className="inline">
          <h2>Token budget</h2>
          <div className="spacer" />
          <Btn label="Copy recall receipt" icon={Copy} onClick={() => S.copy(exportText())} />
          <Btn
            label="Export recall receipt"
            icon={Download}
            onClick={() => S.download('recall-receipt.json', exportText(), 'application/json')}
          />
        </div>
        <div className="receipt-meta">
          <span className="summary-text">{meta}</span>
          <div className="spacer" />
          {!trace && (
            <Select
              value={String(limit)}
              aria-label="Token budget"
              onChange={(e) => {
                set(Number(e.target.value));
                change('Included');
              }}
              options={[400, 800, 1200, 2400].map((n) => [String(n), n + ' tokens'])}
            />
          )}
        </div>
        {batch && trace && (
          <div className="runbar">
            <code className="cut">{trace.trace_id || trace.session || batch.name}</code>
            {trace && (
              <span className="cut trace-time" title={[batch.name, time].filter(Boolean).join(' · ')}>
                {[trace.project, trace.session !== trace.trace_id ? trace.session : null, stamp]
                  .filter(Boolean)
                  .join(' · ') || (trace.trace_id ? batch.name : '')}
              </span>
            )}
            <div className="spacer" />
            <Btn label="Remove imported trace" icon={X} onClick={() => setBatch(null)} />
          </div>
        )}
        <table aria-label="Token breakdown">
          <thead>
            <tr>
              <th>Context</th>
              <th>Memories</th>
              <th>Tokens</th>
            </tr>
          </thead>
          <tbody>
            {Array.from(slices, ([b, rows]) => {
              const Glyph = groupIcons[b] || ReceiptText;
              return (
                <tr key={b} className={group === b ? 'picked' : ''}>
                  <td>
                    <button
                      aria-pressed={group === b}
                      onClick={() => change('Included', group === b ? '' : b)}
                    >
                      <Glyph size={15} />
                      {b}
                      <ChevronRight size={12} />
                    </button>
                  </td>
                  <td>{rows.length}</td>
                  <td>{recorded(subtotal(rows))}</td>
                </tr>
              );
            })}
          </tbody>
          <tfoot>
            <tr>
              <th>Total</th>
              <td>{included.length}</td>
              <td>
                {recorded(used)}
                {result.limit != null ? ' / ' + result.limit : ''} tokens
              </td>
            </tr>
          </tfoot>
        </table>
        {note && <p className="trace-note">{note}</p>}
        {!trace && isLive && engineRecall && !engineRecall.engineReceiptAvailable && engineRecall.reason && (
          <p className="trace-note">{engineRecall.reason}</p>
        )}
        {used !== null && result.limit !== null && used > result.limit && (
          <p className="trace-note">{used - result.limit} tokens over budget</p>
        )}
        <Tabs
          id={tab}
          list={[
            ['Included', 'Included', included.length],
            ['Omitted', 'Omitted', omitted.length],
            ['Stale excluded', 'Stale excluded', stale.length],
          ]}
          onChange={(v) => change(v)}
        />
        {group && (
          <div className="line">
            {group}
            <div className="spacer" />
            <Btn onClick={() => change(tab)}>Show all</Btn>
          </div>
        )}
        {items
          .slice(0, page)
          .map((e, i) =>
            trace ? <RecordedEntry key={tab + group + i} entry={e} /> : <ReplayEntry entry={e} key={e.id} />,
          )}
        {items.length > page && (
          <Btn className="show-next" onClick={() => more(page + 40)}>
            Show more
          </Btn>
        )}
        {!items.length && (
          <Empty
            icon={ReceiptText}
            title={!entries.length ? 'No decisions recorded' : 'No memories in this group'}
            note={entries.length ? 'Choose another category.' : undefined}
          />
        )}
      </div>
    </div>
  );
}
function ReplayEntry({ entry: e }: { entry: Entry }) {
  const m = S.readable().find((m) => m.id === e.id)!;
  return (
    <button
      className={'asset ' + (S.loc.proof === m.id ? 'pressed' : '')}
      onClick={() => S.go('explore', { proof: S.shadowed().get(m.id)?.id || m.id })}
    >
      <code>{displayId(m)}</code>
      <span className="flexible">
        <strong>{e.group === 'Disputes' && e.payload ? e.payload.context : m.text}</strong>
        <small>{e.why}</small>
      </span>
      <code>{e.tokens} tokens</code>
      <ChevronRight size={14} />
    </button>
  );
}
function RecordedEntry({ entry: e }: { entry: Entry }) {
  const excluded = e.decision !== 'Included';
  return (
    <details className="recorded">
      <summary className="asset">
        {e.text && (
          <code className="cut" title={e.id}>
            {e.id}
          </code>
        )}
        <span className="flexible">
          <strong>{e.text || e.id}</strong>
          <small>{e.why || 'Reason not recorded'}</small>
        </span>
        <code>{e.tokens === null ? '—' : e.tokens + ' tokens'}</code>
        <ChevronDown size={14} />
      </summary>
      <dl>
        {[
          ['Memory', e.id],
          ['Decision', e.decision],
          ['Context', e.group],
          ['Scope', e.scope],
          ['Source', e.source],
          ['Tokens used', e.tokens === null ? 'Not recorded' : String(e.tokens)],
          ['Candidate cost', excluded && e.cost != null ? e.cost + ' tokens' : null],
        ].map(
          ([k, v]) =>
            v && (
              <div key={k}>
                <dt>{k}</dt>
                <dd>{v}</dd>
              </div>
            ),
        )}
      </dl>
    </details>
  );
}
