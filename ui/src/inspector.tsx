import type { ReviewEvent } from './review';
import { AccessLine } from './access';
import { ChevronRight, ChevronLeft } from 'lucide-react';
import { useState, useMemo, useLayoutEffect, useEffect, useRef } from 'react';
import { diffLines, diffWordsWithSpace } from 'diff';
import {
  FileText,
  FoldVertical,
  UnfoldVertical,
  Layers3,
  Clock3,
  CircleCheck,
  Activity,
  SquareStack,
  Check,
  Pencil,
  ArrowUp,
  ArrowUpRight,
  ArrowRight,
  CircleSlash,
  Network,
  FolderSearch,
  Terminal,
  Quote,
  UserRound,
  Link2,
  Ellipsis,
  Lock,
  GitBranch,
  Columns2,
  Rows2,
  Copy,
  GitCommitHorizontal,
  Undo2,
  TriangleAlert,
  X,
  CornerDownRight,
  ShieldCheck,
  FileDiff,
  History as Clock,
} from 'lucide-react';
import { type Mem, type Source, type Entry, displayId, needs } from './model';
import * as S from './store';
import { fetchLiveAudit, type LiveAuditResponse } from './live';
import { state, axes, axisNames, type ProofType } from './signals';
import { owner } from './pages';
import { pageIcon } from './page-actions';
import { Btn, Menu, Option, ask } from './ui';
import { History, Diff, editSource, sourceIcon } from './evidence';
import { Comparison, DifferenceTag } from './badges';
import { Edit, recheck, proposal, promote, more, trash, Seal, ProofLink } from './proof';
import { AgentIcon, branch, tone, reason, type Row } from './topics';
import { levelIcon } from './scopes';

const symbols = {
  derived: Network,
  structural: FolderSearch,
  empirical: Terminal,
  declared: UserRound,
  direct: Quote,
};
const names = {
  derived: 'Derived',
  structural: 'Structural',
  empirical: 'Empirical',
  declared: 'Declared',
  direct: 'Direct',
};
function Kind({ type }: { type: ProofType }) {
  const I = symbols[type];
  return (
    <span
      className="type"
      data-tip={
        {
          direct: 'Quoted from a source',
          declared: 'Established by a person',
          derived: 'Based on another memory',
          structural: 'Backed by a watched path',
          empirical: 'Backed by a test or run',
        }[type]
      }
    >
      <I size={14} />
      {names[type]}
    </span>
  );
}
function Signals({ m, short = false }: { m: Mem; short?: boolean }) {
  return (
    <dl className={short ? 'signals signal-strip' : 'signals'}>
      {axes(m).map((v, i) => {
        const I = [ShieldCheck, Clock3, CircleCheck, Activity][i];
        return (
          <div key={i} data-tip={axisNames[i] + ' · ' + v}>
            <dt>{axisNames[i]}</dt>
            <dd className={v.toLowerCase()}>
              {short && <I size={14} />}
              {v}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}

type Line = { a: number; b: number; before?: string; after?: string; same?: boolean };
function linePairs(before: string, after: string) {
  const pieces = diffLines(before, after, { maxEditLength: 1000, timeout: 60 }) || [
    { removed: true, added: false, value: before },
    { added: true, removed: false, value: after },
  ];
  const result: Line[] = [];
  let a = 1,
    b = 1;
  const lines = (text: string) => text.replace(/\n$/, '').split('\n');
  for (let k = 0; k < pieces.length; k++) {
    const part = pieces[k];
    if (!part.added && !part.removed) {
      for (const t of lines(part.value)) result.push({ before: t, after: t, a: a++, b: b++, same: true });
      continue;
    }
    const old = part.removed ? lines(part.value) : [];
    const next = part.added ? lines(part.value) : pieces[k + 1]?.added ? lines(pieces[++k].value) : [];
    for (let j = 0; j < Math.max(old.length, next.length); j++) {
      result.push({
        before: old[j],
        after: next[j],
        a: j < old.length ? a++ : 0,
        b: j < next.length ? b++ : 0,
      });
    }
  }
  return result;
}
function CodeDiff({ before, after, changesOnly }: { before: string; after: string; changesOnly?: boolean }) {
  const split = S.prefs.split;
  const [full, expand] = useState(false);
  const data = useMemo(
    () =>
      linePairs(before, after).map((l, index) => {
        if (l.same) return { ...l, left: l.before, right: l.after };
        const words = diffWordsWithSpace(l.before ?? '', l.after ?? '', { maxEditLength: 800, timeout: 40 });
        const left = words
          ? words.map((w, i) => (w.removed ? <del key={i}>{w.value}</del> : !w.added ? w.value : null))
          : l.before;
        const right = words
          ? words.map((w, i) => (w.added ? <ins key={i}>{w.value}</ins> : !w.removed ? w.value : null))
          : l.after;
        return { ...l, left, right, index };
      }),
    [before, after],
  );
  const clipped = changesOnly === undefined && data.length > 14 && data.some((l) => !l.same);
  const visible =
    changesOnly && data.some((l) => !l.same)
      ? data.filter((l) => !l.same)
      : clipped && !full
        ? data.filter((l, i) => !l.same || data.slice(Math.max(0, i - 2), i + 3).some((line) => !line.same))
        : data;
  return (
    <>
      {clipped && (
        <button className="context-toggle" onClick={() => expand(!full)}>
          {full ? 'Show changed lines' : 'Show full source'}
        </button>
      )}
      <div className={'code-diff scroll ' + (split ? 'split' : 'unified')}>
        {visible.map((l, i) =>
          split ? (
            <div key={i} className="splitline">
              <div className={l.same ? '' : l.a ? 'minus' : 'blank'}>
                <em>{l.a || ''}</em>
                <b>{!l.same && l.a ? '−' : ''}</b>
                <span>{l.left}</span>
              </div>
              <div className={l.same ? '' : l.b ? 'plus' : 'blank'}>
                <em>{l.b || ''}</em>
                <b>{!l.same && l.b ? '+' : ''}</b>
                <span>{l.right}</span>
              </div>
            </div>
          ) : (
            <div key={i}>
              {l.same ? (
                <div className="context">
                  <em>{l.a}</em>
                  <em>{l.b}</em>
                  <b />
                  <span>{l.before}</span>
                </div>
              ) : (
                <>
                  {!!l.a && (
                    <div className="minus">
                      <em>{l.a}</em>
                      <em />
                      <b>−</b>
                      <span>{l.left}</span>
                    </div>
                  )}
                  {!!l.b && (
                    <div className="plus">
                      <em />
                      <em>{l.b}</em>
                      <b>+</b>
                      <span>{l.right}</span>
                    </div>
                  )}
                </>
              )}
            </div>
          ),
        )}
      </div>
    </>
  );
}

function sourceMenu(el: HTMLElement, s: Source) {
  S.popup(
    el,
    <Menu title="Source">
      <Option icon={ArrowUpRight} onClick={() => S.go('sources', { source: s.id })}>
        View revisions
      </Option>
      <Option icon={Copy} onClick={() => S.copy(s.path)}>
        Copy path
      </Option>
      {S.loc.view !== 'history' && (
        <Option icon={Pencil} disabled={!S.writable(s.scope)} onClick={() => editSource(s)}>
          Update source
        </Option>
      )}
    </Menu>,
  );
}
function DiffModes() {
  return (
    <div className="mode inline">
      {[Rows2, Columns2].map((Icon, i) => (
        <Btn
          key={i}
          icon={Icon}
          label={i ? 'Split diff' : 'Unified diff'}
          aria-pressed={S.prefs.split === !!i}
          onClick={() => S.preference({ split: !!i })}
        />
      ))}
    </div>
  );
}
function FileBlock({
  s,
  m,
  revision,
  original = false,
  modes = false,
}: {
  s: Source;
  m: Mem;
  revision: number;
  original?: boolean;
  modes?: boolean;
}) {
  const changed = revision > m.rev && !original;
  const [context, showContext] = useState(!modes);
  return (
    <div className="file-block">
      <div className="file-head">
        <button className="path" title={s.path} onClick={() => S.go('sources', { source: s.id })}>
          <FileText size={15} />
          <code className="cut">{s.path}</code>
        </button>
        <div className="spacer" />
        <code>v{m.rev + 1}</code>
        {changed && (
          <>
            <ArrowRight size={12} />
            <code>v{revision + 1}</code>
          </>
        )}
        {modes && (
          <>
            <Btn
              label={context ? 'Show changed lines' : 'Show full source'}
              icon={context ? FoldVertical : UnfoldVertical}
              size={15}
              onClick={() => showContext(!context)}
            />
            <DiffModes />
          </>
        )}
        <Btn
          icon={Ellipsis}
          size={16}
          label={'Source actions · ' + s.path}
          onClick={(e) => sourceMenu(e.currentTarget, s)}
        />
      </div>
      {changed ? (
        <CodeDiff
          before={s.revs[m.rev].body}
          after={s.revs[revision].body}
          changesOnly={modes ? !context : undefined}
        />
      ) : (
        <div className="quote-block">
          <Quote size={16} />
          <pre>
            {m.quote ||
              (m.provenanceQuote
                ? `Prior quote (provenance only — not proof of human correction):\n${m.provenanceQuote}`
                : m.text)}
          </pre>
        </div>
      )}
    </div>
  );
}
function Citation({ m, src, proof }: { m: Mem; src: Source; proof: () => void }) {
  const [expanded, toggle] = useState(false);
  const entry = src.revs[m.rev] ?? src.revs[0];
  const isHumanProvenanceOnly = Boolean(S.isLive() && m.declaredAt && !m.quote);
  const shownQuote = m.quote || m.provenanceQuote || m.text;
  const offset = !isHumanProvenanceOnly && m.quote ? entry.body.indexOf(m.quote) : -1;
  const canExpand =
    !src.virtual &&
    !isHumanProvenanceOnly &&
    !!m.quote &&
    offset >= 0 &&
    entry.body !== m.quote &&
    entry.body.indexOf(m.quote, offset + 1) < 0;
  const Icon = sourceIcon(src);
  const before = expanded ? entry.body.slice(0, offset) : '';
  const after = expanded ? entry.body.slice(offset + m.quote.length) : '';
  const highlight = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    if (expanded && highlight.current) {
      const container = highlight.current.parentElement!;
      container.scrollTop = Math.max(0, highlight.current.offsetTop - 48);
    }
  }, [expanded]);
  return (
    <section className="citation file-block">
      <header className="file-head">
        {src.virtual ? (
          <span className="path" title={src.path}>
            <Icon size={16} />
            <code className="cut">{src.path}</code>
          </span>
        ) : (
          <button
            className="path"
            data-tip={'View revisions · ' + src.path}
            onClick={() => S.go('sources', { source: src.id })}
          >
            <Icon size={16} />
            <code className="cut">{src.path}</code>
            <ArrowUpRight size={13} />
          </button>
        )}
        <div className="spacer" />
        {canExpand && (
          <Btn
            icon={expanded ? FoldVertical : UnfoldVertical}
            label={expanded ? 'Show quote only' : 'Show full source'}
            aria-expanded={expanded}
            onClick={() => toggle(!expanded)}
          />
        )}
        <Btn icon={Copy} size={15} label="Copy quote" onClick={() => S.copy(shownQuote)} />
        {!src.virtual && (
          <Btn
            icon={Ellipsis}
            label={'Source actions · ' + src.path}
            onClick={(e) => sourceMenu(e.currentTarget, src)}
          />
        )}
      </header>
      {isHumanProvenanceOnly && m.provenanceQuote ? (
        <div className="citation-text">
          <Quote size={16} />
          <pre>
            {'Original quote (provenance only — correction is Declared by you):\n' + m.provenanceQuote}
          </pre>
        </div>
      ) : expanded && canExpand ? (
        <pre className="excerpt scroll">
          {before}
          <mark ref={highlight}>{m.quote}</mark>
          {after}
        </pre>
      ) : (
        <div className="citation-text">
          <Quote size={16} />
          <pre>{shownQuote}</pre>
        </div>
      )}
      <footer>
        <span className="inline">
          <code>v{m.rev + 1}</code>
          <span>·</span>
          <time dateTime={new Date(entry.at).toISOString()} title={S.date(entry.at)}>
            {S.date(entry.at)}
          </time>
        </span>
        <div className="spacer" />
        <ProofLink m={m} onOpen={proof} />
      </footer>
    </section>
  );
}
function affected(m: Mem) {
  const nodes: { m: Mem; hop: number }[] = [];
  const seen = new Set([m.id]);
  const list = S.active();
  function walk(parent: string, hop: number) {
    for (const item of list)
      if (item.parent === parent && !seen.has(item.id)) {
        seen.add(item.id);
        nodes.push({ m: item, hop });
        walk(item.id, hop + 1);
      }
  }
  walk(m.id, 1);
  return nodes;
}
function changedPremise(m: Mem) {
  let p: Mem | undefined = m;
  const seen = new Set<string>();
  while (p && !seen.has(p.id)) {
    seen.add(p.id);
    if (S.src(p.source).revs.length > p.rev + 1) return p;
    if (p.declaredAt && state(p).freshness === 'Current') break;
    p = p.parent ? S.memory(p.parent) : undefined;
  }
}
function openLinked(m: Mem) {
  if (
    S.loc.view === 'review' &&
    (!S.loc.kind || S.loc.kind === m.kind) &&
    S.rows().some((t) => t.id === m.id)
  )
    S.proof(m.id);
  else S.go(m.trashed ? 'trash' : 'explore', { proof: m.id });
}
function Links({ m }: { m: Mem }) {
  const links = affected(m);
  if (!links.length) return null;
  return (
    <section className="ripples">
      <h3>
        Affected memories <code>{links.length}</code>
      </h3>
      {links.map(({ m: child, hop }) => (
        <button
          key={child.id}
          className="ripple"
          onClick={() => openLinked(child)}
          style={{ paddingLeft: (hop - 1) * 16 }}
        >
          <CornerDownRight size={15} />
          <span className="cut" title={child.text}>
            {child.text}
          </span>
          <Kind type={state(child).proofType} />
          <code>hop {hop}</code>
          {needs(child) ? (
            <i aria-label={reason(child)} className={'signal ' + tone(child)} />
          ) : (
            <Check size={12} />
          )}
        </button>
      ))}
    </section>
  );
}
function footerActions(m: Mem, edit: () => void, changed = false) {
  const rw = S.writable(m.scope),
    parent = S.parent(m),
    pending = m.promotion;
  const canPromote = parent?.access === 'RW' && (!pending || pending === S.key(parent));
  return (
    <div className="actions">
      {m.trashed ? (
        <Btn icon={Undo2} disabled={!rw} kind="primary" onClick={() => trash(m)}>
          Restore claim
        </Btn>
      ) : m.status === 'proposal' ? (
        <>
          <Btn icon={Check} kind="primary" disabled={!rw} onClick={() => proposal(m, true)}>
            Accept
          </Btn>
          <Btn icon={Pencil} kind="outline" disabled={!rw} onClick={edit}>
            Edit claim
          </Btn>
          <Btn icon={X} disabled={!rw} onClick={() => proposal(m, false)}>
            Reject
          </Btn>
        </>
      ) : (
        <>
          {rw ? (
            <>
              {!pending && (
                <Btn
                  icon={Check}
                  kind={changed ? 'outline' : 'primary'}
                  title="Confirm the source still supports this memory"
                  onClick={() => recheck(m, 'still_backed')}
                >
                  Still backed
                </Btn>
              )}
              <Btn icon={Pencil} kind={changed && !pending ? 'primary' : 'outline'} onClick={edit}>
                Edit claim
              </Btn>
              {pending ? (
                <Btn
                  icon={X}
                  onClick={() =>
                    ask('Decline promotion?', 'The claim stays in its current scope.', 'Decline', async () => {
                      if (S.isLive()) {
                        await S.liveMutate('/api/memory/promotion-request', {
                          mountId: m.mountId,
                          id: m.rawId,
                          targetMountId: null,
                        });
                        return;
                      }
                      S.change(m.id, 'Promotion declined', '', { promotion: undefined });
                    })
                  }
                >
                  Decline
                </Btn>
              ) : (
                <Btn
                  icon={CircleSlash}
                  title="Mark this memory as incorrect"
                  onClick={() => recheck(m, 'refuted')}
                >
                  Refuted
                </Btn>
              )}
              <Btn
                icon={Ellipsis}
                label="More verdicts"
                onClick={(e) =>
                  S.popup(
                    e.currentTarget,
                    <Menu>
                      <Option icon={TriangleAlert} onClick={() => recheck(m, 'disputed')}>
                        Disputed
                      </Option>
                      {pending && (
                        <>
                          <Option icon={Check} onClick={() => recheck(m, 'still_backed')}>
                            Still backed
                          </Option>
                          <Option icon={CircleSlash} onClick={() => recheck(m, 'refuted')}>
                            Refuted
                          </Option>
                        </>
                      )}
                    </Menu>,
                  )
                }
              />
            </>
          ) : (
            <>
              <span className="inline">
                <Lock size={15} />
                Read only
              </span>
              <Btn icon={Copy} onClick={() => promote(m, true)}>
                Copy to writable scope
              </Btn>
            </>
          )}
          <span className="spacer" />
          <span
            title={
              canPromote
                ? 'Promote to ' + parent!.name
                : parent
                  ? 'Parent scope is read only or unavailable'
                  : 'No parent scope'
            }
          >
            <Btn
              kind={pending ? 'primary' : 'outline'}
              icon={ArrowUp}
              disabled={!canPromote}
              onClick={() => promote(m)}
            >
              Promote
            </Btn>
          </span>
        </>
      )}
    </div>
  );
}

function Evidence({ m, expanded = false }: { m: Mem; expanded?: boolean }) {
  const src = S.src(m.source),
    linked = m.parent ? S.memory(m.parent) : undefined,
    t = state(m);
  return (
    <div className="proof-info">
      <div className="inline">
        <ShieldCheck size={16} />
        <strong>{displayId(m)}</strong>
        <span>·</span>Lane {m.status === 'proposal' ? 2 : (m.lane ?? 1)}
        <span>·</span>
        {m.kind}
        <div className="spacer" />
        <Kind type={t.proofType} />
      </div>
      {m.watch && <code>{m.watch}</code>}
      <FileBlock m={m} s={src} revision={m.rev} original />
      {linked && (
        <button className="premise" onClick={() => openLinked(linked)}>
          <Network size={15} />
          {displayId(linked)} · {linked.text}
        </button>
      )}
      <Seal m={m} s={src} expanded={expanded} />
    </div>
  );
}
type InspectorProps = { m: Mem; editing: boolean; edit: (b: boolean) => void; review?: ReviewEvent };
export function Inspector(props: InspectorProps) {
  return props.review ? <EventInspector {...props} review={props.review} /> : <ClaimInspector {...props} />;
}
function ClaimInspector({ m, editing, edit }: InspectorProps) {
  const [tab, set] = useState('source');
  const proofButton = useRef<HTMLButtonElement>(null);
  function revealProof() {
    set('proof');
    proofButton.current?.focus({ preventScroll: true });
    requestAnimationFrame(() =>
      proofButton.current
        ?.closest('.memory-detail')
        ?.querySelector('.seal')
        ?.scrollIntoView({ block: 'nearest' }),
    );
  }
  const src = S.src(m.source),
    p = changedPremise(m),
    focus = p ?? m,
    s = S.src(focus.source);
  const linked = m.parent ? S.memory(m.parent) : undefined;
  const scope = S.mount(m.scope)!,
    Layer = levelIcon[scope.level];
  const t = state(m),
    live = S.writable(m.scope) && !m.trashed;
  const quickEdit = live && !needs(m);
  return (
    <>
      <div className="inspect-scroll scroll memory-detail">
        <div className="identity inline">
          <span className="agent-stamp">
            <AgentIcon name={m.agent} />
          </span>
          <strong className="cut" title={'Recorded by ' + m.agent}>
            {m.agent}
          </strong>
          {!S.loc.as && (
            <>
              <span className="scope-sep">·</span>
              <span className="scope-label">
                <Layer size={14} />
                {scope.name}
              </span>
            </>
          )}
          <span>·</span>
          <span className="memory-kind">{m.kind}</span>
          <span>·</span>
          <time title={S.date(m.at)}>{S.age(m.at)}</time>
          <div className="spacer" />
          {quickEdit && !editing && (
            <Btn icon={Pencil} label="Edit claim" kind="primary" size={14} onClick={() => edit(true)}>
              Edit
            </Btn>
          )}
          <Btn label="Claim actions" icon={Ellipsis} onClick={(e) => more(e.currentTarget, m)} />
        </div>
        {editing && live ? (
          <Edit m={m} close={() => edit(false)} />
        ) : (
          <h2
            className={'assertion' + (m.text.length > 140 ? ' long' : '')}
            onDoubleClick={() => live && edit(true)}
          >
            {m.text}
          </h2>
        )}
        {m.declaredAt && (
          <button className="human" onClick={() => set('history')}>
            <UserRound size={14} />
            Declared by you · {S.age(m.declaredAt)}
            <Clock size={13} />
          </button>
        )}
        {!editing && <Signals m={m} short />}
        {m.promotion && (
          <p className="promotion">
            <ArrowUp size={15} />
            Requested scope <code>{scope.name}</code>
            <ArrowRight size={13} />
            <code>{m.promotion}</code>
          </p>
        )}
        <div className="tabs proof-tabs">
          {[
            ['source', p ? 'Source diff' : 'Source'],
            ['history', 'Claim history'],
            ['proof', 'Proof'],
          ].map(([id, label], i) => {
            const Icon = [FileText, Clock, ShieldCheck][i];
            return (
              <button
                key={id}
                ref={id === 'proof' ? proofButton : undefined}
                aria-pressed={tab === id}
                onClick={() => set(id)}
              >
                <Icon size={15} />
                {label}
              </button>
            );
          })}
          <div className="spacer" />
          {tab === 'source' && p && <DiffModes />}
        </div>
        {tab === 'history' ? (
          <History memory={m} />
        ) : tab === 'proof' ? (
          <Evidence m={m} expanded />
        ) : (
          <>
            <div
              className={
                'file-meta inline' +
                (t.proofType === 'direct' && !m.watch && !linked && !p ? ' direct-meta' : '')
              }
            >
              <Kind type={t.proofType} />
              {m.watch && <code className="cut">{m.watch}</code>}
              {linked && (
                <button className="upstream" onClick={() => openLinked(linked)}>
                  <CornerDownRight size={13} />
                  {m.declaredAt ? 'Original premise' : 'From'} <code>{displayId(linked)}</code>
                </button>
              )}
              <span className="spacer" />
              {p && <DifferenceTag type="historical_diff" />}
            </div>
            {m.declaredAt && p && (
              <p className="preserved">Your correction is intact. Review the updated source below.</p>
            )}
            {focus !== m && (
              <div className="prior">
                <code>{displayId(focus)}</code> · Upstream source change
              </div>
            )}
            {!p && s.revs.length === m.rev + 1 ? (
              <Citation m={m} src={s} proof={revealProof} />
            ) : (
              <FileBlock s={s} m={focus} revision={s.revs.length - 1} />
            )}
            {focus !== m && <FileBlock s={src} m={m} revision={src.revs.length - 1} />}
            {m.difference && (!p || m.difference.type !== 'historical_diff') && <Comparison m={m} />}
            <Links m={m} />
          </>
        )}
        <AccessLine m={m} />
      </div>
      {!editing && !quickEdit && footerActions(m, () => edit(true))}
    </>
  );
}
export function Crumb({ item }: { item?: Row }) {
  if (item?.m) {
    const m = item.m,
      topic = owner(S.pages(), m.id);
    const Glyph = topic ? pageIcon(topic) : item.review ? Layers3 : FileDiff;
    return (
      <>
        <Glyph size={16} />
        {topic && (
          <button className="jump cut" onClick={() => S.go('explore', { page: topic.id, proof: m.id })}>
            {topic.title}
          </button>
        )}
        {topic && <ChevronRight className="slash" size={13} />}
        {item.review?.impact ? (
          <span className="crumb-kind">
            {item.review.impact.to === undefined ? 'Claim review' : 'Source change'}
          </span>
        ) : (
          <button
            className="copy-id"
            data-tip="Copy memory ID"
            aria-label="Copy memory ID"
            onClick={() => S.copy(displayId(m))}
          >
            <code>{displayId(m)}</code>
            <Copy size={12} />
          </button>
        )}
      </>
    );
  }
  if (item?.evt)
    return (
      <>
        <GitCommitHorizontal size={17} />
        Commit <code>{item.evt.shortHash || item.key.slice(0, 8)}</code>
      </>
    );
  if (item?.swarm)
    return (
      <>
        <Network size={17} />
        Swarm run <code>{item.key}</code>
      </>
    );
  return <strong>{S.loc.view === 'receipt' ? 'Recall receipt' : S.views[S.loc.view]}</strong>;
}
export function Snapshot({ entry: e }: { entry: Entry }) {
  const m = e.mem,
    s = S.src(m.source);
  const currentClaim = S.memory(m.id);
  const [histAudit, setHistAudit] = useState<LiveAuditResponse | null>(null);
  const [histErr, setHistErr] = useState('');

  useEffect(() => {
    if (!S.isLive() || !e.commitHash || !e.mountId || !m.entity || !m.attribute) {
      setHistAudit(null);
      setHistErr('');
      return;
    }
    const ctrl = new AbortController();
    fetchLiveAudit(
      { mountId: e.mountId, entity: m.entity, attribute: m.attribute, commit: e.commitHash },
      S.loc.as,
      ctrl.signal,
    )
      .then((res) => {
        if (!ctrl.signal.aborted) {
          setHistAudit(res);
          setHistErr('');
        }
      })
      .catch((err) => {
        if (!ctrl.signal.aborted) {
          setHistAudit(null);
          setHistErr(err instanceof Error ? err.message : 'Historical audit unavailable');
        }
      });
    return () => ctrl.abort();
  }, [e.id, e.commitHash, e.mountId, m.entity, m.attribute, S.loc.as]);

  const before = S.db.events
    .slice(S.db.events.findIndex((i) => i.id === e.id) + 1)
    .find((i) => i.mem.id === m.id);
  const rev = s
    ? Math.max(
        m.rev,
        s.revs.findLastIndex((v) => v.at <= e.at),
      )
    : 0;
  return (
    <div className="inspect-scroll snapshot scroll">
      <div className="identity inline">
        <AgentIcon name={e.who} />
        {e.who}
        <span>·</span>
        <GitBranch size={14} />
        <code>{branch(m)}</code>
        <span>·</span>
        <time>{S.date(e.at)}</time>
      </div>
      <h2 className="assertion">{e.commitHash && histAudit?.values ? histAudit.values : m.text}</h2>
      <Signals m={m} short />
      <h3>{e.action}</h3>
      <p>{e.note}</p>
      {histAudit && (
        <div className="proof-info">
          <div className="inline">
            <ShieldCheck size={15} />
            <strong>Historical audit</strong>
            <span>·</span>
            <code>{histAudit.verdict || 'UNKNOWN'}</code>
            <div className="spacer" />
            <code>{histAudit.seal_verified ? 'SHA-256 verified' : 'Unverified'}</code>
          </div>
          {histAudit.certificate_hash && <code>{histAudit.certificate_hash}</code>}
        </div>
      )}
      {histErr && <p className="note">{histErr}</p>}
      {before && before.mem.text !== m.text && <Diff before={before.mem.text} after={m.text} />}
      {s && <FileBlock m={m} s={s} revision={rev} />}
      {currentClaim && (
        <Btn icon={ArrowUpRight} kind="outline" onClick={() => openLinked(currentClaim)}>
          Open current claim
        </Btn>
      )}
    </div>
  );
}
export function Run({ row }: { row: Row }) {
  return (
    <div className="inspect-scroll snapshot scroll">
      <div className="identity inline">
        <Network size={16} />
        Ephemeral run<span>·</span>
        <GitBranch size={14} />
        <code>{row.branch}</code>
      </div>
      <h2 className="assertion">Swarm · {row.key}</h2>
      <p>Only the captured claims remain after the run ends.</p>
      <h3>Agent commits</h3>
      {row.swarm!.map((e) => (
        <button key={e.id} className="asset" onClick={() => S.route({ item: e.id })}>
          <AgentIcon name={e.who} />
          <span className="flexible">
            {e.mem.text}
            <small>
              {e.who} · {S.age(e.at)}
            </small>
          </span>
          <code>{e.id.slice(0, 8)}</code>
          <ArrowUpRight size={14} />
        </button>
      ))}
    </div>
  );
}

function ReviewContext({ root }: { root: Mem }) {
  const latest = S.db.events.find((e) => e.mem.id === root.id);
  const layer = S.mount(root.scope)!;
  const destination = root.promotion ? S.mount(root.promotion) : undefined;
  if (root.promotion) {
    const From = levelIcon[layer.level];
    const To = destination ? levelIcon[destination.level] : Lock;
    return (
      <section className="request-preview">
        <h3>Promotion request</h3>
        <div className="transfer">
          <div>
            <From size={16} />
            <span>
              {layer.level}
              <strong>{layer.name}</strong>
            </span>
          </div>
          <ArrowRight size={16} />
          <div>
            <To size={16} />
            <span>
              {destination?.level || 'Unavailable'}
              <strong>{destination?.name || root.promotion}</strong>
            </span>
          </div>
        </div>
        <p>
          {latest?.action === 'Promotion requested' ? latest.note : 'Share this claim with the parent scope.'}
        </p>
      </section>
    );
  }
  if (root.status === 'proposal')
    return (
      <section className="request-preview">
        <h3>Proposed for {layer.name}</h3>
        <p>This claim stays out of recall until you accept it.</p>
      </section>
    );
  if (state(root).freshness === 'Expired')
    return (
      <section className="request-preview">
        <h3>Expired in {layer.name}</h3>
        <p>Agents no longer recall this claim. Check whether the instruction still applies.</p>
      </section>
    );
  return null;
}

function EventInspector({ m, review, editing, edit }: InspectorProps & { review: ReviewEvent }) {
  const { root, members, impact, at, title, open } = review;
  const source = S.src(root.source);
  const index = members.indexOf(m);
  const isRoot = m.id === root.id;
  const canEdit = S.writable(m.scope);
  const own = S.src(m.source);
  const parent = members.find((x) => x.id === m.parent);
  const [panel, select] = useState({ id: m.id, tab: 'source' });
  const tab = panel.id === m.id && !editing ? panel.tab : 'source';
  const switchTo = (tab: string) => select({ id: m.id, tab });
  const go = (next: Mem) => {
    select({ id: next.id, tab: 'source' });
    S.proof(next.id);
  };
  const next = [...members.slice(index + 1), ...members.slice(0, index)].find(needs);
  const panelRef = useRef<HTMLElement>(null);
  const contextRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const selected = contextRef.current?.querySelector<HTMLElement>('.ripple[aria-pressed="true"]');
    if (selected && !window.matchMedia('(max-width:759px)').matches)
      selected.scrollIntoView({ block: 'nearest' });
    if (panelRef.current) panelRef.current.scrollTop = 0;
    if (S.loc.proof && (tab !== 'source' || !isRoot) && window.matchMedia('(max-width:759px)').matches)
      panelRef.current?.scrollIntoView({ block: 'nearest' });
  }, [m.id, tab, isRoot]);
  const hops = new Map<string, number>([[root.id, 0]]);
  const from = impact?.from,
    to = impact?.to;
  const hasDiff = from !== undefined && to !== undefined;
  const prior =
    impact &&
    !hasDiff &&
    S.db.events.find((e) => e.mem.id === root.id && e.at < at && e.mem.text !== root.text);
  return (
    <>
      <div className="inspect-scroll scroll event">
        <div className="event-context scroll" ref={contextRef}>
          <div className="event-heading">
            <h2 className="event-title">{title}</h2>
            <Btn
              icon={Link2}
              label="Copy event link"
              onClick={() => S.copy(location.href.split('#')[0] + S.url({ ...S.loc, proof: root.id }))}
            />
          </div>
          <div className="identity inline">
            <span className="agent-stamp">
              <AgentIcon name={root.agent} />
            </span>
            <span>{root.agent}</span>
            <span className="mid-dot">·</span>
            <GitBranch size={14} />
            <code>{branch(root)}</code>
            <span className="mid-dot">·</span>
            <time title={S.date(at)}>{S.age(at)}</time>
            <span className="mid-dot">·</span>
            <span className={'flag ' + tone(review.focus)}>
              <i className="signal" />
              {needs(root) ? reason(root) : open.length + ' left to review'}
            </span>
          </div>
          {hasDiff ? (
            <FileBlock s={source} m={{ ...root, rev: from }} revision={to} modes />
          ) : prior ? (
            <Diff before={prior.mem.text} after={root.text} />
          ) : (
            <FileBlock s={source} m={root} revision={root.rev} />
          )}
          <ReviewContext root={root} />
          {root.difference && root.difference.type !== 'historical_diff' && <Comparison m={root} />}
          {members.length > 1 && tab === 'source' && (
            <section className="ripples">
              <h3>
                <SquareStack size={16} /> Affected memories <code>{members.length - 1}</code>
                <span className="spacer" />
                {next && (
                  <button className="next-open" onClick={() => go(next)}>
                    Review next
                    <ArrowRight size={14} />
                  </button>
                )}
              </h3>
              {members.slice(1).map((child) => {
                const hop = child.parent ? (hops.get(child.parent) ?? 0) + 1 : 0;
                hops.set(child.id, hop);
                const Glyph = symbols[state(child).proofType];
                return (
                  <button
                    key={child.id}
                    className={hop > 1 ? 'ripple nested' : 'ripple'}
                    data-claim={child.id}
                    aria-pressed={child === m}
                    onClick={() => go(child)}
                    style={{
                      marginLeft: Math.max(0, Math.min(hop - 1, 3)) * 24,
                      width: 'calc(100% - ' + Math.max(0, Math.min(hop - 1, 3)) * 24 + 'px)',
                    }}
                  >
                    <span
                      className="evidence-glyph"
                      data-tip={
                        names[state(child).proofType] +
                        (hop ? ' · ' + hop + (hop === 1 ? ' hop' : ' hops') + ' from the source' : '')
                      }
                    >
                      <Glyph size={15} />
                    </span>
                    <span className="cut" title={child.text}>
                      {child.text}
                    </span>
                    <span
                      className="type"
                      data-tip={
                        {
                          direct: 'Quoted from a source',
                          declared: 'Established by a person',
                          derived: 'Based on another memory',
                          structural: 'Backed by a watched path',
                          empirical: 'Backed by a test or run',
                        }[state(child).proofType]
                      }
                    >
                      {names[state(child).proofType]}
                    </span>
                    <code>{hop ? 'hop ' + hop : 'direct'}</code>
                    {open.includes(child) ? (
                      <i aria-label={reason(child)} className={'signal ' + tone(child)} />
                    ) : (
                      <Check size={13} aria-label="Reviewed" />
                    )}
                    <ChevronRight className="open-claim" size={15} />
                  </button>
                );
              })}
            </section>
          )}
        </div>
        <section className="event-claim scroll" ref={panelRef}>
          <div className="tabs proof-tabs">
            {[
              ['source', isRoot ? 'Source claim' : 'Affected claim'],
              ['history', 'Claim history'],
              ['proof', 'Proof'],
            ].map(([value, label]) => (
              <button
                key={value}
                disabled={editing && value !== 'source'}
                aria-pressed={tab === value}
                onClick={() => switchTo(value)}
              >
                {value === 'history' ? (
                  <Clock size={14} />
                ) : value === 'proof' ? (
                  <ShieldCheck size={14} />
                ) : null}
                {label}
              </button>
            ))}
            <div className="spacer" />
            {members.length > 1 && (
              <div className="step-claim inline">
                <code title="Claim position">
                  {index + 1} / {members.length}
                </code>
                <Btn
                  label="Previous claim ([)"
                  icon={ChevronLeft}
                  disabled={!index}
                  onClick={() => go(members[index - 1])}
                />
                <Btn
                  label="Next claim (])"
                  icon={ChevronRight}
                  disabled={index === members.length - 1}
                  onClick={() => go(members[index + 1])}
                />
              </div>
            )}
            <Btn label="Claim actions" icon={Ellipsis} onClick={(e) => more(e.currentTarget, m)} />
          </div>
          {editing && canEdit ? (
            <Edit key={m.id} m={m} close={() => edit(false)} />
          ) : (
            <h3 className="assertion" onDoubleClick={() => canEdit && edit(true)}>
              {m.text}
            </h3>
          )}
          {m.declaredAt && !editing && (
            <button className="human" onClick={() => switchTo('history')}>
              <UserRound size={14} />
              Declared by you · {S.age(m.declaredAt)}
              <Clock size={13} />
            </button>
          )}
          {!editing && tab === 'source' && (
            <div className="event-state">
              <div className="file-meta inline">
                <code>{displayId(m)}</code>
                <span>·</span>
                <Kind type={state(m).proofType} />

                {!isRoot && (
                  <>
                    <span>·</span>
                    <AgentIcon name={m.agent} />
                    {m.agent}
                  </>
                )}
                {parent && (
                  <button className="upstream" onClick={() => go(parent)}>
                    <CornerDownRight size={13} />
                    From <code>{displayId(parent)}</code>
                  </button>
                )}
                {!isRoot && parent?.id !== root.id && (
                  <>
                    <div className="spacer" />
                    <button onClick={() => go(root)} className="upstream">
                      Source claim
                    </button>
                  </>
                )}
              </div>

              <Signals m={m} short />
            </div>
          )}
          {tab === 'history' ? (
            <History memory={m} />
          ) : tab === 'proof' ? (
            <Evidence m={m} />
          ) : (
            <>
              {m.source !== root.source && <FileBlock m={m} s={own} revision={own.revs.length - 1} />}
              {!isRoot && m.difference && m.difference.type !== 'historical_diff' && <Comparison m={m} />}
            </>
          )}
          {!editing && footerActions(m, () => edit(true), hasDiff && isRoot && !m.declaredAt && needs(m))}
        </section>
        <AccessLine m={m} />
      </div>
    </>
  );
}
