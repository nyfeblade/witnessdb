import { owner } from './pages';
import { canArrange } from './page-actions';
import { Badges } from './badges';
import { state, type ProofType } from './signals';
import { useState } from 'react';
import { diffWordsWithSpace } from 'diff';
import {
  ArrowLeft,
  ArrowUpRight,
  FileText,
  Upload,
  Copy,
  History as Timeline,
  ExternalLink,
  Link2,
  Plus,
  BookOpen,
} from 'lucide-react';
import * as S from './store';
import { type Mem, type Source, type Kind, displayId, kinds, newID, uid, event, revise } from './model';
import { type LiveStateResponse } from './live';
import { Field, Form, Btn, Select, Header, Empty, value, Tabs } from './ui';
import { builder } from './scopes';
export function scopeOptions(rw = false): [string, string][] {
  return S.stack()
    .mounts.filter((m) => !rw || m.access === 'RW')
    .map((m) => [S.key(m), m.level + ' · ' + m.name]);
}
export const writableScope = () =>
  scopeOptions(true).find(([id]) => id === S.loc.scope)?.[0] || scopeOptions(true).at(-1)?.[0] || '';
export function openNew(s?: Source) {
  if (!writableScope()) {
    builder();
    return;
  }
  S.show(<NewMemory src={s} />);
}
function NewMemory({ src }: { src?: Source }) {
  const current = S.currentPage();
  const page = current && canArrange(current) ? current : undefined;
  const [method, choose] = useState<ProofType>(src ? 'direct' : 'declared');
  const [scope, setScope] = useState(
      src?.scope || page?.scope || (page && S.writable(S.loc.project) ? S.loc.project : writableScope()),
    ),
    [source, setSource] = useState(src?.id || ''),
    [text, setText] = useState(''),
    [body, setBody] = useState(''),
    [quote, setQuote] = useState('');
  const existing = S.src(source),
    content = existing?.revs.at(-1)?.body || body;
  const agents = [
    ...new Set(
      S.active()
        .map((m) => m.agent)
        .concat(['You', 'Codex', 'Claude Code', 'Cursor']),
    ),
  ];
  const options: [string, string][] = [
    ['', 'Personal note'],
    ['new', 'New source…'],
    ...S.sources()
      .filter((s) => s.scope === scope)
      .map((s) => [s.id, s.path] as [string, string]),
  ];
  return (
    <Form
      title="New memory"
      submit="Add memory"
      onSave={async (f) => {
        const agent = value(f, 'agent'),
          path = value(f, 'path') || 'notes/' + uid().slice(0, 8) + '.md',
          id = source && existing ? source : uid(),
          at = Date.now();
        if (!text.trim() || !agent) return 'Add a memory and an agent.';
        if (!S.writable(scope)) return 'Choose a writable scope.';
        if (source && (!quote.trim() || !content.includes(quote.trim())))
          return 'The exact quote must occur in the source.';
        if (!existing && S.sources().some((s) => s.scope === scope && s.path === path))
          return 'This source already exists. Select it above.';
        const parentUid = value(f, 'parent') || undefined;
        const parentMem = parentUid ? S.memory(parentUid) : undefined;
        const chosenMethod: ProofType = parentUid ? 'derived' : method;
        if (method === 'derived' && !parentUid) return 'Choose a parent for derived evidence.';
        if ((method === 'direct' || method === 'empirical' || method === 'structural') && !source)
          return 'Choose a source for this type of evidence.';

        if (S.isLive()) {
          const anchorUid = parentUid || S.active().find((m) => m.source === source)?.id;
          const related = anchorUid ? owner(S.pages(), anchorUid) : undefined;
          const targetTopic = page?.id || (related && canArrange(related) ? related.id : undefined);
          const targetSection = page
            ? value(f, 'section') || page.sections[0]?.id
            : related?.sections.find((s) => s.ids.includes(anchorUid!))?.id;
          const res = await S.liveMutate<{ uid?: string; state?: LiveStateResponse }>('/api/memory/create', {
            mountId: scope,
            claim: text.trim(),
            kind: value(f, 'kind') as Kind,
            author: agent,
            status: value(f, 'status'),
            proofType: chosenMethod,
            sourceRef: existing ? existing.latestSourceId || existing.rootSourceId : source === 'new' ? path : undefined,
            sourceName: source === 'new' ? path : undefined,
            sourceBody: source === 'new' ? body : undefined,
            quote: source ? quote.trim() : undefined,
            derivedFrom: parentMem?.rawId ? [parentMem.rawId] : undefined,
            watch: value(f, 'watch') || undefined,
            topic: targetTopic,
            section: targetSection,
          });
          S.go('explore', { proof: res.uid || '' });
          S.notify('Memory added');
          return;
        }

        const mem: Mem = {
          id: newID(S.db),
          text: text.trim(),
          kind: value(f, 'kind') as Kind,
          agent,
          status: value(f, 'status') as Mem['status'],
          at,
          source: id,
          scope,
          rev: existing ? existing.revs.length - 1 : 0,
          quote: source ? quote.trim() : text.trim(),
          parent: parentUid,
          proofType: chosenMethod,
          watch: value(f, 'watch') || undefined,
        };
        Object.assign(mem, state(mem));
        if (mem.proofType === 'declared' && agent === 'You') mem.declaredAt = at;
        S.update((d) => {
          if (!existing)
            d.sources.push({ id, scope, path, revs: [{ at, body: source ? body : text.trim() }] });
          d.mem.push(mem);
          if (page) S.attach(d, mem.id, page.id, value(f, 'section'));
          else {
            // Reuse an existing topic for related evidence without reorganizing older claims.
            const anchor = mem.parent || S.active().find((m) => m.source === mem.source)?.id;
            const related = anchor && owner(S.pages(), anchor);
            if (anchor && related && canArrange(related))
              S.attach(d, mem.id, related.id, related.sections.find((s) => s.ids.includes(anchor))?.id);
          }
          event(d, mem, mem.status === 'proposal' ? 'Proposed' : 'Remembered', path);
        });
        S.go('explore', { proof: mem.id });
        S.notify('Memory added');
      }}
    >
      {page && page.sections.length > 1 && (
        <Field title={page.title}>
          <Select name="section" options={page.sections.map((s) => [s.id, s.title || 'Introduction'])} />
        </Field>
      )}
      <div className="field">
        <textarea
          aria-label="Memory"
          name="text"
          required
          rows={3}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="What should your agent remember?"
        />
      </div>
      <div className="pair">
        <Field title="Save to">
          <Select
            disabled={!!src}
            value={scope}
            onChange={(e) => {
              setScope(e.target.value);
              setSource('');
              choose('declared');
              setQuote('');
            }}
            options={scopeOptions(true)}
          />
        </Field>
        <Field title="Type">
          <Select name="kind" defaultValue={S.loc.kind || 'Fact'} options={kinds.map((k) => [k, k])} />
        </Field>
      </div>
      <details
        className="memory-options"
        open={!!src}
        onInvalidCapture={(e) => {
          e.currentTarget.open = true;
        }}
      >
        <summary>Source and options</summary>
        <div className="memory-fields">
          <div className="pair">
            <Field title="Recorded by">
              <input
                name="agent"
                required
                list="agent-list"
                defaultValue={S.loc.agent || 'You'}
                maxLength={60}
              />
              <datalist id="agent-list">
                {agents.map((a) => (
                  <option value={a} key={a} />
                ))}
              </datalist>
            </Field>
            <Field title="Status">
              <Select
                name="status"
                options={[
                  ['edited', 'Edited'],
                  ['verified', 'Verified'],
                  ['proposal', 'Proposal'],
                ]}
              />
            </Field>
          </div>
          <Field title="Source">
            <Select
              value={source}
              onChange={(e) => {
                setSource(e.target.value);
                choose(e.target.value ? 'direct' : 'declared');
                setQuote('');
              }}
              options={options}
            />
          </Field>
          {source === 'new' && (
            <>
              <Field title="File, URL or doc">
                <input name="path" required placeholder="docs/policy.md" />
              </Field>
              <Field title="Source text">
                <textarea required rows={4} value={body} onChange={(e) => setBody(e.target.value)} />
              </Field>
            </>
          )}
          {existing && (
            <pre
              className="paper quote-select scroll"
              onMouseUp={() => {
                const selected = getSelection()?.toString();
                if (selected && content.includes(selected)) setQuote(selected);
              }}
            >
              {content}
            </pre>
          )}
          {source && (
            <Field title="Exact quote">
              <textarea required value={quote} onChange={(e) => setQuote(e.target.value)} rows={2} />
            </Field>
          )}
          <Field title="Evidence type">
            <Select
              aria-label="Evidence type"
              value={method}
              onChange={(e) => choose(e.target.value as ProofType)}
              options={[
                ['direct', 'Direct · Clause quote'],
                ['derived', 'Derived · Parent claim'],
                ['structural', 'Structural · Watched path'],
                ['empirical', 'Empirical · Run output'],
                ['declared', 'Declared · Human rule'],
              ]}
            />
          </Field>
          {method === 'structural' && (
            <Field title="Watched path or glob">
              <input name="watch" placeholder="src/auth/**/*.ts" required />
            </Field>
          )}
          {method === 'derived' && (
            <Field title="Depends on">
              <Select
                name="parent"
                options={[
                  ['', 'No dependency'],
                  ...S.active()
                    .filter((m) => m.scope === scope && m.status === 'verified')
                    .map((m) => [m.id, displayId(m) + ' · ' + m.text] as [string, string]),
                ]}
              />
            </Field>
          )}
        </div>
      </details>
    </Form>
  );
}
export function editSource(src?: Source) {
  if (!writableScope()) {
    builder();
    return;
  }
  S.show(<SourceForm src={src} />);
}
function SourceForm({ src }: { src?: Source }) {
  const [body, setBody] = useState(src?.revs.at(-1)?.body || ''),
    [path, setPath] = useState(src?.path || '');
  const [error, setError] = useState('');
  return (
    <Form
      wide
      title={src ? 'Update source' : 'Add source'}
      submit={src ? 'Save revision' : 'Add source'}
      onSave={async (f) => {
        const scope = src?.scope || value(f, 'scope');
        if (!S.writable(scope) || !body.trim() || !path.trim())
          return 'Choose a writable scope, a name and some text.';
        if (src && src.revs.at(-1)?.body === body) return 'There are no changes to save.';
        if (!src && S.sources().some((s) => s.path === path.trim() && s.scope === scope))
          return 'This path already exists. Open the source to add a revision.';
        if (S.isLive()) {
          if (src) {
            await S.liveMutate('/api/sources/supersede', {
              mountId: src.mountId || src.scope,
              oldId: src.latestSourceId || src.rootSourceId,
              body,
            });
            S.go('sources', { source: src.id });
            S.notify('Source updated · Linked memories flagged for review');
          } else {
            const res = await S.liveMutate<{ uid?: string; state?: LiveStateResponse }>(
              '/api/sources/register',
              {
                mountId: scope,
                sourceRef: path.trim(),
                name: path.trim(),
                body,
              },
            );
            S.go('sources', { source: res.uid || '' });
            S.notify('Source added');
          }
          return;
        }
        const id = src?.id || uid();
        S.update((d) => {
          if (src) revise(d, id, body);
          else d.sources.push({ id, scope, path: path.trim(), revs: [{ at: Date.now(), body }] });
        });
        S.go('sources', { source: id });
        S.notify(src ? 'Source updated · Linked memories flagged for review' : 'Source added');
      }}
    >
      {!src && (
        <Field title="Scope">
          <Select name="scope" options={scopeOptions(true)} defaultValue={writableScope()} />
        </Field>
      )}
      <Field title="File, URL or doc">
        <input
          disabled={!!src}
          required
          placeholder="docs/guide.md"
          value={path}
          onChange={(e) => setPath(e.target.value)}
        />
      </Field>
      <Field
        title="Load a local text file"
        hint={error || 'Or paste the source text below. No uploads or automatic fetching.'}
      >
        <input
          type="file"
          accept="text/*,.md,.ts,.json,.py,.toml,.rs"
          onChange={async (e) => {
            const file = e.target.files?.[0];
            if (!file) return;
            if (file.size > 200000) return setError('Choose a file under 200 KB.');
            try {
              setBody(await file.text());
              if (!src && !path) setPath(file.name);
              setError('');
            } catch {
              setError('Could not read this file.');
            }
          }}
        />
      </Field>
      <Field title="Source text">
        <textarea
          name="body"
          rows={9}
          maxLength={200000}
          required
          value={body}
          className="mono"
          onChange={(e) => setBody(e.target.value)}
        />
      </Field>
      {src && (
        <p>
          Saving a revision flags linked memories for review and marks downstream memories as affected.
          Earlier versions remain available.
        </p>
      )}
    </Form>
  );
}
export const sourceIcon = (s: Source) =>
  /^https?:\/\//i.test(s.path) ? Link2 : s.path.endsWith('.md') ? FileText : BookOpen;
export function Diff({ before, after }: { before: string; after: string }) {
  const parts = diffWordsWithSpace(before, after, { maxEditLength: 1500, timeout: 80 }) || [
    { removed: true, value: before, added: false },
    { added: true, value: after, removed: false },
  ];
  return (
    <div className="diff">
      {['−', '+'].map((sign, i) => (
        <div className="diffrow" key={sign}>
          <span>{sign}</span>
          <div>
            {parts.map((p, j) =>
              p.added
                ? i === 1 && <ins key={j}>{p.value}</ins>
                : p.removed
                  ? i === 0 && <del key={j}>{p.value}</del>
                  : p.value,
            )}
          </div>
        </div>
      ))}
    </div>
  );
}
export function Reader({ src: s }: { src: Source }) {
  const [rev, select] = useState(s.revs.length - 1),
    [diff, toggle] = useState(s.revs.length > 1);
  const latest = s.revs[rev],
    linked = S.mounted().filter((m) => m.source === s.id),
    rw = S.writable(s.scope);
  return (
    <div className="content scroll">
      <div className="line bare">
        <Btn icon={ArrowLeft} onClick={() => S.go('review')}>
          Review
        </Btn>
        <div className="spacer" />
        {rw && (
          <Btn kind="outline" icon={Upload} onClick={() => editSource(s)}>
            Update source
          </Btn>
        )}
      </div>
      <div className="source-name">
        <h2>{s.path}</h2>
        <Btn label="Copy source path" icon={Copy} onClick={() => S.copy(s.path)} />
        {/^https?:\/\//i.test(s.path) && (
          <a href={s.path} target="_blank" rel="noopener noreferrer" aria-label="Open URL">
            <ExternalLink size={16} />
          </a>
        )}
      </div>
      <div className="inline source-meta">
        <Select
          aria-label="Source version"
          options={s.revs.map((r, i) => [String(i), 'Version ' + (i + 1)])}
          value={rev}
          onChange={(e) => select(+e.target.value)}
        />
        <time>{S.date(latest.at)}</time>
      </div>
      <Tabs
        id={diff && rev ? 'diff' : 'text'}
        list={
          rev
            ? [
                ['text', 'Snapshot'],
                ['diff', 'Changes'],
              ]
            : [['text', 'Snapshot']]
        }
        onChange={(id) => toggle(id === 'diff')}
      />
      <div className="source-body">
        {rev > 0 && diff ? (
          <Diff before={s.revs[rev - 1].body} after={latest.body} />
        ) : (
          <pre className="paper">{latest.body}</pre>
        )}
      </div>
      <div className="line">
        <h3>Linked memories</h3>
        <div className="spacer" />
        {rw && (
          <Btn icon={Plus} onClick={() => openNew(s)}>
            Add memory
          </Btn>
        )}
      </div>
      {linked.map((m) => (
        <button
          key={m.id}
          className="asset"
          onClick={() => S.go(m.trashed ? 'trash' : 'explore', { proof: m.id })}
        >
          <span className="flexible">
            <strong>{m.text}</strong>
            <small>
              {displayId(m)} · v{m.rev + 1}
              {m.trashed ? ' · In trash' : ''}
            </small>
          </span>
          <Badges m={m} />
        </button>
      ))}
      {!linked.length && (
        <Empty title="No linked memories" note="Add a memory and select an exact quote from this source." />
      )}
    </div>
  );
}
export function History({ memory: m }: { memory?: Mem }) {
  const ids = new Set(S.mounted().map((t) => t.id));
  const events = S.db.events.filter((e) =>
    m
      ? S.isLive()
        ? e.claimEvent && e.mem.id === m.id
        : e.mem.id === m.id
      : ids.has(e.mem.id),
  );
  return (
    <div className={m ? 'record-log' : 'content scroll'}>
      {!m && <Header title="History" />}
      {!events.length && (
        <Empty icon={Timeline} title="No memory history" note="Changes in this stack will appear here." />
      )}
      {events.map((e) => (
        <article key={e.id} className="log-item">
          <div className="inline">
            <strong>{e.action}</strong>
            <div className="spacer" />
            <time title={S.date(e.at)}>{S.age(e.at)}</time>
          </div>
          <small>
            {e.who} · {state(e.mem).evidence} · {displayId(e.mem)} · v{e.mem.rev + 1}
          </small>
          {m ? (
            <p>{e.mem.text}</p>
          ) : (
            <button className="event-link" onClick={() => S.proof(e.mem.id)}>
              {e.mem.text}
              <ArrowUpRight size={14} />
            </button>
          )}
          {e.note && <p className="note">{e.note}</p>}
          {m && m.text !== e.mem.text && S.writable(m.scope) && !m.trashed && (
            <Btn
              icon={Timeline}
              onClick={() => {
                if (S.isLive()) {
                  void S.rewrite(m, e.mem.text, {
                    action: 'Restored wording',
                    note: 'From ' + S.date(e.at),
                  }).catch((ex) => S.notify(ex instanceof Error ? ex.message : 'Unable to restore wording'));
                  return;
                }
                S.change(
                  m.id,
                  'Restored wording',
                  'From ' + S.date(e.at),
                  { text: e.mem.text, status: m.status === 'proposal' ? 'proposal' : 'edited' },
                  true,
                );
                S.notify('Wording restored');
              }}
            >
              Restore wording
            </Btn>
          )}
        </article>
      ))}
    </div>
  );
}
