import { reviewEvents, dayGroup, type ReviewEvent } from './review';
import { useEffect, useRef, useState } from 'react';
import {
  GitBranch,
  ChevronDown,
  ChevronRight,
  Bot,
  UserRound,
  Hexagon,
  Network,
  FileCode,
  HardDrive,
  ReceiptText,
  Search,
  X,
  Plus,
  ArrowUpDown,
  ListFilter,
  Menu as MenuIcon,
  Inbox,
  Upload,
  Settings2,
  Layers,
  Lock,
  Pencil,
  Trash2,
  Bookmark,
  Pin,
} from 'lucide-react';
import { type Mem, type Entry, type Source, needs, baseFilters, uid, kinds } from './model';
import { type Topic } from './pages';
import { state } from './signals';
import * as S from './store';
import { traceBatch, setBatch, openTrace } from './trace-import';
import { Btn, Menu, Option, Empty, Field, Form, Select, value, nameDialog, ask } from './ui';
import { scopeOptions, openNew, editSource } from './evidence';
import { filterGroups } from './badges';
import { canArrange, namePage, pageIcon, nameSection } from './page-actions';
import { builder } from './scopes';

import { ownerName } from './perspective';
import openaiBlack from './marks/openai-black.svg';
import openaiWhite from './marks/openai-white.svg';
import claude from './marks/claude.svg';
import cursorLight from './marks/cursor-light.svg';
import cursorDark from './marks/cursor-dark.svg';

export function AgentIcon({ name }: { name: string }) {
  const light = S.prefs.theme === 'light';
  const agent = ownerName(name);
  const src =
    agent === 'Codex'
      ? light
        ? openaiBlack
        : openaiWhite
      : agent === 'Claude Code'
        ? claude
        : agent === 'Cursor'
          ? light
            ? cursorLight
            : cursorDark
          : undefined;
  if (src)
    return (
      <img
        className="agent-mark"
        data-agent={agent}
        src={src}
        width={16}
        height={16}
        alt=""
        draggable={false}
      />
    );
  const I = name === 'You' ? UserRound : name === 'WitnessDB' ? Hexagon : Bot;
  return <I size={17} />;
}
export const branch = (m: Mem) => m.branch || 'main';
export function reason(m: Mem) {
  const s = state(m);
  if (m.trashed) return 'Archived';
  if (s.lifecycle === 'Refuted') return 'Refuted';
  if (m.status === 'proposal') return 'Proposal';
  if (s.agreement === 'Disputed')
    return m.difference?.type === 'contradiction' ? 'Contradiction' : 'Disputed';
  if (s.freshness === 'Expired') return 'Expired';
  if (s.freshness === 'Stale') return m.status === 'premise_tainted' ? 'Premise changed' : 'Needs recheck';
  if (m.promotion) return 'Pending promotion';
  if (m.declaredAt) return 'Declared';
  return s.evidence;
}
export function tone(m: Mem) {
  const s = state(m);
  return s.agreement === 'Disputed' || s.lifecycle === 'Refuted'
    ? 'negative'
    : s.freshness !== 'Current'
      ? 'warning'
      : m.promotion || s.lifecycle === 'Proposal'
        ? 'pending'
        : '';
}
export type Row = {
  key: string;
  title: string;
  agent: string;
  branch: string;
  at?: number;
  m?: Mem;
  evt?: Entry;
  review?: ReviewEvent;
  swarm?: Entry[];
  report?: number;
  source?: Source;
  info?: string;
};
export type Group = { title: string; items: Row[]; topic?: Topic; section?: string };
export const groupId = (g: Group) => g.section || g.topic?.id || g.title;
const row = (m: Mem): Row => ({
  key: m.id,
  title: m.summary || m.text,
  agent: m.agent,
  branch: branch(m),
  at: m.at,
  m,
});
export function groups(): Group[] {
  const r = S.loc,
    q = r.q.trim().toLowerCase();
  if (r.view === 'receipt') {
    const b = traceBatch();
    return [
      {
        title: 'This workspace',
        items: [
          {
            key: '-1',
            agent: 'WitnessDB',
            title: 'Local estimate',
            branch: 'main',
            report: -1,
            info: S.loc.as || S.stack().name,
          },
        ],
      },
      {
        title: 'Imported traces',
        items: (b?.reports || []).map((t, i) => ({
          key: String(i),
          agent: t.agent || 'Harness',
          branch: '',
          title: t.trace_id || t.session || b?.name || 'Recall ' + (i + 1),
          info: (t.agent || 'Harness') + ' · ' + (t.used ?? '—') + ' tokens',
          report: i,
        })),
      },
    ];
  }
  if (r.view === 'sources')
    return [
      {
        title: 'Registered sources',
        items: S.sources()
          .filter((s) => s.path.toLowerCase().includes(q))
          .map((s) => ({
            key: s.id,
            source: s,
            title: s.path,
            agent: '',
            branch: '',
            at: s.revs.at(-1)!.at,
            info: 'v' + s.revs.length + ' · ' + S.mount(s.scope)!.name,
          })),
      },
    ];
  if (r.view === 'setup')
    return [
      {
        title: 'Mounted scopes',
        items: S.stack().mounts.map((m) => ({
          key: S.key(m),
          title: m.level,
          agent: '',
          branch: '',
          info: m.name + ' · ' + m.access,
        })),
      },
    ];
  if (r.view === 'history') {
    const ids = new Set(
      S.mounted()
        .filter((m) => !r.scope || r.scope === m.scope)
        .map((m) => m.id),
    );
    const events = S.isLive()
      ? S.db.events.filter(
          (e) =>
            !e.claimEvent &&
            (!r.scope || e.mountId === r.scope || e.mem.scope === r.scope),
        )
      : S.db.events.filter((e) => ids.has(e.mem.id));
    const runs = new Map<string, Entry[]>();
    for (const e of events)
      if (e.mem.swarm && e.action === 'Remembered')
        runs.set(e.mem.swarm, [...(runs.get(e.mem.swarm) ?? []), e]);
    return [
      {
        title: 'Swarm runs',
        items: Array.from(runs, ([key, swarm]) => ({
          key,
          swarm,
          at: swarm[0].at,
          title: key + ' · ' + swarm.length + ' ' + (swarm.length === 1 ? 'claim' : 'claims'),
          branch: branch(swarm[0].mem),
          agent: 'Swarm',
          info: 'Ephemeral',
        })).filter((i) =>
          [i.title, i.branch, ...i.swarm.map((e) => e.mem.agent)].join(' ').toLowerCase().includes(q),
        ),
      },
      {
        title: 'Commits',
        items: events
          .filter((e) =>
            [e.id, e.shortHash, e.note, e.mem.branch, e.action, e.mem.summary, e.mem.text, e.mem.rawId, e.mem.id, e.who]
              .join(' ')
              .toLowerCase()
              .includes(q),
          )
          .map((e) => ({
            ...row(e.mem),
            m: undefined,
            evt: e,
            key: e.id,
            agent: e.who,
            at: e.at,
            title: e.commitHash ? e.note || e.mem.text : e.mem.summary || e.mem.text,
            info: e.action,
          })),
      },
    ];
  }
  const list = S.rows().filter((m) => !r.kind || r.kind === m.kind);
  if (r.view === 'review') {
    const candidates = list.filter((m) =>
      r.queue === 'requests'
        ? m.promotion || m.status === 'proposal'
        : r.queue === 'conflicts'
          ? state(m).agreement === 'Disputed'
          : r.queue === 'stale'
            ? state(m).freshness !== 'Current'
            : true,
    );
    const events = reviewEvents(S.active(), new Set(candidates.map((m) => m.id)));
    return ['Today', 'Yesterday', 'Earlier'].map((title) => ({
      title,
      items: events
        .filter((e) => dayGroup(e.at) === title)
        .sort((a, b) =>
          r.sort === 'Oldest'
            ? a.at - b.at
            : r.sort === 'Agent'
              ? a.root.agent.localeCompare(b.root.agent)
              : r.sort === 'A–Z'
                ? a.title.localeCompare(b.title)
                : b.at - a.at,
        )
        .map((e) => ({
          ...row(e.root),
          review: e,
          title: e.title,
          at: e.at,
          info:
            e.impact && e.members.length > 1
              ? e.open.length === e.members.length
                ? e.members.length - 1 + ' affected'
                : e.open.length + ' remaining'
              : e.root.promotion
                ? 'Promotion'
                : e.label,
        })),
    }));
  }
  if (r.view === 'explore') {
    const map = new Map(list.map((m) => [m.id, m]));
    const topic = S.currentPage();
    if (topic && topic.sections.length > 1)
      return topic.sections.map((s) => ({
        title: s.title || 'Ungrouped',
        section: s.id,
        topic,
        items: s.ids.filter((id) => map.has(id)).map((id) => row(map.get(id)!)),
      }));
    return S.pages()
      .filter((t) => !r.page || r.page === t.id)
      .map((t) => ({
        title: t.title,
        topic: t,
        items: t.sections.flatMap((s) => s.ids.filter((id) => map.has(id)).map((id) => row(map.get(id)!))),
      }));
  }
  return [{ title: S.views[r.view], items: list.map(row) }];
}
export function choose(i: Row, replace = false) {
  if (i.report !== undefined) {
    const b = traceBatch();
    if (b) setBatch({ ...b, selected: i.report });
    if (innerWidth < 760) S.route({ item: i.key }, true);
  } else if (i.source) S.route({ source: i.source.id, proof: '' }, replace);
  else if (i.m) S.proof(i.review?.focus.id ?? i.m.id, replace);
  else if (S.loc.view === 'setup') S.go('explore', { scope: i.key });
  else S.route({ item: i.key, proof: '' }, replace);
}
export function selected(items: Row[]) {
  const r = S.loc;
  const key =
    r.view === 'receipt'
      ? String(traceBatch()?.selected ?? -1)
      : r.view === 'sources'
        ? r.source
        : r.view === 'history'
          ? r.item
          : r.proof;
  return items.find((i) => i.key === key || i.review?.members.some((m) => m.id === key)) || items[0];
}

function filters() {
  const r = S.loc;
  S.show(
    <Form
      title="Filter claims"
      submit="Apply filters"
      onSave={(f) =>
        S.filter({
          scope: value(f, 'scope'),
          agent: value(f, 'agent'),
          kind: value(f, 'kind'),
          health: value(f, 'health'),
        })
      }
    >
      <Field title="Scope">
        <Select
          name="scope"
          defaultValue={r.scope}
          options={[['', 'All mounted scopes'], ...scopeOptions()]}
        />
      </Field>
      <Field title="Recorded by">
        <Select
          name="agent"
          defaultValue={r.agent}
          options={[
            ['', 'All agents'],
            ...Array.from(new Set(S.active().map((m) => m.agent)), (a) => [a, a] as [string, string]),
          ]}
        />
      </Field>
      <Field title="Claim type">
        <Select
          name="kind"
          defaultValue={r.kind}
          options={[['', 'All types'], ...kinds.map((k) => [k, k] as [string, string])]}
        />
      </Field>
      <Field title="State">
        <Select
          name="health"
          defaultValue={r.health}
          options={[['', 'All states'], ...filterGroups.flatMap((g) => g[1])]}
        />
      </Field>
    </Form>,
  );
}
function saveView() {
  nameDialog('Save filters', 'Name', (name) => {
    const { kind, agent, scope, health, q, sort } = S.loc;
    if (S.project().views.some((v) => v.name === name)) return 'That name is already used.';
    if (S.isLive()) {
      S.saveLiveFilterView(name, { kind, agent, scope, health, q, sort });
    } else {
      S.update((d) =>
        d.projects
          .find((p) => p.id === S.loc.project)!
          .views.push({ name, filters: { kind, agent, scope, health, q, sort }, id: uid() }),
      );
    }
    S.notify('Saved in Topics');
  });
}
function topics(el: HTMLElement) {
  S.popup(
    el,
    <Menu title="Topics">
      <Option icon={Layers} checked={!S.loc.page} onClick={() => S.go('explore')}>
        All topics
      </Option>
      {S.pages().map((t) => (
        <Option
          key={t.id}
          icon={pageIcon(t)}
          checked={S.loc.page === t.id}
          onClick={() => S.go('explore', { page: t.id })}
        >
          {t.title}
        </Option>
      ))}
      <Option icon={Plus} onClick={() => namePage()}>
        New topic
      </Option>
      <hr />
      <Option icon={Pin} onClick={() => S.go('pinned')}>
        Pinned
      </Option>
      {S.project()
        .views.filter((v) => !v.filters.scope || S.mount(v.filters.scope))
        .map((v) => (
          <Option key={v.id} icon={Bookmark} onClick={() => S.go('explore', { ...v.filters, saved: v.id })}>
            {v.name}
          </Option>
        ))}
      <Option icon={Trash2} onClick={() => S.go('trash')}>
        Trash
      </Option>
    </Menu>,
  );
}
function topicTools(el: HTMLElement, t: Topic) {
  S.popup(
    el,
    <Menu>
      <Option icon={Pencil} onClick={() => namePage(t)}>
        Rename topic
      </Option>
      <Option icon={Plus} onClick={() => nameSection(t)}>
        New group
      </Option>
      {t.sections.map((s) => (
        <Option icon={Pencil} key={s.id} onClick={() => nameSection(t, s.id)}>
          Rename {s.title || 'group'}
        </Option>
      ))}
      {t.scope && (
        <Option
          icon={Trash2}
          onClick={() =>
            ask('Remove topic?', 'Its claims will move to Notes.', 'Remove topic', async () => {
              if (S.isLive()) {
                await S.liveMutate('/api/topics', { action: 'delete', mountId: t.scope, id: t.id });
              } else {
                S.arrange((pages) =>
                  pages.splice(
                    pages.findIndex((x) => x.id === t.id),
                    1,
                  ),
                );
              }
              S.go('explore');
            })
          }
        >
          Remove topic
        </Option>
      )}
    </Menu>,
  );
}
export function Feed({
  sections,
  current,
  closed,
  fold,
  menu,
}: {
  sections: Group[];
  current?: Row;
  closed: string[];
  fold: (id: string) => void;
  menu: () => void;
}) {
  const r = S.loc,
    search = useRef<HTMLInputElement>(null),
    review = r.view === 'review',
    topicsView = r.view === 'explore',
    trace = r.view === 'receipt',
    setup = r.view === 'setup';
  const [finding, find] = useState(false);
  useEffect(() => {
    if (finding) search.current?.focus();
  }, [finding]);
  const activeFilters = [
    S.mount(r.scope)?.name,
    r.kind,
    r.agent && 'By ' + r.agent,
    filterGroups.flatMap((g) => g[1]).find((f) => f[0] === r.health)?.[1],
  ]
    .filter(Boolean)
    .join(' · ');
  useEffect(() => {
    document.querySelector('.change.active')?.scrollIntoView({ block: 'nearest' });
  }, [current?.key]);
  return (
    <section
      className={
        review ? 'feed queue' : topicsView ? 'feed memories' : r.view === 'history' ? 'feed commits' : 'feed'
      }
      aria-label={S.views[r.view]}
    >
      <div className="pane-head">
        <Btn className="show-nav" icon={MenuIcon} label="Show sidebar" onClick={menu} />
        <h1>
          {topicsView ? (
            <button
              className="topic-select"
              title="Switch or create a topic"
              onClick={(e) => topics(e.currentTarget)}
            >
              <span className="cut">
                {S.currentPage()?.title ||
                  S.project().views.find((v) => v.id === r.saved)?.name ||
                  'All topics'}
              </span>
              <ChevronDown size={15} />
            </button>
          ) : (
            S.views[r.view]
          )}
        </h1>
        <div className="spacer" />
        {(review || topicsView) && (
          <Btn
            className="find-event"
            icon={Search}
            label={review ? 'Find event (/)' : 'Find memory (/)'}
            onClick={() => {
              if (search.current?.getClientRects().length) search.current.focus();
              else find(true);
            }}
          />
        )}
        {topicsView && <Btn className="quick-add" icon={Plus} label="Add claim" onClick={() => openNew()} />}
        {(review || topicsView) && <Btn icon={ListFilter} label="Filter claims" onClick={filters} />}
        {review && (
          <Btn
            icon={ArrowUpDown}
            label="Sort changes"
            onClick={(e) =>
              S.popup(
                e.currentTarget,
                <Menu title="Sort within groups">
                  {['Recent', 'Oldest', 'A–Z', 'Agent'].map((s) => (
                    <Option key={s} checked={r.sort === s} onClick={() => S.filter({ sort: s })}>
                      {s}
                    </Option>
                  ))}
                </Menu>,
              )
            }
          />
        )}
        {r.view === 'sources' && <Btn icon={Plus} label="Add source" onClick={() => editSource()} />}
        {trace && (
          <Btn icon={Upload} onClick={openTrace}>
            Import trace
          </Btn>
        )}
        {setup && <Btn icon={Settings2} label="Edit mounts" onClick={() => builder()} />}
      </div>
      {review && (
        <div className="queue-tabs" aria-label="Event filters">
          {Object.entries({ '': 'All', stale: 'Stale', conflicts: 'Conflicts', requests: 'Requests' }).map(
            ([id, name]) => (
              <button
                key={id}
                aria-pressed={r.queue === id}
                onClick={() => S.route({ queue: id, proof: '' })}
              >
                {name}
              </button>
            ),
          )}
        </div>
      )}
      {!trace && !setup && (
        <div className={'lookup' + (finding || r.q ? ' revealed' : '')}>
          <label>
            <Search size={15} />
            <input
              aria-label="Search list"
              onBlur={() => find(false)}
              ref={search}
              value={r.q}
              placeholder={
                review
                  ? 'Filter changes…'
                  : r.view === 'history'
                    ? 'Search history…'
                    : r.view === 'sources'
                      ? 'Find a source…'
                      : 'Find a memory…'
              }
              onChange={(e) => S.route({ q: e.target.value, proof: '', item: '', source: '' }, true)}
              onKeyDown={(e) => {
                if (e.key === 'Escape') {
                  e.stopPropagation();
                  S.filter({ q: '' });
                  search.current?.blur();
                }
              }}
            />
            {r.q ? <Btn icon={X} label="Clear search" onClick={() => S.filter({ q: '' })} /> : <kbd>/</kbd>}
          </label>
        </div>
      )}
      {r.saved && (
        <Btn
          icon={Trash2}
          size={14}
          onClick={() =>
            ask('Remove saved filters?', 'Claims remain in their current topics.', 'Remove', () => {
              if (S.isLive()) {
                S.removeLiveFilterView(r.saved);
              } else {
                S.update((d) => {
                  const project = d.projects.find((p) => p.id === r.project)!;
                  project.views = project.views.filter((v) => v.id !== r.saved);
                });
              }
              S.go('explore');
            })
          }
        >
          Remove saved filters
        </Btn>
      )}
      {activeFilters && (
        <div className="inline filtered">
          <span className="cut">{activeFilters}</span>
          <div className="spacer" />
          {topicsView && <Btn icon={Bookmark} label="Save filters" onClick={saveView} />}
          <Btn icon={X} label="Clear filters" onClick={() => S.filter(baseFilters)} />
        </div>
      )}
      <div className="scroll feed-scroll">
        {sections.map((g, index) => {
          if (!g.items.length && (!g.topic || S.filtered())) return null;
          const id = groupId(g),
            hidden = closed.includes(id);
          const Icon = hidden ? ChevronRight : ChevronDown;
          return (
            <section key={id}>
              <div className="group-title">
                <button aria-expanded={!hidden} onClick={() => fold(id)}>
                  <Icon size={14} />
                  <span className="cut">{g.title}</span>
                  <code>{g.items.length}</code>
                </button>
                {g.topic && (!g.section || index === 0) && canArrange(g.topic) && (
                  <Btn
                    icon={Settings2}
                    size={14}
                    label={'Manage ' + g.title}
                    onClick={(e) => topicTools(e.currentTarget, g.topic!)}
                  />
                )}
              </div>
              {!hidden &&
                g.items.map((i) => (
                  <button
                    key={i.key}
                    data-row={i.key}
                    data-commit={i.evt ? 'true' : undefined}
                    className={'change ' + (i.key === current?.key ? 'active' : '')}
                    aria-current={i.key === current?.key ? 'true' : undefined}
                    onClick={() => choose(i)}
                    title={
                      i.review
                        ? i.agent + ' · ' + i.review.label
                        : i.evt
                          ? i.agent + ' · ' + i.evt.mem.text
                          : i.m?.text || i.title
                    }
                  >
                    {i.review ? (
                      <>
                        <span className="avatar" title={i.agent} aria-label={i.agent}>
                          <AgentIcon name={i.agent} />
                        </span>
                        <span className="row-body">
                          <span className="change-name cut">{i.title}</span>
                          <span className="row-meta">
                            <i
                              className={'signal ' + tone(i.review.focus)}
                              title={i.review.label}
                              aria-label={i.review.label}
                            />
                            <span className="cut">{i.info}</span>
                            <span className="mid-dot">·</span>
                            <GitBranch size={12} />
                            <code className="cut">{i.branch}</code>
                          </span>
                        </span>
                        <time title={S.date(i.review.at)}>{S.age(i.review.at).replace(' ago', '')}</time>
                      </>
                    ) : (
                      <>
                        <span className="avatar" title={i.agent} aria-label={i.agent}>
                          {i.report !== undefined ? (
                            i.report < 0 ? (
                              <HardDrive size={17} />
                            ) : (
                              <ReceiptText size={17} />
                            )
                          ) : i.source ? (
                            <FileCode size={17} />
                          ) : i.swarm ? (
                            <Network size={17} />
                          ) : setup ? (
                            <Layers size={17} />
                          ) : (
                            <AgentIcon name={i.agent} />
                          )}
                        </span>
                        <span className="row-body">
                          <span className="change-name cut">{i.title}</span>
                          <span className="row-meta">
                            {i.info ? (
                              <span className="cut">{i.info}</span>
                            ) : (
                              <span className="cut">{i.agent}</span>
                            )}
                            {i.branch && (!topicsView || i.branch !== 'main') && (
                              <>
                                <span>·</span>
                                <GitBranch size={12} />
                                <code className="cut">{i.branch}</code>
                              </>
                            )}
                          </span>
                        </span>
                        <span className="tail">
                          {i.m && needs(i.m) && (
                            <i
                              className={'signal ' + tone(i.m)}
                              title={reason(i.m)}
                              aria-label={reason(i.m)}
                            />
                          )}
                          {i.at && <time title={S.date(i.at)}>{S.age(i.at).replace(' ago', '')}</time>}
                          {i.m && !S.writable(i.m.scope) && !i.at && <Lock size={12} />}
                        </span>
                      </>
                    )}
                  </button>
                ))}
            </section>
          );
        })}
        {!sections.some((g) => g.items.length) && (
          <Empty
            icon={Inbox}
            title={S.filtered() || r.queue ? 'No matches' : review ? 'Review is clear' : 'Nothing here yet'}
            note={S.filtered() || r.queue ? 'Try a different filter.' : undefined}
          />
        )}
      </div>
      <footer className="list-hints">
        {!setup && (
          <>
            <kbd>J</kbd>
            <kbd>K</kbd> Navigate
          </>
        )}
        <div className="spacer" />
        {setup || trace ? (
          <>
            <kbd>⌘ K</kbd> Search
          </>
        ) : (
          <>
            <kbd>/</kbd> Filter
          </>
        )}
      </footer>
    </section>
  );
}
