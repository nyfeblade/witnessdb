import { reviewEvents } from './review';
import { Perspective, accessDetails } from './access';
import React, { useState, useEffect } from 'react';
import { createRoot } from 'react-dom/client';
import {
  PanelLeft,
  Maximize2,
  Minimize2,
  GitBranch,
  Lock,
  FolderGit2,
  Inbox,
  Layers3,
  History,
  ReceiptText,
  Files,
  SquareTerminal,
  Trash2,
  Pin,
  Settings,
  Search,
  Plus,
  SlidersHorizontal,
  Sun,
  Moon,
  UsersRound,
  Box,
  GitFork,
  Hexagon,
  SquarePen,
  FileText,
  CornerDownLeft,
  ChevronUp,
  ChevronDown,
  ArrowLeft,
  CheckCheck,
  type LucideIcon,
} from 'lucide-react';
import * as S from './store';
import { displayId, type Kind } from './model';
import { axes } from './signals';
import { Btn, Overlays, Empty, Menu, Option } from './ui';
import { levelIcon, switchProject, settings, builder, syncInfo } from './scopes';
import { namePage, pageIcon } from './page-actions';
import { openNew, editSource, sourceIcon, Reader } from './evidence';
import { proposal, promote, recheckMenu } from './proof';
import { Receipt } from './receipt';
import { openTrace } from './trace-import';
import { Setup } from './setup';
import { AgentIcon, Feed, groups, choose, selected, groupId } from './topics';
import { Inspector, Crumb, Run, Snapshot } from './inspector';
const viewIcons: Record<S.View, LucideIcon> = {
  review: Inbox,
  explore: Layers3,
  history: History,
  receipt: ReceiptText,
  sources: Files,
  setup: SquareTerminal,
  pinned: Pin,
  trash: Trash2,
};
const kindsIcon: Record<Kind, LucideIcon> = {
  Fact: Hexagon,
  Decision: GitFork,
  Preference: SlidersHorizontal,
};
function toggleNav() {
  if (matchMedia('(max-width: 1039px)').matches) S.rail(!S.mobileNav);
  else S.preference({ collapsed: !S.prefs.collapsed });
}
function theme() {
  S.preference({ theme: S.prefs.theme === 'light' ? 'graphite' : 'light' });
}
function Rail() {
  const light = S.prefs.theme === 'light',
    r = S.loc;
  const count = reviewEvents(S.active()).length;
  return (
    <nav aria-label="Workspace" className="rail">
      <div className="pane-head brand">
        <img src="mark.svg" width="24" height="24" alt="" />
        <span>WitnessDB</span>
        <div className="spacer" />
        <Btn icon={PanelLeft} label="Toggle sidebar" onClick={toggleNav} />
      </div>
      <div className="rail-scroll scroll">
        <div className="repo">
          <button
            className="project"
            data-tip={'Switch project · ' + S.project().name}
            onClick={(e) => switchProject(e.currentTarget)}
          >
            <FolderGit2 size={16} />
            <span className="cut">{S.project().name}</span>
            <ChevronDown size={13} />
          </button>
          <div
            title="Current Git branch · Read only"
            aria-label={'git_branch · ' + S.liveBranch() + ' · Read only'}
            className="branch"
          >
            <GitBranch size={13} />
            <code>{S.liveBranch()}</code>
          </div>
        </div>
        <Perspective />
        <div className="quick-tools">
          <button className="rail-link" onClick={() => openNew()} data-tip="New memory (N)">
            <SquarePen size={16} />
            New memory
          </button>
          <button
            className="rail-link"
            onClick={palette}
            aria-label="Search"
            data-tip="Search memories and commands (⌘ K)"
          >
            <Search size={16} />
            Search
            <span className="spacer" />
            <kbd>⌘ K</kbd>
          </button>
        </div>
        <div className="nav-items">
          {(['review', 'explore', 'history', 'receipt'] as const).map((id) => {
            const Icon = viewIcons[id];
            return (
              <button
                className="rail-link"
                key={id}
                aria-label={S.views[id]}
                data-tip={
                  {
                    review: 'Check changes that could affect memory',
                    explore: 'Browse and edit memories by topic',
                    history: 'See what changed and who changed it',
                    receipt: 'See which memories reached an agent',
                  }[id]
                }
                aria-current={id === r.view || (id === 'explore' && r.view === 'pinned') ? 'page' : undefined}
                onClick={() => S.go(id)}
              >
                <Icon size={16} />
                {S.views[id]}
                <div className="spacer" />
                {id === 'review' && count > 0 && <code>{count}</code>}
              </button>
            );
          })}
        </div>
      </div>
      <div className="rail-foot inline">
        <button
          className="rail-link"
          aria-current={['sources', 'setup', 'trash'].includes(r.view) ? 'page' : undefined}
          aria-label="Workspace"
          data-tip="Sources, setup and settings"
          onClick={(e) =>
            S.popup(
              e.currentTarget,
              <Menu title="Workspace tools">
                <Option icon={Files} onClick={() => S.go('sources')}>
                  Sources
                </Option>
                <Option icon={SquareTerminal} onClick={() => S.go('setup')}>
                  Setup & Skills
                </Option>
                <Option icon={Trash2} onClick={() => S.go('trash')}>
                  Trash
                </Option>
                <hr />
                <Option onClick={syncInfo}>
                  <span className="inline">
                    <i className={'signal ' + (S.banner || S.liveError ? 'warning' : '')} />
                    {S.liveError
                      ? 'Bridge disconnected'
                      : S.banner
                        ? 'Storage warning'
                        : S.saving
                          ? 'Saving…'
                          : 'P2 · Local-first'}
                  </span>
                </Option>
                <Option icon={Settings} onClick={settings}>
                  Settings
                </Option>
              </Menu>,
            )
          }
        >
          <Settings size={16} />
          Workspace
        </button>
        <Btn
          className="local"
          label={S.liveError || S.banner || (S.saving ? 'Saving…' : S.liveLoading ? 'Syncing…' : 'Local-first · Storage details')}
          onClick={syncInfo}
        >
          <i className={'signal ' + (S.banner || S.liveError ? 'warning' : '')} />
          <span className="sr-only">
            {S.liveError
              ? 'Bridge disconnected'
              : S.banner
                ? 'Storage warning'
                : S.saving
                  ? 'Saving…'
                  : S.liveLoading
                    ? 'Syncing…'
                    : 'Local-first'}
          </span>
        </Btn>
        <Btn label={light ? 'Graphite Dark' : 'Light theme'} icon={light ? Moon : Sun} onClick={theme} />
      </div>
    </nav>
  );
}
function Palette() {
  const [q, search] = useState(''),
    [index, choose] = useState(0);
  type Result = {
    name: string;
    group: string;
    I: LucideIcon;
    agent?: string;
    select: () => void;
    detail?: string;
    keywords?: string;
  };
  const rows: Result[] = [
    { name: 'New topic', I: Plus, select: () => namePage(), group: 'Actions' },
    { name: 'Add memory', I: Plus, select: () => openNew(), group: 'Actions', detail: 'N' },
    {
      name: 'Edit scope stack',
      I: SlidersHorizontal,
      select: () => builder(),
      group: 'Actions',
      keywords: 'presets access mounts',
    },
    { name: 'Add source', I: FileText, select: () => editSource(), group: 'Actions' },
    {
      name: 'Import trace',
      I: ReceiptText,
      select: openTrace,
      group: 'Actions',
      keywords: 'harness JSON JSONL',
    },
    { name: 'Switch theme', I: Sun, select: theme, group: 'Actions', keywords: 'Light Graphite Dark' },
    { name: 'Settings', I: Settings, select: settings, group: 'Actions' },
    ...Object.entries(S.views).map(([id, name]) => ({
      name,
      I: viewIcons[id as S.View],
      group: 'Views',
      select: () => S.go(id as S.View),
    })),
    ...(S.lockedAgent() ? S.availableAgents() : ['', ...S.availableAgents()]).map((name) => ({
      name: 'View as ' + (name || 'All agents'),
      I: UsersRound,
      agent: name,
      group: 'Agents',
      select: () => S.viewAs(name),
    })),
    { name: 'Access details', I: Lock, group: 'Agents', select: accessDetails },
    ...S.pages().map((p) => ({
      name: p.title,
      I: pageIcon(p),
      group: 'Topics',
      select: () => S.go('explore', { page: p.id }),
      keywords: p.sections.map((s) => s.title).join(' '),
    })),
    ...S.active().map((m) => ({
      name: m.text,
      group: 'Claims',
      I: kindsIcon[m.kind],
      select: () => S.go('explore', { proof: m.id }),
      detail: displayId(m),
      keywords: [
        m.summary,
        m.branch,
        m.rawId,
        m.id,
        m.agent,
        m.kind,
        m.status,
        ...axes(m),
        m.proofType,
        m.difference?.type,
        m.quote,
        m.scope,
      ].join(' '),
    })),
    ...S.sources().map((s) => ({
      name: s.path,
      I: sourceIcon(s),
      group: 'Sources',
      select: () => S.go('sources', { source: s.id }),
      keywords: s.revs.at(-1)?.body,
    })),
    ...S.stack().mounts.map((m) => ({
      name: m.level + ' · ' + m.name,
      group: 'Scopes',
      I: levelIcon[m.level],
      select: () => S.go('explore', { scope: S.key(m) }),
      detail: m.access,
    })),
    ...S.db.projects.map((p) => ({
      name: p.name,
      I: Box,
      group: 'Projects',
      select: () => S.go('review', { project: p.id }),
    })),
  ];
  const query = q.trim().toLowerCase();
  const terms = query.split(/\s+/);
  const switchingAgent = /^view\s+as(?:\s|$)/.test(query);
  const results = rows.filter((row) => {
    if (switchingAgent && row.agent === undefined) return false;
    const group = row.group.toLowerCase();
    if (group.startsWith(query)) return true;
    const content = [row.name, row.detail, row.keywords].join(' ').toLowerCase();
    return terms.every((term) => term === group || content.includes(term));
  });
  function run(i: number) {
    if (results[i]) {
      S.hide();
      results[i].select();
    }
  }
  useEffect(
    () => void document.getElementById('pick-' + index)?.scrollIntoView({ block: 'nearest' }),
    [q, index],
  );
  return (
    <div className="palette">
      <label className="searchline">
        <Search size={20} />
        <input
          autoFocus
          id="dialogtitle"
          aria-label="Search workspace"
          value={q}
          placeholder="Search memories or run a command…"
          role="combobox"
          aria-controls="workspace-results"
          aria-autocomplete="list"
          aria-expanded="true"
          aria-activedescendant={results.length ? 'pick-' + index : undefined}
          onChange={(e) => {
            search(e.target.value);
            choose(0);
          }}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing) return;
            if (e.key === 'Enter') {
              e.preventDefault();
              run(index);
            }
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
              e.preventDefault();
              choose(
                (index + results.length + (e.key === 'ArrowDown' ? 1 : -1)) % Math.max(1, results.length),
              );
            }
          }}
        />
        <kbd>Esc</kbd>
      </label>
      <div className="results scroll" id="workspace-results" role="listbox" aria-label="Search results">
        {results.map(({ name, I, group, detail, agent }, i) => (
          <React.Fragment key={group + i}>
            {results[i - 1]?.group !== group && <h5>{group}</h5>}
            <button
              id={'pick-' + i}
              role="option"
              tabIndex={-1}
              onMouseDown={(e) => e.preventDefault()}
              aria-selected={i === index}
              className={'option ' + (i === index ? 'pressed' : '')}
              onPointerMove={() => choose(i)}
              onClick={() => run(i)}
            >
              {agent ? <AgentIcon name={agent} /> : <I size={16} />}
              <span className="cut">{name}</span>
              {detail && <code>{detail}</code>}
              {i === index && <CornerDownLeft size={14} />}
            </button>
          </React.Fragment>
        ))}
        {!results.length && (
          <Empty icon={Search} title="Nothing found" note="Search in the active stack or try a command." />
        )}
      </div>
      <footer>
        <span className="inline stack-name">
          <Layers3 size={14} />
          <span className="cut">{S.stack().name}</span>
        </span>
        <div className="spacer" />
        <kbd>↑</kbd>
        <kbd>↓</kbd> Navigate <kbd>↵</kbd> Open
      </footer>
    </div>
  );
}
function palette() {
  S.show(<Palette />);
}

function Workspace() {
  const r = S.loc;
  const [closed, collapse] = useState<string[]>([]);
  const [editing, edit] = useState('');
  const [reading, focus] = useState(false);
  const sections = groups();
  const items = sections.flatMap((g) => (closed.includes(groupId(g)) ? [] : g.items));
  const current = selected(items),
    review = current?.review,
    m = review?.members.find((x) => x.id === r.proof) || review?.focus || current?.m;
  const index = current ? items.indexOf(current) : -1;
  const focused = reading && !!m;
  useEffect(() => {
    const narrow = matchMedia('(max-width:759px)');
    const leaveFocus = () => {
      if (narrow.matches) focus(false);
    };
    narrow.addEventListener('change', leaveFocus);
    return () => narrow.removeEventListener('change', leaveFocus);
  }, []);
  useEffect(() => {
    if (!m) focus(false);
    if (!focused) document.querySelector('.change.active')?.scrollIntoView({ block: 'nearest' });
  }, [focused, !!m]);
  const entered = !!(r.proof || r.item || r.source) || r.view === 'setup';
  const back = () => {
    if (r.view === 'setup') S.go('review');
    else S.route({ proof: '', item: '', source: '' });
  };
  function step(n: number) {
    const next = items[index + n];
    if (next) choose(next, true);
  }
  useEffect(() => {
    edit('');
  }, [current?.key, m?.id]);
  useEffect(() => {
    collapse([]);
  }, [r.q, r.agent, r.health, r.kind, r.scope, r.page, r.queue]);
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.isComposing || e.defaultPrevented) return;
      const k = e.key.toLowerCase(),
        cmd = e.metaKey || e.ctrlKey;
      if (cmd && k === 'k') {
        e.preventDefault();
        S.modal ? S.hide() : palette();
        return;
      }
      if (S.modal) return;
      if (k === 'escape') {
        if (S.pop) S.dismiss();
        else if (S.mobileNav) S.rail(false);
        else if (editing) edit('');
        else if (focused) focus(false);
        else if (entered && innerWidth < 760) back();
        return;
      }
      if (
        S.pop ||
        S.mobileNav ||
        (e.target instanceof HTMLElement && e.target.matches('input,textarea,select,[contenteditable]'))
      )
        return;
      if (cmd && k === '\\') {
        e.preventDefault();
        if (focused) focus(false);
        else toggleNav();
        return;
      }
      if (cmd || e.altKey) return;
      if (k === 'f' && m && innerWidth >= 760 && !e.repeat) {
        e.preventDefault();
        focus(!reading);
        return;
      }
      if (k === '/' && (focused || (innerWidth < 760 && entered))) {
        e.preventDefault();
        palette();
        return;
      }
      if (k === '/') {
        e.preventDefault();
        const search = document.querySelector<HTMLInputElement>('.lookup input');
        if (search && !search.getClientRects().length)
          document.querySelector<HTMLButtonElement>('.find-event')?.click();
        else if (search) search.focus();
        else palette();
      }
      if (k === 'n') {
        e.preventDefault();
        openNew();
      }
      if (['j', 'k', 'arrowdown', 'arrowup'].includes(k) && r.view !== 'setup') {
        e.preventDefault();
        step(k === 'j' || k === 'arrowdown' ? 1 : -1);
      }
      if (!m || m.trashed || editing) return;
      if (review && (k === '[' || k === ']')) {
        const next = review.members[review.members.indexOf(m) + (k === ']' ? 1 : -1)];
        if (next) S.proof(next.id, true);
      }
      if (k === 'e' && S.writable(m.scope)) {
        e.preventDefault();
        S.proof(m.id, true);
        edit(m.id);
      }
      if (
        k === 'p' &&
        (!m.promotion || (S.parent(m) && S.key(S.parent(m)) === m.promotion)) &&
        S.parent(m)?.access === 'RW' &&
        m.status !== 'proposal'
      )
        promote(m);
      if (k === 'r' && S.writable(m.scope) && m.status !== 'proposal') recheckMenu(m);
      if (m.status === 'proposal' && (k === 'a' || k === 'r')) proposal(m, k === 'a');
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  });
  const hasMatches = sections.some((section) => section.items.length);
  const clear = r.view === 'review' && !r.queue && !S.filtered() && !hasMatches;
  const hasMemory = S.active().length > 0;
  const fold = (id: string) =>
    collapse(closed.includes(id) ? closed.filter((k) => k !== id) : [...closed, id]);
  return (
    <>
      {!clear && (
        <>
          <Feed sections={sections} current={current} closed={closed} fold={fold} menu={toggleNav} />
          <div
            className="splitter"
            onDoubleClick={() => S.preference({ feed: S.feedWidth })}
            onPointerDown={(e) => {
              const start = e.clientX,
                el = e.currentTarget.parentElement!,
                w = el.querySelector('.feed')!.clientWidth;
              const width = (v: PointerEvent) =>
                Math.round(Math.max(264, Math.min(440, w + v.clientX - start)) / 4) * 4;
              const move = (v: PointerEvent) => el.style.setProperty('--feed', width(v) + 'px');
              const end = (v: PointerEvent) => {
                S.preference({ feed: width(v) });
                window.removeEventListener('pointermove', move);
                window.removeEventListener('pointerup', end);
              };
              window.addEventListener('pointermove', move);
              window.addEventListener('pointerup', end);
            }}
          />
        </>
      )}
      <main
        className={[clear ? 'clear-review entered' : entered ? 'entered' : '', focused ? 'reading' : ''].join(
          ' ',
        )}
      >
        <div className="pane-head inspector-head">
          {clear ? (
            <Btn className="show-nav" icon={PanelLeft} label="Show sidebar" onClick={toggleNav} />
          ) : (
            <Btn className="back-list" label="Back to list" icon={ArrowLeft} onClick={back} />
          )}
          <Crumb item={current} />
          <div className="spacer" />
          {items.length > 1 && r.view !== 'setup' && (
            <>
              <code className="position">
                {index + 1} / {items.length}
              </code>
              <Btn label="Previous (K)" icon={ChevronUp} disabled={index < 1} onClick={() => step(-1)} />
              <Btn
                label="Next (J)"
                icon={ChevronDown}
                disabled={index >= items.length - 1}
                onClick={() => step(1)}
              />
            </>
          )}
          {m && (
            <div className="reading-toggle">
              <Btn
                icon={focused ? Minimize2 : Maximize2}
                label={focused ? 'Exit focus (F)' : 'Focus memory (F)'}
                aria-pressed={focused}
                size={15}
                onClick={() => focus(!focused)}
              />
            </div>
          )}
        </div>
        {(S.banner || S.liveError) && (
          <div className="warning-bar" role="alert">
            {S.liveError || S.banner}
            {S.liveError ? (
              <Btn kind="outline" onClick={() => void S.retryLive()}>
                Retry
              </Btn>
            ) : (
              <Btn onClick={S.backup}>Export</Btn>
            )}
          </div>
        )}
        {S.liveMode && S.liveError && !S.liveConnected && !S.active().length ? (
          <Empty
            icon={Inbox}
            title="Unable to reach WitnessDB"
            note={S.liveError}
          >
            <Btn kind="primary" onClick={() => void S.retryLive()}>
              Retry connection
            </Btn>
          </Empty>
        ) : r.view === 'receipt' ? (
          <Receipt />
        ) : r.view === 'setup' ? (
          <Setup />
        ) : current?.source ? (
          <Reader key={current.key + current.source.revs.length} src={current.source} />
        ) : current?.evt ? (
          <Snapshot entry={current.evt} key={current.key} />
        ) : current?.swarm ? (
          <Run row={current} key={current.key} />
        ) : m ? (
          <Inspector
            key={review?.impact?.key || m.id}
            m={m}
            review={review}
            editing={editing === m.id}
            edit={(b) => {
              if (b) S.proof(m.id, true);
              edit(b ? m.id : '');
            }}
          />
        ) : clear ? (
          <Empty
            icon={hasMemory ? CheckCheck : SquarePen}
            title={hasMemory ? 'All caught up' : 'Add your first memory'}
            note={
              hasMemory
                ? 'Changes that need your attention will appear here.'
                : 'Save a fact, decision or preference for your agent.'
            }
          >
            {hasMemory ? (
              <Btn kind="outline" onClick={() => S.go('explore')}>
                Browse topics
              </Btn>
            ) : (
              <div className="inline">
                <Btn kind="primary" onClick={() => openNew()}>
                  New memory
                </Btn>
                <Btn onClick={() => S.go('setup')}>Set up an agent</Btn>
              </div>
            )}
          </Empty>
        ) : (
          <Empty
            icon={hasMatches || S.filtered() || r.queue ? Search : viewIcons[r.view]}
            title={
              hasMatches
                ? 'Select an item'
                : S.filtered() || r.queue
                  ? 'No matches'
                  : r.view === 'explore'
                    ? 'No memories here yet'
                    : 'Nothing here yet'
            }
            note={hasMatches ? 'Expand a group to see its contents.' : undefined}
          >
            {S.filtered() || r.queue ? (
              <Btn kind="outline" onClick={() => S.go(r.view, { page: r.page })}>
                Clear filters
              </Btn>
            ) : r.view === 'explore' ? (
              <Btn kind="outline" onClick={() => openNew()}>
                New memory
              </Btn>
            ) : r.view === 'sources' ? (
              <Btn kind="outline" onClick={() => editSource()}>
                Add source
              </Btn>
            ) : null}
          </Empty>
        )}
      </main>
    </>
  );
}
function App() {
  S.useLive();
  const r = S.loc;
  React.useLayoutEffect(() => {
    document.documentElement.dataset.theme = S.prefs.theme;
    document.title = S.views[r.view] + ' · ' + S.project().name + ' · WitnessDB';
  }, [r, S.prefs.theme]);
  useEffect(() => {
    const n = setInterval(S.pulse, 30000);
    return () => clearInterval(n);
  }, []);
  return (
    <div
      className={[
        'app',
        S.mobileNav ? 'mobile-nav' : '',
        S.prefs.collapsed ? 'collapsed' : '',
        S.prefs.compact ? 'compact' : '',
        S.prefs.reduced ? 'reduced' : '',
      ].join(' ')}
      style={{ '--feed': S.prefs.feed + 'px' } as React.CSSProperties}
    >
      {S.mobileNav && (
        <button className="navmask" aria-label="Dismiss navigation" onClick={() => S.rail(false)} />
      )}
      <Rail />
      <Workspace key={r.view + r.project + (S.isLive() ? '' : S.stack().id) + r.as} />
      <Overlays />
    </div>
  );
}
S.boot().then(() => createRoot(document.getElementById('root')!).render(<App />));
