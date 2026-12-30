import { useState } from 'react';
import {
  Globe2,
  Box,
  Folder,
  Layers3,
  SlidersHorizontal,
  Plus,
  Copy,
  Trash2,
  ChevronDown,
  Bot,
  GitFork,
  Users,
  Scan,
  SquareTerminal,
  HardDrive,
  Download,
} from 'lucide-react';
import * as S from './store';
import { type Mount, preset, presets, slug, makeProject, uid } from './model';
import { Option, Form, Menu, Field, Btn, Select, Box as Dialog, ask, nameDialog } from './ui';
export const levelIcon = {
  Global: Globe2,
  Project: Box,
  Subproject: Folder,
  Agent: Bot,
  Session: SquareTerminal,
};
export const mountLabel = (m: Mount) => (m.level === 'Global' ? 'Global' : m.name);
export function Access({ m }: { m: Mount }) {
  return (
    <code className="access" title={m.access === 'RW' ? 'Read and write' : 'Read only'}>
      {m.access}
    </code>
  );
}
function selectStack(id: string) {
  S.update((d) => {
    d.projects.find((p) => p.id === S.loc.project)!.active = id;
  });
  S.go(S.loc.view);
}
export function switchProject(target: HTMLElement) {
  S.popup(
    target,
    <Menu title="Projects">
      {S.db.projects.map((p) => (
        <Option
          icon={Box}
          key={p.id}
          checked={p.id === S.loc.project}
          onClick={() => S.go('review', { project: p.id })}
        >
          {p.name}
        </Option>
      ))}
      <hr />
      <Option
        icon={Plus}
        disabled={S.isLive()}
        hint={S.isLive() ? 'Single bridge' : undefined}
        onClick={() =>
          nameDialog('New project', 'Project name', (name) => {
            const id = slug(name);
            if (!id || id === 'global' || S.db.projects.some((p) => p.id === id))
              return 'Choose a unique project name using letters or numbers.';
            const p = makeProject(id);
            p.name = name;
            S.update((d) => {
              d.projects.push(p);
            });
            S.go('review', { project: id });
          })
        }
      >
        New project
      </Option>
    </Menu>,
  );
}
export function switchStack(el: HTMLElement) {
  if (S.isLive()) {
    S.popup(
      el,
      <Menu title="Scope mounts">
        <Option icon={Layers3} checked onClick={() => S.dismiss()}>
          {S.stack().name}
        </Option>
        <hr />
        <Option
          icon={SlidersHorizontal}
          disabled={!S.canEditMounts()}
          hint={!S.canEditMounts() ? 'All agents only' : undefined}
          onClick={() => builder()}
        >
          Edit mounted scopes
        </Option>
      </Menu>,
      true,
    );
    return;
  }
  S.popup(
    el,
    <Menu title="Scope stacks">
      {S.project().stacks.map((s) => (
        <Option icon={Layers3} key={s.id} checked={S.stack().id === s.id} onClick={() => selectStack(s.id)}>
          {s.name}
        </Option>
      ))}
      <hr />
      <Option icon={SlidersHorizontal} onClick={() => builder()}>
        Edit current stack
      </Option>
      <Option icon={Copy} onClick={() => builder(-2)}>
        Duplicate stack
      </Option>
      <hr />
      <h5>Quick presets</h5>
      {presets.map((p, i) => (
        <Option key={p} icon={[Bot, Users, GitFork, Scan][i]} onClick={() => builder(i)}>
          {p}…
        </Option>
      ))}
    </Menu>,
    true,
  );
}
export function builder(n = -1) {
  if (S.isLive()) {
    if (!S.canEditMounts()) {
      S.notify('Switch to All agents to edit mounted scopes');
      return;
    }
    S.show(<LiveMountBuilder />);
    return;
  }
  S.show(<Builder initial={n} />);
}
function LiveMountBuilder() {
  const raw = S.liveMeta?.rawState.mounts ?? [];
  const allLayers = S.liveMeta?.layers ?? [];
  const [rows, setRows] = useState(() =>
    allLayers.map((l) => {
      const m = raw.find((x) => x.mountId === l.mountId);
      return {
        mountId: l.mountId,
        scope: l.scope,
        label: l.label,
        mode: l.baseMode,
        enabled: true,
        dbPath: m?.dbPath ?? '',
      };
    }),
  );
  const [newScope, setNewScope] = useState<'subproject' | 'agent' | 'session'>('subproject');
  const [newLabel, setNewLabel] = useState('');
  const [newMode, setNewMode] = useState<'R' | 'RW'>('RW');

  return (
    <Form
      wide
      title="Edit mounted scopes"
      submit="Save changes"
      onSave={async () => {
        for (let i = 0; i < rows.length; i++) {
          const cur = rows[i];
          const orig = allLayers[i];
          if (!orig) continue;
          if (!cur.enabled) {
            await S.liveMutate(`/api/mounts/${encodeURIComponent(cur.mountId)}`, {}, { method: 'DELETE' });
          } else if (cur.mode !== orig.baseMode || cur.label !== orig.label) {
            await S.liveMutate(
              `/api/mounts/${encodeURIComponent(cur.mountId)}`,
              { mode: cur.mode, label: cur.label, enabled: true },
              { method: 'PATCH' },
            );
          }
        }
        if (newLabel.trim()) {
          await S.liveMutate('/api/mounts', {
            scope: newScope,
            label: newLabel.trim(),
            mode: newMode,
          });
        }
        S.notify('Mounted scopes updated');
      }}
    >
      <div className="mounts">
        {rows.map((m, i) => {
          const level = (m.scope[0].toUpperCase() + m.scope.slice(1)) as keyof typeof levelIcon;
          const Icon = levelIcon[level] ?? Box;
          return (
            <div className="mount-line" key={m.mountId}>
              <label className="inline">
                <input
                  type="checkbox"
                  checked={m.enabled}
                  onChange={(e) =>
                    setRows(rows.map((r, j) => (j === i ? { ...r, enabled: e.target.checked } : r)))
                  }
                />
                <Icon size={16} />
                {level}
              </label>
              <input
                className="alias"
                aria-label={level + ' name'}
                disabled={!m.enabled || m.scope === 'global'}
                value={m.label}
                onChange={(e) =>
                  setRows(rows.map((r, j) => (j === i ? { ...r, label: e.target.value } : r)))
                }
              />
              <Select
                aria-label={level + ' access'}
                disabled={!m.enabled}
                options={[
                  ['R', 'R'],
                  ['RW', 'RW'],
                ]}
                value={m.mode}
                onChange={(e) =>
                  setRows(
                    rows.map((r, j) => (j === i ? { ...r, mode: e.target.value as 'R' | 'RW' } : r)),
                  )
                }
              />
            </div>
          );
        })}
      </div>
      <h5>Add scope mount</h5>
      <div className="mount-line">
        <Select
          aria-label="New mount scope"
          value={newScope}
          options={[
            ['subproject', 'Subproject'],
            ['agent', 'Agent'],
            ['session', 'Session'],
          ]}
          onChange={(e) => setNewScope(e.target.value as 'subproject' | 'agent' | 'session')}
        />
        <input
          className="alias"
          placeholder="Optional name (e.g. billing)"
          value={newLabel}
          onChange={(e) => setNewLabel(e.target.value)}
        />
        <Select
          aria-label="New mount access"
          value={newMode}
          options={[
            ['R', 'R'],
            ['RW', 'RW'],
          ]}
          onChange={(e) => setNewMode(e.target.value as 'R' | 'RW')}
        />
      </div>
      <p>
        Changes update live WitnessDB mounts on disk. Unmounting removes a store from the stack without
        deleting its database files.
      </p>
    </Form>
  );
}
const hints = [
  'One agent with project context.',
  'Shared project and private working layers.',
  'Write inside one package. Read the root.',
  'Only this session is visible.',
];
function Builder({ initial }: { initial: number }) {
  const project = S.project(),
    active = S.baseStack();
  const [idx, choose] = useState(initial),
    [name, setName] = useState(
      initial === -1 ? active.name : initial === -2 ? active.name + ' copy' : presets[initial],
    );
  const generate = (n: number) => {
    const session = 'run-' + uid().slice(0, 6);
    const original = preset(
      project.id,
      n < 0 ? 1 : n,
      active.mounts.find((m) => m.level === 'Agent')?.name,
      active.mounts.find((m) => m.level === 'Subproject')?.name,
      n === 3 ? session : active.mounts.find((m) => m.level === 'Session')?.name,
    );
    const list = n < 0 ? active.mounts : original.mounts;
    return preset(project.id, 1).mounts.map((m) => ({
      ...(list.find((a) => a.level === m.level) || m),
      enabled: list.some((a) => a.level === m.level),
    }));
  };
  const [mounts, set] = useState(() => generate(initial));
  const known = (m: Mount) =>
    Array.from(
      new Set(
        S.db.sources
          .filter((s) => s.scope.startsWith(project.id + '/' + m.level.toLowerCase() + '/'))
          .map((s) => s.scope.split('/').at(-1)!)
          .concat(
            project.stacks.flatMap((s) => s.mounts.filter((t) => t.level === m.level).map((t) => t.name)),
          ),
      ),
    );
  const patch = (i: number, next: Partial<Mount> & { enabled?: boolean }) =>
    set(mounts.map((m, j) => (i === j ? { ...m, ...next } : m)));
  const same = project.stacks.find(
    (s) => s.name.toLowerCase() === name.trim().toLowerCase() && (s.id !== active.id || initial !== -1),
  );
  return (
    <Form
      wide
      title={initial === -1 ? 'Edit scope stack' : 'New scope stack'}
      submit={initial === -1 ? 'Save changes' : 'Create & switch'}
      disabled={!mounts.some((m) => m.enabled)}
      onSave={() => {
        if (!name.trim()) return 'Enter a stack name.';
        const list: Mount[] = mounts
          .filter((m) => m.enabled)
          .map(({ enabled, ...m }) => ({ ...m, name: m.name.trim() }));
        if (list.slice().some((m) => !m.name || (m.level !== 'Global' && slug(m.name) !== m.name)))
          return 'Use lowercase letters, digits and single hyphens for scope names.';
        const sessionOwner =
          list.find((m) => m.level === 'Agent')?.name ||
          (initial === -1 ? active.sessionOwner : S.loc.as) ||
          active.mounts.find((m) => m.level === 'Agent')?.name ||
          active.sessionOwner;
        const entry = {
          id: initial === -1 ? active.id : uid(),
          name: name.trim(),
          mounts: list,
          sessionOwner,
        };
        if (same) {
          let index = 2;
          while (project.stacks.some((s) => s.name === name.trim() + ' ' + index)) index++;
          entry.name += ' ' + index;
        }
        S.update((d) => {
          const p = d.projects.find((p) => p.id === project.id)!;
          if (initial === -1) p.stacks[p.stacks.findIndex((s) => s.id === entry.id)] = entry;
          else p.stacks.push(entry);
          p.active = entry.id;
        });
        S.go(S.loc.view);
        S.notify(entry.name + ' is active');
      }}
      extra={
        initial === -1 && project.stacks.length > 1 ? (
          <Btn
            icon={Trash2}
            label="Remove stack"
            onClick={() =>
              ask(
                'Remove this stack?',
                'Memories remain on this device. Remount their names to see them again.',
                'Remove',
                () => {
                  S.update((d) => {
                    const p = d.projects.find((p) => p.id === project.id)!;
                    p.stacks = p.stacks.filter((s) => s.id !== active.id);
                    p.active = p.stacks[0].id;
                  });
                  S.go('explore');
                },
              )
            }
          />
        ) : null
      }
    >
      <div className="presets">
        {presets.map((p, i) => {
          const Icon = [Bot, Users, GitFork, Scan][i];
          return (
            <button
              type="button"
              aria-pressed={idx === i}
              key={p}
              onClick={() => {
                choose(i);
                setName(p);
                set(generate(i));
              }}
            >
              <span className="inline">
                <Icon size={16} />
                {p}
              </span>
              <small>{hints[i]}</small>
            </button>
          );
        })}
      </div>
      <Field title="Stack name">
        <input required value={name} maxLength={64} onChange={(e) => setName(e.target.value)} />
      </Field>
      <div className="mounts">
        {mounts.map((m, i) => {
          const Icon = levelIcon[m.level];
          return (
            <div className="mount-line" key={i}>
              <label className="inline">
                <input
                  type="checkbox"
                  checked={m.enabled}
                  onChange={(e) => patch(i, { enabled: e.target.checked })}
                />
                <Icon size={16} />
                {m.level}
              </label>
              <input
                list={'known-' + i}
                className="alias"
                aria-label={m.level + ' name'}
                disabled={!m.enabled || i < 2}
                maxLength={64}
                value={m.name}
                onChange={(e) => patch(i, { name: e.target.value })}
              />
              <datalist id={'known-' + i}>
                {known(m).map((v) => (
                  <option key={v} value={v} />
                ))}
              </datalist>
              <Select
                aria-label={m.level + ' access'}
                disabled={!m.enabled}
                options={[
                  ['R', 'R'],
                  ['RW', 'RW'],
                ]}
                value={m.access}
                onChange={(e) => patch(i, { access: e.target.value as Mount['access'] })}
              />
            </div>
          );
        })}
      </div>
      <p>
        R allows reads. RW also allows writes. Reusing a name remounts its memory. Global is shared across
        projects. Unmounting keeps the data.
      </p>
    </Form>
  );
}
export function ScopeStack() {
  return (
    <section className="stack-nav">
      <div className="rail-label">
        Scope stack
        <div className="spacer" />
        <Btn
          label="Edit scope stack"
          icon={SlidersHorizontal}
          disabled={!S.canEditMounts()}
          onClick={() => builder()}
          size={14}
        />
      </div>
      <button className="stack-switch" onClick={(e) => switchStack(S.pop?.owner || e.currentTarget)}>
        <Layers3 size={16} />
        <span className="cut">{S.stack().name}</span>
        <ChevronDown size={14} />
      </button>
      <div className="tree">
        {S.stack().mounts.map((m) => {
          const Icon = levelIcon[m.level],
            id = S.key(m);
          return (
            <button
              key={id}
              aria-pressed={S.loc.scope === id}
              title={
                'Filter by ' +
                m.level.toLowerCase() +
                ' · ' +
                m.name +
                ' · ' +
                (m.access === 'R' ? 'Read only' : 'Read and write')
              }
              onClick={() =>
                S.go(['review', 'history', 'explore'].includes(S.loc.view) ? S.loc.view : 'explore', {
                  scope: S.loc.scope === id ? '' : id,
                })
              }
            >
              <Icon size={15} />
              <span className="cut">{m.level === 'Global' ? 'Global' : m.name}</span>
              <Access m={m} />
            </button>
          );
        })}
      </div>
      <p className="access-key">
        R · Read only<span>RW · Read and write</span>
      </p>
    </section>
  );
}
export function syncInfo() {
  const liveMounts = S.liveMeta?.rawState.mounts ?? [];
  S.show(
    <Dialog title="Local storage">
      <div className="formbody">
        <div className="line">
          <HardDrive size={16} />
          {S.isLive() ? 'Local WitnessDB bridge' : 'This browser'}
          <div className="spacer" />
          <span>
            {S.liveError
              ? 'Disconnected'
              : S.banner
                ? 'Storage warning'
                : S.saving
                  ? 'Saving…'
                  : 'P2 · Local-first'}
          </span>
        </div>
        {S.isLive() ? (
          <>
            <p>
              Connected directly to local WitnessDB stores on this machine. Layout preferences stay on-device;
              memories, proofs and history come from the mounted databases.
            </p>
            {liveMounts.map((m) => (
              <div className="line" key={m.mountId}>
                <code>{m.label}</code>
                <small className="cut">{m.storeId}</small>
                <div className="spacer" />
                <code>
                  {m.branch} · {m.mode}
                </code>
              </div>
            ))}
          </>
        ) : (
          <p>
            Memories and source snapshots live in this browser profile. Clearing site data removes them. Export
            a copy to keep a backup.
          </p>
        )}
        <div className="line">
          Multi-machine sync
          <div className="spacer" />
          <small>P2 · Planned · HTTPS only</small>
        </div>
        <p>No remote service is connected. Generated harness files are separate from this local workspace.</p>
        <Btn kind="outline" icon={Download} onClick={S.backup}>
          Export all local memory
        </Btn>
      </div>
    </Dialog>,
  );
}
export function settings() {
  S.show(<Settings />);
}
function Settings() {
  S.useLive();
  return (
    <Dialog title="Settings">
      <div className="formbody">
        <p>Persistent memory for AI agents that knows when it's wrong.</p>
        <h5>Appearance</h5>
        <label className="line">
          Theme
          <div className="spacer" />
          <select
            aria-label="Theme"
            value={S.prefs.theme}
            onChange={(e) => S.preference({ theme: e.target.value })}
          >
            <option value="graphite">Graphite Dark</option>
            <option value="light">Light</option>
          </select>
        </label>
        {(
          [
            ['compact', 'Compact list'],
            ['reduced', 'Reduce motion'],
          ] as const
        ).map(([k, name]) => (
          <label className="line toggle-line" key={k}>
            {name}
            <input
              type="checkbox"
              checked={S.prefs[k]}
              onChange={(e) => S.preference({ [k]: e.target.checked })}
            />
          </label>
        ))}
        <h5>Keyboard shortcuts</h5>
        <div className="shortcuts">
          {[
            ['Command palette', '⌘ K'],
            ['Search memories', '/'],
            ['Select next or previous', 'J K'],
            ['Step through affected claims', '[ ]'],
            ['Add memory', 'N'],
            ['Edit selected memory', 'E'],
            ['Focus selected memory', 'F'],
            ['Promote selected memory', 'P'],
            ['Accept or reject proposal', 'A R'],
            ['Recheck memory', 'R'],
            ['Toggle sidebar', '⌘ \\'],
            ['Dismiss', 'Esc'],
          ].map(([name, key]) => (
            <div className="inline" key={name}>
              {name}
              <div className="spacer" />
              <kbd>{key}</kbd>
            </div>
          ))}
        </div>
        <Btn kind="outline" icon={HardDrive} onClick={syncInfo}>
          Local storage & export
        </Btn>
      </div>
    </Dialog>
  );
}
