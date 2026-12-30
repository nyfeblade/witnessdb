import { useMemo } from 'react';
import { receipt, showDecision } from './receipt';
import {
  ArrowUpRight,
  ReceiptText,
  ChevronDown,
  UsersRound,
  Info,
  ArrowRight,
  ChevronRight,
  EyeOff,
  Lock,
  Layers,
} from 'lucide-react';
import { AgentIcon } from './topics';
import { Box, Btn, Menu, Option } from './ui';
import * as S from './store';
import { displayId, type Mem } from './model';
import { levelIcon, ScopeStack } from './scopes';

function Avatar({ name }: { name: string }) {
  return name ? <AgentIcon name={name} /> : <UsersRound size={16} />;
}
function menu(el: HTMLElement) {
  const locked = S.lockedAgent();
  const options = locked ? S.availableAgents() : ['', ...S.availableAgents()];
  S.popup(
    el,
    <div className="agent-picker">
      <Menu title={locked ? 'View as (locked)' : 'View as'}>
        {options.map((name) => (
          <Option key={name} checked={S.loc.as === name} onClick={() => S.viewAs(name)}>
            <span className="inline">
              <Avatar name={name} />
              {name || 'All agents'}
            </span>
          </Option>
        ))}
        <hr />
        <ScopeStack />
        <hr />
        <Option icon={Info} onClick={accessDetails}>
          Access details
        </Option>
      </Menu>
    </div>,
  );
}
export function Perspective() {
  return (
    <button
      className="view-as"
      data-tip="Switch agent or manage memory access"
      aria-expanded={S.pop?.owner.classList.contains('view-as') ?? false}
      aria-label={'View as ' + (S.loc.as || 'All agents')}
      onClick={(e) => menu(e.currentTarget)}
    >
      <Avatar name={S.loc.as} />
      <span className="cut">{S.loc.as || 'All agents'}</span>
      <ChevronDown size={14} />
    </button>
  );
}

export function accessDetails() {
  const visible = S.active(),
    hidden = S.shadowed();
  const name = S.loc.as || 'All agents';
  S.show(
    <Box title={'Access · ' + name}>
      <div className="formbody access-details">
        <p>
          {S.loc.as
            ? name +
              ' can use memories from these locations. A more specific instruction overrides a shared one.'
            : 'You’re viewing all shared and private memories in this stack. Choose an agent to see its access.'}
        </p>
        <section>
          {S.baseStack().mounts.map((mt) => {
            const id = S.key(mt),
              effective = S.mount(id),
              Icon = levelIcon[mt.level];
            const count = visible.filter((m) => m.scope === id).length;
            const privateLayer = ['Agent', 'Session'].includes(mt.level);
            return (
              <button
                key={id}
                disabled={!effective}
                className="access-layer"
                onClick={() => S.go('explore', { scope: id })}
              >
                <Icon size={16} />
                <span>
                  <strong>
                    {mt.level} · {mt.name}
                  </strong>
                  <small>
                    {effective
                      ? (S.loc.as && !privateLayer ? 'Inherited · ' : '') +
                        (effective.access === 'R' ? 'Read only' : 'Read and write')
                      : 'Outside this agent’s scope'}
                  </small>
                </span>
                {effective ? (
                  <>
                    <code>{count}</code>
                    <ChevronRight size={14} />
                  </>
                ) : (
                  <>
                    <small>Excluded</small>
                    <EyeOff size={14} />
                  </>
                )}
              </button>
            );
          })}
        </section>
        {!!hidden.size && (
          <section>
            <h3>Overrides</h3>
            {Array.from(hidden, ([id, choice]) => {
              const m = S.readable().find((m) => m.id === id)!;
              return (
                <button
                  key={id}
                  className="override-link"
                  onClick={() => S.go('explore', { proof: choice.id })}
                >
                  <span>
                    <small>
                      {S.mount(m.scope)!.name} <ArrowRight size={12} />
                      {S.mount(choice.scope)!.name}
                    </small>
                    <span>{m.text}</span>
                    <strong>{choice.text}</strong>
                  </span>
                  <ChevronRight size={16} />
                </button>
              );
            })}
          </section>
        )}
        <p>
          {S.isLive()
            ? 'Permissions are enforced by the local WitnessDB bridge. Recall shows what fits in the agent’s context.'
            : 'This is a local preview. Recall shows what fits in the agent’s context.'}
        </p>
        <div className="inline">
          <Btn kind="outline" onClick={() => S.go('receipt')}>
            Inspect recall
          </Btn>
          <div className="spacer" />
          {S.loc.as && !S.lockedAgent() && <Btn onClick={() => S.viewAs('')}>View all agents</Btn>}
        </div>
      </div>
    </Box>,
  );
}

function DecisionLink({ m }: { m: Mem }) {
  const estimate = useMemo(() => receipt(1200), [S.db, S.loc.as, S.loc.project]);
  const e = estimate.entries.find((x) => x.id === m.id);
  if (!e) return null;
  const reason =
    e.decision === 'Included'
      ? '~' + e.tokens + ' tokens'
      : e.decision === 'Stale excluded'
        ? 'Stale · Excluded from recall'
        : 'Omitted · ' + e.why;
  return (
    <button
      className="recall-link"
      title={'Local estimate at 1,200 tokens · ' + e.why}
      onClick={() => showDecision(m)}
    >
      <ReceiptText size={14} />
      {reason}
      <ArrowUpRight size={13} />
    </button>
  );
}
export function AccessLine({ m }: { m: Mem }) {
  if (!S.loc.as) return null;
  const layer = S.mount(m.scope)!;
  const hidden = S.shadowed();
  const originals = S.readable().filter((x) => !x.trashed && hidden.get(x.id)?.id === m.id);
  const shared = !['Agent', 'Session'].includes(layer.level);
  const Icon = layer.access === 'R' ? Lock : Layers;
  return (
    <div className="access-line">
      <button onClick={accessDetails}>
        <Icon size={14} />
        {shared ? 'Inherited from ' : layer.level + ' · '}
        {layer.name} · {layer.access === 'R' ? 'Read only' : 'Read and write'}
        <ChevronRight size={12} />
      </button>
      <DecisionLink m={m} />
      {originals.map((x) => (
        <details key={x.id}>
          <summary>
            Overrides {S.mount(x.scope)!.name} · {displayId(x)}
          </summary>
          <p>{x.text}</p>
        </details>
      ))}
    </div>
  );
}
