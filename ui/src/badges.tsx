import {
  CheckCircle2,
  Clock3,
  Handshake,
  Archive,
  AlertCircle,
  GitFork,
  History,
  Monitor,
} from 'lucide-react';
import { state, axes, axisNames, type Difference } from './signals';
import type { Mem } from './model';

export function Badges({ m, full = false }: { m: Mem; full?: boolean }) {
  return (
    <div className={'axes' + (full ? ' expanded' : '')} aria-label="Memory state">
      {axes(m).map((v, i) => {
        const Icon = [CheckCircle2, Clock3, Handshake, Archive][i];
        return (
          <span
            className={'axis ' + v.toLowerCase()}
            key={i}
            title={axisNames[i] + ' · ' + v}
            aria-label={axisNames[i] + ' · ' + v}
          >
            {full ? <small>{axisNames[i]}</small> : null}
            <span>
              <Icon size={12} />
              {v}
            </span>
          </span>
        );
      })}
    </div>
  );
}
const differenceIcons = {
  contradiction: AlertCircle,
  branch_diff: GitFork,
  historical_diff: History,
  env_diff: Monitor,
};
export const differenceNames = {
  contradiction: 'Contradiction',
  branch_diff: 'Branch difference',
  historical_diff: 'Version change',
  env_diff: 'Environment difference',
};
export function DifferenceTag({ type }: { type: Difference }) {
  const Icon = differenceIcons[type];
  return (
    <span className={'difference ' + type} title={type}>
      <Icon size={12} />
      {differenceNames[type]}
    </span>
  );
}
export function Comparison({ m }: { m: Mem }) {
  const d = m.difference;
  if (!d) return null;
  return (
    <section className="block comparison">
      <div className="inline">
        <h3>{d.type === 'contradiction' ? 'Conflicting claims' : 'Context difference'}</h3>
        <div className="spacer" />
        <DifferenceTag type={d.type} />
      </div>
      <div className="comparison-text">
        <span>{d.left}</span>
        <span>{d.right}</span>
      </div>
      <small>
        {d.type === 'contradiction'
          ? state(m).agreement === 'Disputed'
            ? 'Both claims apply in the same context. Review required.'
            : 'The competing claims were reviewed. See History.'
          : d.type === 'branch_diff'
            ? 'Each branch has its own value.'
            : d.type === 'env_diff'
              ? 'The environments use different settings.'
              : 'These claims apply at different times.'}
      </small>
    </section>
  );
}
export const filterGroups: [string, [string, string][]][] = [
  [
    'Evidence',
    [
      ['verified', 'Verified'],
      ['inferred', 'Inferred'],
      ['declared', 'Declared'],
    ],
  ],
  [
    'Freshness',
    [
      ['current', 'Current'],
      ['stale', 'Stale'],
      ['expired', 'Expired'],
    ],
  ],
  [
    'Agreement',
    [
      ['disputed', 'Disputed'],
      ['resolved', 'Resolved'],
    ],
  ],
  [
    'Lifecycle',
    [
      ['active', 'Active'],
      ['edited', 'Edited'],
      ['proposal', 'Proposal'],
      ['refuted', 'Refuted'],
      ['archived', 'Archived'],
    ],
  ],
  ['Differences', Object.entries(differenceNames)],
  [
    'Review',
    [
      ['needs_recheck', 'Needs recheck'],
      ['premise_tainted', 'Premise changed'],
    ],
  ],
];
