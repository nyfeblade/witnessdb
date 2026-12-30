import type { Mem } from './model';
export type ProofType = 'direct' | 'derived' | 'structural' | 'empirical' | 'declared';
export type Difference = 'contradiction' | 'branch_diff' | 'historical_diff' | 'env_diff';
export type Signals = {
  proofType: ProofType;
  evidence: 'Verified' | 'Inferred' | 'Declared';
  freshness: 'Current' | 'Stale' | 'Expired';
  agreement: 'Resolved' | 'Disputed';
  lifecycle: 'Active' | 'Edited' | 'Proposal' | 'Refuted' | 'Archived';
  difference?: { type: Difference; left: string; right: string };
  watch?: string;
};
export function state(m: Mem): Signals {
  const proofType = m.proofType ?? (m.parent ? 'derived' : m.agent === 'You' ? 'declared' : 'direct');
  const evidence =
    m.evidence ??
    (proofType === 'declared'
      ? 'Declared'
      : proofType === 'derived' || m.status === 'proposal'
        ? 'Inferred'
        : 'Verified');
  const freshness =
    m.freshness ?? (['needs_recheck', 'premise_tainted'].includes(m.status) ? 'Stale' : 'Current');
  const lifecycle = m.trashed
    ? 'Archived'
    : (m.lifecycle ??
      (m.status === 'proposal'
        ? 'Proposal'
        : m.status === 'refuted'
          ? 'Refuted'
          : m.status === 'edited'
            ? 'Edited'
            : 'Active'));
  const agreement = m.agreement ?? (m.status === 'disputed' ? 'Disputed' : 'Resolved');
  return { proofType, evidence, freshness, agreement, lifecycle, difference: m.difference, watch: m.watch };
}
export const axisNames = ['Evidence', 'Freshness', 'Agreement', 'Lifecycle'];
export function axes(m: Mem) {
  const s = state(m);
  return [s.evidence, s.freshness, s.agreement, s.lifecycle];
}
export function matches(m: Mem, key: string) {
  return (
    (['needs_recheck', 'premise_tainted'].includes(key) && m.status === key) ||
    axes(m).some((v) => v.toLowerCase() === key) ||
    m.difference?.type === key ||
    m.proofType === key
  );
}
export function seedSignals(m: Mem) {
  switch (m.id) {
    case 'A-0001':
      m.difference = {
        type: 'historical_diff',
        left: 'v1 · All customers',
        right: 'v2 · Enterprise customers',
      };
      break;
    case 'A-0003':
      m.difference = {
        type: 'branch_diff',
        left: 'main · Stripe API v3',
        right: 'feature/auth · Stripe API v4',
      };
      break;
    case 'A-0017':
      m.historical = true;
      break;
    case 'A-0004':
      m.pin = true;
      break;
    case 'A-0005':
    case 'A-0008':
    case 'A-0011':
    case 'A-0015':
    case 'A-0016':
      m.proofType = 'declared';
      break;
    case 'A-0006':
      m.difference = {
        type: 'contradiction',
        left: 'main · auth/session.ts · 24h',
        right: 'main · auth/guide.md · 12h',
      };
      break;
    case 'A-0009':
      m.proofType = 'empirical';
      m.difference = { type: 'env_diff', left: 'Staging · port 8080', right: 'Production · port 443' };
      break;
    case 'A-0012':
      m.proofType = 'structural';
      m.watch = 'vitest.config.ts';
      break;
    case 'A-0013':
      m.proofType = 'structural';
      m.watch = 'services/billing/**/logging.*';
      break;
  }
  if (['A-0008', 'A-0011', 'A-0015'].includes(m.id)) m.pin = true;
  if (m.id === 'A-0016') m.freshness = 'Expired';
  Object.assign(m, state(m));
}
