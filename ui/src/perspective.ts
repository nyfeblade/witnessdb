import type { Mem, Stack, Mount } from './model';
import { state } from './signals';

export const ownerName = (s: string) => {
  const id = s.toLowerCase().replace(/[^a-z0-9]/g, '');
  return id === 'codex'
    ? 'Codex'
    : id === 'claude' || id === 'claudecode'
      ? 'Claude Code'
      : id === 'cursor'
        ? 'Cursor'
        : s;
};
const owner = (s: Stack) =>
  ownerName(s.mounts.find((m) => m.level === 'Agent')?.name || s.sessionOwner || 'Codex');
export function agents(s: Stack) {
  const names = new Set([owner(s), 'Codex', 'Claude Code', 'Cursor']);
  return [...names].filter((name) => perspective(s, name).mounts.length);
}
// A perspective may narrow a configured mount, never grant read or write access.
// Session-only stacks are already isolated and have no shared layers.
export function perspective(s: Stack, name: string): Stack {
  if (!name) return s;
  const mounts: Mount[] = [];
  for (const m of s.mounts) {
    if ((m.level === 'Agent' || m.level === 'Session') && name !== owner(s)) continue;
    const readOnly =
      (name === 'Claude Code' && m.level === 'Subproject') || (name === 'Cursor' && m.level === 'Project');
    mounts.push(readOnly ? { ...m, access: 'R' } : m);
  }
  return { ...s, mounts };
}

export function overrides(memories: Mem[], order: string[]) {
  const winners = new Map<string, Mem>();
  for (const m of memories) {
    const s = state(m);
    if (m.trashed || s.lifecycle === 'Proposal' || s.lifecycle === 'Refuted' || s.freshness === 'Expired')
      continue;
    const id = m.subject || m.id,
      prev = winners.get(id);
    if (!prev || order.indexOf(prev.scope) < order.indexOf(m.scope)) winners.set(id, m);
  }
  const result = new Map<string, Mem>();
  for (const m of memories) {
    const choice = winners.get(m.subject || m.id);
    if (choice && order.indexOf(choice.scope) > order.indexOf(m.scope)) result.set(m.id, choice);
  }
  return result;
}
