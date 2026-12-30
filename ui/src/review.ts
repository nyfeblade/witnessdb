import { needs, type Mem, type Impact } from './model';
import { state } from './signals';

export type ReviewEvent = {
  root: Mem;
  members: Mem[];
  open: Mem[];
  focus: Mem;
  impact?: Impact;
  at: number;
  title: string;
  label: string;
};

function describe(root: Mem, impact?: Impact) {
  const s = state(root);
  const name = root.summary || root.text;
  if (impact)
    return {
      title: impact.title ? impact.title + ' changed' : root.summary ? name + ' changed' : name,
      label: impact.to !== undefined ? 'Source changed' : 'Claim changed',
    };
  if (s.lifecycle === 'Proposal') return { title: name, label: 'New proposal' };
  if (s.agreement === 'Disputed')
    return { title: name, label: root.difference?.type === 'contradiction' ? 'Contradiction' : 'Dispute' };
  if (s.freshness === 'Expired') return { title: name, label: 'Expired' };
  if (root.promotion) return { title: name, label: 'Promotion requested' };
  return { title: name, label: 'Needs review' };
}

// A filter matches members, while the inspector keeps the rest of the visible
// event for context. Never follow links outside the current perspective.
export function reviewEvents(visible: Mem[], matches?: Set<string>) {
  const ids = new Set(visible.map((m) => m.id));
  const clusters = new Map<string, Mem[]>();
  for (const m of visible) {
    const key = m.impact && ids.has(m.impact.root) ? m.impact.key : m.id;
    const members = clusters.get(key) || [];
    members.push(m);
    clusters.set(key, members);
  }
  const events: ReviewEvent[] = [];
  for (const [key, set] of clusters) {
    const impact = set.find((m) => m.impact?.key === key && m.id === m.impact.root)?.impact;
    const root = set.find((m) => m.id === impact?.root) || set[0];
    const members: Mem[] = [];
    const seen = new Set<string>();
    const visit = (m: Mem) => {
      if (seen.has(m.id)) return;
      seen.add(m.id);
      members.push(m);
      for (const child of set) if (child.parent === m.id) visit(child);
    };
    visit(root);
    set.forEach(visit);
    const open = members.filter(needs);
    const focus = matches ? open.find((m) => matches.has(m.id)) : open[0];
    if (!focus) continue;
    events.push({ root, members, open, focus, impact, at: impact?.at ?? root.at, ...describe(root, impact) });
  }
  return events;
}

export function dayGroup(at: number) {
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  if (at >= +today) return 'Today';
  today.setDate(today.getDate() - 1);
  return at >= +today ? 'Yesterday' : 'Earlier';
}
