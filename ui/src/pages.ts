import type { Mem, Project } from './model';

export type Section = { id: string; title: string; scope?: string; ids: string[] };
export type Topic = {
  id: string;
  title: string;
  scope?: string;
  sections: Section[];
};

// A page orders references only. Text, provenance and access belong to the original memory.
function topic(id: string, title: string, ...sections: [string, number[]][]): Topic {
  return {
    id,
    title,
    sections: sections.map(([title, ids], index) => ({
      id: id + '-' + index,
      title,
      ids: ids.map((n) => 'A-' + String(n).padStart(4, '0')),
    })),
  };
}

export function defaultPages(project: string) {
  const writing = topic('writing', 'Writing style', ['Release notes', [11]], ['Interface copy', [15]]);
  if (project === 'artery')
    return [
      topic(
        'billing',
        'Billing & refunds',
        ['Refund policy', [1]],
        ['Customer X', [2, 18]],
        ['Payment processing', [3, 7, 13]],
      ),
      topic('development', 'Development', ['Workspace', [4, 14]], ['Testing & review', [12, 5, 8]]),
      topic(
        'infrastructure',
        'Infrastructure',
        ['Authentication', [6]],
        ['API & storage', [9, 10, 17]],
        ['Deployments', [16]],
      ),
      writing,
    ];
  if (project === 'openweld')
    return [
      topic(
        'releases',
        'Build & release',
        ['Continuous integration', [19, 21]],
        ['Artifacts', [20]],
        ['Code review', [8]],
      ),
      topic('workspace', 'Workspace', ['Access', [22]], ['Calibration', [23]]),
      writing,
    ];
  return [topic('preferences', 'Preferences', ['Code review', [8]], ['Writing style', [11, 15]])];
}

export function visiblePages(p: Project, mounted: string[], active: Mem[]) {
  const unplaced = new Set(active.map((m) => m.id));
  const pages: Topic[] = [];
  for (const page of p.pages ?? defaultPages(p.id)) {
    if (page.scope && !mounted.includes(page.scope)) continue;
    const sections = page.sections
      .filter((s) => !s.scope || mounted.includes(s.scope))
      .map((s) => ({ ...s, ids: s.ids.filter((id) => unplaced.delete(id)) }))
      .filter((s) => page.scope || s.scope || s.ids.length);
    if (page.scope || sections.length) pages.push({ ...page, sections });
  }
  if (unplaced.size)
    pages.push({ id: 'notes', title: 'Notes', sections: [{ id: 'notes', title: '', ids: [...unplaced] }] });
  return pages;
}

export const owner = (pages: Topic[], id: string) =>
  pages.find((p) => p.sections.some((s) => s.ids.includes(id)));

export function place(p: Project, id: string, page: string, section?: string) {
  const pages = (p.pages ??= defaultPages(p.id));
  const target = pages.find((t) => t.id === page);
  if (!target && page !== 'notes') return;
  const dest = target?.sections.find((s) => s.id === section) ?? target?.sections.at(-1);
  if (dest?.ids.includes(id)) return;
  for (const t of pages)
    for (const s of t.sections) if (s.ids.includes(id)) s.ids = s.ids.filter((i) => i !== id);
  dest?.ids.push(id);
}
