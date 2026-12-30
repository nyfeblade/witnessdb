import { useState } from 'react';
import {
  FileText,
  CreditCard,
  Code2,
  Server,
  PenLine,
  Blocks,
  Package,
  SlidersHorizontal,
  type LucideIcon,
} from 'lucide-react';
import * as S from './store';
import { owner, type Topic } from './pages';
import { type Mem, slug, uid } from './model';
import { Form, Field, Select, nameDialog, value } from './ui';

const icons: Record<string, LucideIcon> = {
  billing: CreditCard,
  development: Code2,
  infrastructure: Server,
  writing: PenLine,
  releases: Package,
  workspace: Blocks,
  preferences: SlidersHorizontal,
};
export const pageIcon = (p: Topic) => (Object.hasOwn(icons, p.id) ? icons[p.id] : FileText);
export const pageScope = () =>
  S.stack().mounts.find((m) => m.access === 'RW' && m.level === 'Project') ??
  S.stack().mounts.find((m) => m.access === 'RW');
export const canArrange = (p: Topic) =>
  p.id !== 'notes' &&
  (p.scope
    ? S.writable(p.scope)
    : !!pageScope() &&
      p.sections.some(
        (s) => s.ids.some((id) => S.writable(S.memory(id)!.scope)) || (s.scope && S.writable(s.scope)),
      ));
export function namePage(p?: Topic) {
  const mount = pageScope();
  if (!mount || (p && !canArrange(p))) {
    S.notify('Choose a writable scope');
    return;
  }
  nameDialog(
    p ? 'Rename topic' : 'New topic',
    'Topic name',
    async (title) => {
      if (
        S.pages().some((t) => t.id !== p?.id && t.title.toLowerCase() === title.toLowerCase()) ||
        title.toLowerCase() === 'notes'
      )
        return 'Choose another topic name.';
      const id = p?.id ?? (S.isLive() ? slug(title) || uid() : uid());
      if (S.isLive()) {
        await S.liveMutate('/api/topics', {
          action: 'upsert',
          mountId: p?.scope ?? S.key(mount),
          id,
          title,
          sections: p
            ? p.sections.map((s) => ({ id: s.id, title: s.title }))
            : [{ id: `${id}-0`, title: '' }],
        });
        if (!p) S.go('explore', { page: id });
        return;
      }
      S.arrange((pages) => {
        if (p) pages.find((t) => t.id === id)!.title = title;
        else pages.push({ id, title, scope: S.key(mount), sections: [{ id: uid(), title: '', ids: [] }] });
      });
      if (!p) S.go('explore', { page: id });
    },
    p?.title ?? '',
    p ? 'Save' : 'Create topic',
  );
}

export function nameSection(p: Topic, id?: string) {
  const mount = pageScope();
  if (!mount || !canArrange(p)) return;
  const section = p.sections.find((s) => s.id === id);
  nameDialog(
    section ? 'Rename group' : 'New group',
    'Group name',
    async (title) => {
      if (S.isLive()) {
        const nextSections = section
          ? p.sections.map((s) => ({ id: s.id, title: s.id === id ? title : s.title }))
          : p.sections.length === 1 && !p.sections[0].title && !p.sections[0].ids.length
            ? [{ id: p.sections[0].id, title }]
            : [...p.sections.map((s) => ({ id: s.id, title: s.title })), { id: uid(), title }];
        await S.liveMutate('/api/topics', {
          action: 'upsert',
          mountId: p.scope ?? S.key(mount),
          id: p.id,
          title: p.title,
          sections: nextSections,
        });
        return;
      }
      S.arrange((pages) => {
        const page = pages.find((t) => t.id === p.id)!;
        if (section) page.sections.find((s) => s.id === id)!.title = title;
        else if (page.sections.length === 1 && !page.sections[0].title && !page.sections[0].ids.length)
          page.sections[0].title = title;
        else page.sections.push({ id: uid(), title, scope: p.scope ?? S.key(mount), ids: [] });
      });
    },
    section?.title || '',
    section ? 'Save' : 'Add group',
  );
}

export function MoveMemory({ m }: { m: Mem }) {
  const pages = S.pages().filter((t) => canArrange(t)),
    from = owner(pages, m.id);
  const [page, select] = useState(from?.id ?? pages[0].id);
  const target = pages.find((p) => p.id === page)!;
  return (
    <Form
      title="Move to topic"
      submit="Move memory"
      onSave={async (f) => {
        if (!S.writable(m.scope)) return 'Read-only scope.';
        if (S.isLive()) {
          await S.liveMutate('/api/memory/topic', {
            mountId: m.mountId,
            id: m.rawId,
            topic: page,
            section: value(f, 'section'),
          });
          S.go('explore', { proof: m.id, page });
          return;
        }
        S.update((d) => S.attach(d, m.id, page, value(f, 'section')));
        S.go('explore', { proof: m.id, page });
      }}
    >
      <blockquote>{m.text}</blockquote>
      <Field title="Topic">
        <Select
          options={pages.map((p) => [p.id, p.title])}
          value={page}
          onChange={(e) => select(e.target.value)}
        />
      </Field>
      <Field title="Group">
        <Select
          key={page}
          name="section"
          options={target.sections.map((s) => [s.id, s.title || 'Introduction'])}
          defaultValue={target.sections.find((s) => s.ids.includes(m.id))?.id}
        />
      </Field>
      <p>Scope, proof and history stay with this memory.</p>
    </Form>
  );
}
