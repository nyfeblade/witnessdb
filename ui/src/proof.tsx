import { MoveMemory, canArrange } from './page-actions';
import { reviewEvents } from './review';
import { owner } from './pages';
import { FileInput } from 'lucide-react';

import { useState, useEffect, useRef, useMemo } from 'react';
import {
  ShieldCheck,
  Pin,
  ArrowUp,
  ArrowUpRight,
  ChevronDown,
  Link,
  Copy,
  Trash2,
  Undo2,
  Fingerprint,
} from 'lucide-react';
import { type Mem, type Source, displayId, event, uid, newID, needs } from './model';
import * as S from './store';
import { fetchLiveAudit, type LiveAuditResponse, type LiveStateResponse } from './live';
import { Form, Field, Box, Btn, Menu, Option, ask, value, Select } from './ui';
import { scopeOptions } from './evidence';
import { builder, mountLabel } from './scopes';

export function Edit({ m, close }: { m: Mem; close: () => void }) {
  const [text, set] = useState(m.text),
    [busy, setBusy] = useState(false),
    [err, setErr] = useState(''),
    ref = useRef<HTMLTextAreaElement>(null);

  async function save() {
    const trimmed = text.trim();
    if (!trimmed || busy) return;
    if (trimmed === m.text) {
      close();
      return;
    }
    setBusy(true);
    setErr('');
    try {
      const ok = await S.rewrite(m, trimmed);
      if (ok) close();
    } catch (ex) {
      // Preserve draft in textarea on network failure or concurrent modification (409)!
      setErr(ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    ref.current?.focus();
    ref.current?.select();
  }, []);

  return (
    <div className="editing" onClick={(e) => e.stopPropagation()}>
      <textarea
        ref={ref}
        value={text}
        aria-label="Edit memory text"
        onChange={(e) => set(e.target.value)}
        rows={3}
        onKeyDown={(e) => {
          e.stopPropagation();
          if (e.key === 'Escape') close();
          if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            void save();
          }
        }}
      />
      {err && (
        <p className="warning" role="alert">
          {err}
        </p>
      )}
      <div className="inline">
        <small className="edit-note">Saves as Declared. Previous wording stays in history.</small>
        <div className="spacer" />
        <Btn onClick={close} disabled={busy}>
          Cancel
        </Btn>
        <Btn kind="primary" disabled={busy || !text.trim()} onClick={() => void save()}>
          {busy ? 'Saving…' : 'Save edit'}
        </Btn>
      </div>
    </div>
  );
}

export function promote(m: Mem, copy = false) {
  if (m.status === 'proposal') {
    S.notify('Accept a proposal before sharing it');
    return;
  }
  const target = S.parent(m),
    mount = S.mount(m.scope)!;
  if (!copy && (!target || !S.writable(S.key(target)))) {
    builder();
    return;
  }
  if (!copy && m.promotion && S.key(target) !== m.promotion) {
    S.notify('The requested destination is unavailable in this stack.');
    return;
  }
  const src = S.src(m.source),
    opts = scopeOptions(true).filter(([id]) => id !== m.scope);
  if (!opts.length) {
    builder();
    return;
  }
  S.show(
    <Form
      title={copy ? 'Copy memory' : 'Promote to parent scope'}
      submit={copy ? 'Copy memory' : 'Promote memory'}
      onSave={async (f) => {
        const dest = copy ? value(f, 'dest') : S.key(target);
        if (!S.writable(dest)) return 'Choose a writable layer.';
        if (S.db.mem.some((n) => !n.trashed && n.scope === dest && n.text === m.text))
          return 'This memory already exists in that layer.';

        if (S.isLive()) {
          const res = await S.liveMutate<{ uid?: string; promotedId?: string; state?: LiveStateResponse }>(
            '/api/memory/promote',
            {
              fromMountId: m.mountId,
              id: m.rawId,
              toMountId: dest,
            },
          );
          S.go('explore', { proof: res.uid || '' });
          S.notify('Saved to ' + mountLabel(S.mount(dest)!));
          return;
        }

        const destId = newID(S.db),
          srcId = uid();
        const clone: Mem = {
          ...m,
          lane: 1,
          proofType: 'declared',
          evidence: 'Declared',
          lifecycle: 'Edited',
          difference: undefined,
          watch: undefined,
          subject: m.subject || m.id,
          impact: undefined,
          id: destId,
          scope: dest,
          source: srcId,
          parent: undefined,
          promotion: undefined,
          swarm: undefined,
          branch: 'main',
          pin: false,
          rev: 0,
          status: 'edited',
        };
        S.update((d) => {
          d.sources.push({
            id: srcId,
            scope: dest,
            path: src.path + ' · ' + destId,
            revs: [{ body: m.quote, at: Date.now() }],
          });
          if (m.promotion === dest) {
            const from = d.mem.find((x) => x.id === m.id)!;
            from.promotion = undefined;
            event(d, from, 'Promotion approved', 'Copied to ' + dest + ' · ' + destId);
          }
          d.mem.push(clone);
          const page = owner(S.pages(), m.id);
          if (page) S.attach(d, clone.id, page.id, page.sections.find((s) => s.ids.includes(m.id))?.id);
          event(d, clone, copy ? 'Copied' : 'Promoted', 'From ' + mountLabel(mount) + ' · ' + m.id);
        });
        S.go('explore', { proof: destId });
        S.notify('Saved to ' + mountLabel(S.mount(dest)!));
      }}
    >
      <blockquote>{m.text}</blockquote>
      {copy ? (
        <Field title="Destination">
          <Select options={opts} name="dest" />
        </Field>
      ) : (
        <div className="inline">
          <span>{mountLabel(mount)}</span>
          <ArrowUpRight size={16} />
          <strong>
            {target.level} · {target.name}
          </strong>
        </div>
      )}
      <p>
        Agents with access to the destination can see the wording, source path and quoted passage. A separate
        copy starts as Edited. The original stays in its scope.
      </p>
    </Form>,
  );
}

export function more(el: HTMLElement, m: Mem) {
  const rw = S.writable(m.scope),
    parent = S.parent(m);
  S.popup(
    el,
    <Menu title={displayId(m)}>
      <Option icon={Copy} onClick={() => S.copy(m.text)}>
        Copy memory text
      </Option>
      <Option icon={Link} onClick={() => S.copy(S.claimUrl(m))}>
        Copy local link
      </Option>
      {!m.trashed && (
        <>
          {rw && !needs(m) && (
            <Option icon={ShieldCheck} onClick={() => recheckMenu(m)}>
              Recheck memory…
            </Option>
          )}
          {rw && S.pages().some(canArrange) && (
            <Option icon={FileInput} onClick={() => S.show(<MoveMemory m={m} />)}>
              Move to topic…
            </Option>
          )}
          <Option
            icon={Pin}
            disabled={!rw}
            onClick={() => {
              if (S.isLive()) {
                void S.liveMutate('/api/memory/pin', { mountId: m.mountId, id: m.rawId }).catch((e) =>
                  S.notify(e instanceof Error ? e.message : 'Unable to update pin'),
                );
                return;
              }
              S.update((d) => {
                d.mem.find((x) => x.id === m.id)!.pin = !m.pin;
              });
            }}
          >
            {m.pin ? 'Unpin' : 'Pin memory'}
          </Option>
          {rw && parent?.access === 'RW' && !m.promotion && m.status === 'verified' && (
            <Option
              icon={ArrowUp}
              onClick={() => {
                if (S.isLive()) {
                  void S.liveMutate('/api/memory/promotion-request', {
                    mountId: m.mountId,
                    id: m.rawId,
                    targetMountId: S.key(parent),
                  })
                    .then(() => S.go('review', { proof: m.id }))
                    .catch((e) => S.notify(e instanceof Error ? e.message : 'Unable to request promotion'));
                  return;
                }
                S.change(m.id, 'Promotion requested', 'Requested ' + parent.name, {
                  promotion: S.key(parent),
                });
                S.go('review', { proof: m.id });
              }}
            >
              Request promotion
            </Option>
          )}
          <Option
            icon={ArrowUp}
            disabled={!parent || parent.access === 'R' || m.status === 'proposal'}
            onClick={() => promote(m)}
          >
            {parent ? 'Promote to ' + mountLabel(parent) : 'No parent scope'}
          </Option>
          <Option icon={Copy} disabled={m.status === 'proposal'} onClick={() => promote(m, true)}>
            Copy to scope…
          </Option>
        </>
      )}
      {rw && (
        <>
          <hr />
          <Option icon={m.trashed ? Undo2 : Trash2} onClick={() => trash(m)}>
            {m.trashed ? 'Restore' : 'Move to trash'}
          </Option>
        </>
      )}
    </Menu>,
  );
}

export function trash(m: Mem) {
  if (m.trashed) {
    if (S.isLive()) {
      void S.liveMutate<{ uid?: string; state?: LiveStateResponse }>('/api/memory/restore', {
        mountId: m.mountId,
        id: m.rawId,
      })
        .then((res) => {
          S.go('explore', { proof: res.uid || '' });
          S.notify('Memory restored');
        })
        .catch((e) => S.notify(e instanceof Error ? e.message : 'Unable to restore memory'));
      return;
    }
    const source = S.src(m.source);
    S.change(m.id, 'Restored', '', {
      trashed: false,
      status: m.status !== 'proposal' && m.rev !== source.revs.length - 1 ? 'needs_recheck' : m.status,
    });
    S.go('explore', { proof: m.id });
    return;
  }
  ask('Move memory to trash?', m.text + ' You can restore it from Trash.', 'Move to trash', async () => {
    if (S.isLive()) {
      await S.liveMutate('/api/memory/delete', {
        mountId: m.mountId,
        id: m.rawId,
        reason: 'moved to trash',
      });
      S.proof('');
      S.notify('Memory moved to trash');
      return;
    }
    S.change(m.id, 'Moved to trash', '', { trashed: true }, true);
    S.proof('');
    S.notify('Memory moved to trash');
  });
}

export function proposal(m: Mem, accept: boolean) {
  if (!S.writable(m.scope) || m.status !== 'proposal') return;
  S.show(
    <Form
      title={accept ? 'Accept proposal' : 'Reject proposal'}
      submit={accept ? 'Accept' : 'Reject'}
      onSave={async (f) => {
        const reason = value(f, 'reason');
        if (S.isLive()) {
          await S.liveMutate(accept ? '/api/memory/accept' : '/api/memory/reject', {
            mountId: m.mountId,
            id: m.rawId,
            reason,
          });
          S.proof('');
          S.notify(accept ? 'Proposal accepted' : 'Proposal moved to trash');
          return;
        }
        S.change(
          m.id,
          accept ? 'Accepted' : 'Rejected',
          reason,
          accept
            ? { status: m.rev === S.src(m.source).revs.length - 1 ? 'verified' : 'needs_recheck' }
            : { trashed: true },
        );
        S.proof('');
        S.notify(accept ? 'Proposal accepted' : 'Proposal moved to trash');
      }}
    >
      <blockquote>{m.text}</blockquote>
      <Field title="Review note">
        <textarea name="reason" rows={3} />
      </Field>
    </Form>,
  );
}

const verdicts = { still_backed: 'Still backed', refuted: 'Refuted', disputed: 'Disputed' };
export function recheckMenu(m: Mem) {
  S.show(
    <Box title="Recheck memory">
      <div className="formbody">
        <blockquote>{m.text}</blockquote>
        {(Object.keys(verdicts) as (keyof typeof verdicts)[]).map((v) => (
          <Btn key={v} kind="outline" onClick={() => recheck(m, v)}>
            {verdicts[v]}
          </Btn>
        ))}
      </div>
    </Box>,
  );
}

export function recheck(m: Mem, verdict: keyof typeof verdicts) {
  const src = S.src(m.source),
    last = src.revs.at(-1)!,
    backed = verdict === 'still_backed',
    parent = m.parent && S.memory(m.parent),
    needsQuote = backed && !src.virtual && !(S.isLive() && m.declaredAt && !m.quote);
  const exact = last.body.includes(m.quote)
    ? m.quote
    : last.body.split('\n').find((t) => t.trim() && !t.startsWith('#')) || '';
  S.show(
    <Form
      title={'Recheck · ' + verdicts[verdict]}
      submit={'Mark ' + verdicts[verdict].toLowerCase()}
      onSave={async (f) => {
        const reason = value(f, 'reason'),
          quote = value(f, 'quote');
        if (!reason) return 'Add a reason for this verdict.';
        if (needsQuote && (!quote || !last.body.includes(quote)))
          return 'Use an exact quote from the latest source.';
        if (backed && !m.declaredAt && parent && (parent.status !== 'verified' || parent.trashed))
          return 'Verify the upstream memory first.';

        if (S.isLive()) {
          const impactKey = m.impact?.key;
          const res = await S.liveMutate<{ result?: { uid?: string }; state?: LiveStateResponse }>(
            '/api/memory/resolve-recheck',
            {
              mountId: m.mountId,
              id: m.rawId,
              verdict,
              reason,
              quote: quote || undefined,
            },
          );
          const nextUid = res.result?.uid || m.id;
          if (S.loc.view === 'review' && impactKey && !needs(S.memory(nextUid) ?? m)) {
            const cluster = reviewEvents(S.active()).find((group) => group.impact?.key === impactKey);
            if (cluster) {
              const i = cluster.members.findIndex((x) => x.id === nextUid);
              const next = cluster.members.slice(i + 1).find(needs) ?? cluster.open[0];
              S.proof(next.id, true);
            } else S.proof('', true);
          } else if (nextUid !== m.id) {
            S.proof(nextUid, true);
          }
          S.notify('Recheck recorded · ' + verdicts[verdict]);
          return;
        }

        S.change(
          m.id,
          verdicts[verdict],
          reason,
          backed ? { status: 'verified', quote, rev: src.revs.length - 1 } : { status: verdict },
          !backed,
        );
        if (S.loc.view === 'review' && m.impact && !needs(S.memory(m.id) ?? m)) {
          const cluster = reviewEvents(S.active()).find((group) => group.impact?.key === m.impact?.key);
          if (cluster) {
            const i = cluster.members.findIndex((x) => x.id === m.id);
            const next = cluster.members.slice(i + 1).find(needs) ?? cluster.open[0];
            S.proof(next.id, true);
          } else S.proof('', true);
        }
        S.notify('Recheck recorded · ' + verdicts[verdict]);
      }}
    >
      <blockquote>{m.text}</blockquote>
      {!src.virtual && (
        <div>
          <small>
            {src.path} · v{src.revs.length}
          </small>
          <pre className="paper scroll quote-select">{last.body}</pre>
        </div>
      )}
      {needsQuote && (
        <Field title="Supporting quote">
          <textarea name="quote" defaultValue={exact} required rows={3} />
        </Field>
      )}
      <Field title="Reason">
        <textarea rows={3} name="reason" required placeholder="What changed or still supports this memory?" />
      </Field>
    </Form>,
  );
}

// Per-session cache of verified live engine certificates keyed by mount + entity + attribute + revision
const liveAuditCache = new Map<string, LiveAuditResponse>();

function useCertificate(m: Mem, s: Source) {
  const isLive = S.isLive();
  const events = S.db.events;
  const [digest, set] = useState<{ certificate: string; value: string }>();
  const [liveAudit, setLiveAudit] = useState<{
    key: string;
    loading: boolean;
    data?: LiveAuditResponse;
    error?: string;
  }>({ key: '', loading: false });

  const mountHead = m.mountId ? S.liveMeta?.mountsById.get(m.mountId)?.headCommit ?? '' : '';
  const liveKey = isLive
    ? `${S.loc.as}|${m.mountId ?? ''}|${m.entity ?? ''}|${m.attribute ?? ''}|${mountHead}`
    : '';

  useEffect(() => {
    if (!isLive || !m.mountId || !m.entity || !m.attribute) return;
    const cached = liveAuditCache.get(liveKey);
    if (cached) {
      setLiveAudit({ key: liveKey, loading: false, data: cached });
      return;
    }
    const ctrl = new AbortController();
    setLiveAudit({ key: liveKey, loading: true });
    fetchLiveAudit(
      { mountId: m.mountId, entity: m.entity, attribute: m.attribute },
      S.loc.as,
      ctrl.signal,
    )
      .then((data) => {
        if (ctrl.signal.aborted) return;
        liveAuditCache.set(liveKey, data);
        setLiveAudit({ key: liveKey, loading: false, data });
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return;
        setLiveAudit({
          key: liveKey,
          loading: false,
          error: err instanceof Error ? err.message : 'Audit unavailable',
        });
      });
    return () => ctrl.abort();
  }, [isLive, liveKey, m.mountId, m.entity, m.attribute]);

  const demoCertificate = useMemo(
    () =>
      isLive
        ? ''
        : JSON.stringify(
            {
              action: 'AUDIT BELIEF',
              memory: m,
              path: s.path,
              revisions: s.revs,
              history: events.filter((e) => e.mem.id === m.id),
            },
            null,
            2,
          ),
    [isLive, m, s, events],
  );

  useEffect(() => {
    if (isLive) return;
    let active = true;
    crypto.subtle
      ?.digest('SHA-256', new TextEncoder().encode(demoCertificate))
      .then((buf) => {
        if (active)
          set({
            certificate: demoCertificate,
            value: [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, '0')).join(''),
          });
      })
      .catch(() => {
        if (active) set(undefined);
      });
    return () => {
      active = false;
    };
  }, [isLive, demoCertificate]);

  if (isLive) {
    const cur = liveAudit.key === liveKey ? liveAudit : { key: liveKey, loading: true };
    const verified = cur.data?.seal_verified === true;
    const seal = verified ? cur.data?.certificate?.certificate_hash || cur.data?.certificate_hash || '' : '';
    const certificate = cur.data?.certificate
      ? JSON.stringify(cur.data.certificate, null, 2)
      : cur.data
        ? JSON.stringify(cur.data, null, 2)
        : '';
    return {
      certificate,
      seal,
      verified,
      loading: cur.loading,
      error: cur.error || (!cur.loading && cur.data && !verified ? cur.data.seal_error || 'Certificate seal verification failed.' : ''),
      isEngine: true,
    };
  }

  return {
    certificate: demoCertificate,
    seal: digest?.certificate === demoCertificate ? digest.value : '',
    verified: Boolean(digest?.certificate === demoCertificate && digest.value),
    loading: false,
    error: '',
    isEngine: false,
  };
}

// Each column of the visual fingerprint represents one byte, most significant bit first.
function ProofMark({ seal }: { seal: string }) {
  const ink = useMemo(() => {
    let d = '';
    for (let x = 0; x < 32; x++) {
      const byte = Number.parseInt(seal.slice(x * 2, x * 2 + 2), 16);
      for (let y = 0; y < 8; y++) if (byte & (128 >> y)) d += 'M' + x * 3 + ' ' + y * 3 + 'h2v2h-2z';
    }
    return d;
  }, [seal]);
  return (
    <svg className="proof-mark" viewBox="0 0 96 24" width="64" height="16" aria-hidden="true">
      <path d={ink} fill="currentColor" />
    </svg>
  );
}

export function ProofLink({ m, onOpen }: { m: Mem; onOpen: () => void }) {
  const { seal, isEngine, error } = useCertificate(m, S.src(m.source));
  return (
    <Btn
      className="proof-link"
      label={isEngine ? 'Inspect engine proof' : 'Inspect local proof'}
      title={error || (isEngine ? 'Open verified WitnessDB SHA-256 certificate' : 'Open this memory’s SHA-256 proof')}
      onClick={onOpen}
    >
      {seal ? (
        <>
          <ProofMark seal={seal} />
          <code>{seal.slice(0, 8)}</code>
        </>
      ) : (
        <Fingerprint size={16} />
      )}
      <ArrowUpRight size={13} />
    </Btn>
  );
}

export function Seal({ m, s, expanded = false }: { m: Mem; s: Source; expanded?: boolean }) {
  const { certificate, seal, verified, loading, error, isEngine } = useCertificate(m, s);
  return (
    <details className="seal" open={expanded}>
      <summary className="inline">
        <Fingerprint size={16} />
        {isEngine ? (verified ? 'Engine proof' : loading ? 'Verifying proof…' : 'Unverified proof') : 'Local proof'}{' '}
        <div className="spacer" />
        {seal && <ProofMark seal={seal} />}
        <code>SHA-256</code>
        <ChevronDown size={14} />
      </summary>
      {error ? (
        <p className="warning" role="alert">
          {error}
        </p>
      ) : (
        <code>{seal || (loading ? 'Verifying engine certificate…' : 'Digest unavailable')}</code>
      )}
      <div className="inline">
        <Btn icon={Copy} disabled={!seal} onClick={() => S.copy(seal)}>
          Copy hash
        </Btn>
        <Btn
          disabled={!certificate}
          onClick={() => S.download(displayId(m) + '.proof.json', certificate, 'application/json')}
        >
          Export proof
        </Btn>
      </div>
    </details>
  );
}
