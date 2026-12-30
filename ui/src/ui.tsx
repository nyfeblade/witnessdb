import React, { useRef, useState, useLayoutEffect, type ReactNode } from 'react';
import { Check, ChevronDown, X, Inbox, type LucideIcon } from 'lucide-react';
import * as S from './store';
import { labels, type Status } from './model';
type Props = React.ButtonHTMLAttributes<HTMLButtonElement> & {
  icon?: LucideIcon;
  label?: string;
  kind?: string;
  size?: number;
};
export function Btn({
  icon: Icon,
  label,
  kind = '',
  className = '',
  size = 16,
  children,
  title,
  ...rest
}: Props) {
  return (
    <button
      type="button"
      className={`btn ${!children ? 'square' : ''} ${kind} ${className}`}
      aria-label={label}
      data-tip={
        title ||
        (label === 'Toggle sidebar'
          ? 'Toggle sidebar (⌘ \\)'
          : label === 'Edit claim'
            ? 'Edit memory (E)'
            : label)
      }
      {...rest}
    >
      {Icon && <Icon size={size} />}
      {children}
    </button>
  );
}
export function Badge({ s, bright = false }: { s: Status; bright?: boolean }) {
  return (
    <span className={`status ${s} ${bright ? 'bright' : ''}`} title={s}>
      <i />
      {labels[s]}
    </span>
  );
}
export function Empty({
  icon: Icon = Inbox,
  title,
  note,
  children,
}: {
  icon?: LucideIcon;
  title: string;
  note?: string;
  children?: ReactNode;
}) {
  return (
    <div className="empty">
      <Icon size={28} />
      <strong>{title}</strong>
      {note && <p>{note}</p>}
      {children}
    </div>
  );
}
export function Header({ title, children, meta }: { title: string; children?: ReactNode; meta?: ReactNode }) {
  return (
    <div className="heading">
      <h1>{title}</h1>
      {meta}
      <div className="spacer" />
      {children}
    </div>
  );
}
export function Tabs({
  list,
  id,
  onChange,
}: {
  list: [string, string, number?][];
  id: string;
  onChange: (s: string) => void;
}) {
  return (
    <div className="tabs">
      {list.map(([key, name, count]) => (
        <button key={key} aria-pressed={id === key} onClick={() => onChange(key)}>
          {name}
          {count != null && <code>{count}</code>}
        </button>
      ))}
    </div>
  );
}
export function Field({ title, children, hint }: { title: string; children: ReactNode; hint?: string }) {
  return (
    <label className="field">
      <span>{title}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}
export const value = (form: FormData, name: string) => String(form.get(name) ?? '').trim();
export function Form({
  title,
  children,
  submit = 'Save',
  onSave,
  wide = false,
  disabled = false,
  extra,
}: {
  title: string;
  children: ReactNode;
  submit?: string;
  onSave: (form: FormData) => void | string | Promise<void | string>;
  wide?: boolean;
  disabled?: boolean;
  extra?: ReactNode;
}) {
  const [err, setErr] = useState(''),
    [busy, setBusy] = useState(false);
  return (
    <Box title={title} wide={wide}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (busy || disabled) return;
          setBusy(true);
          const before = S.modal;
          try {
            const problem = await onSave(new FormData(e.currentTarget));
            if (problem) setErr(problem);
            else if (S.modal === before) S.hide();
          } catch (ex) {
            setErr((ex as Error).message);
          } finally {
            setBusy(false);
          }
        }}
      >
        <div className="formbody">
          {children}
          {err && (
            <p className="warning" role="alert">
              {err}
            </p>
          )}
        </div>
        <footer>
          {extra}
          <div className="spacer" />
          <Btn onClick={S.hide}>Cancel</Btn>
          <Btn type="submit" kind="primary" disabled={busy || disabled}>
            {busy ? 'Saving…' : submit}
          </Btn>
        </footer>
      </form>
    </Box>
  );
}
export function Box({ title, wide, children }: { title: string; wide?: boolean; children: ReactNode }) {
  return (
    <div className={'box' + (wide ? ' wide' : '')}>
      <div className="box-title">
        <h3 id="dialogtitle">{title}</h3>
        <Btn icon={X} label="Close dialog" onClick={S.hide} />
      </div>
      {children}
    </div>
  );
}
export function ask(
  title: string,
  note: string,
  submit: string,
  done: () => void | string | Promise<void | string>,
) {
  S.show(
    <Form
      title={title}
      submit={submit}
      onSave={() => done()}
    >
      <p>{note}</p>
    </Form>,
  );
}
export function nameDialog(
  title: string,
  prompt: string,
  save: (s: string) => void | string | Promise<void | string>,
  initial = '',
  submit = 'Create',
) {
  S.show(
    <Form
      title={title}
      submit={submit}
      onSave={(f) => {
        const s = value(f, 'name');
        if (!s) return 'Enter a name.';
        return save(s);
      }}
    >
      <Field title={prompt}>
        <input name="name" required autoFocus defaultValue={initial} maxLength={100} />
      </Field>
    </Form>,
  );
}
export function Option({
  icon: Icon,
  children,
  onClick,
  checked = false,
  hint,
  disabled,
}: {
  icon?: LucideIcon;
  children: ReactNode;
  onClick: () => void;
  checked?: boolean;
  hint?: string;
  disabled?: boolean;
}) {
  return (
    <button
      className="option"
      disabled={disabled}
      onClick={() => {
        S.dismiss();
        onClick();
      }}
    >
      {Icon && <Icon size={15} />}
      <span className="cut">{children}</span>
      {checked ? <Check size={14} /> : hint && <code>{hint}</code>}
    </button>
  );
}
export function Menu({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <>
      {title && <h5>{title}</h5>}
      {children}
    </>
  );
}
function Popover() {
  const ref = useRef<HTMLDivElement>(null),
    pop = S.pop!;
  useLayoutEffect(() => {
    const el = ref.current!,
      r = pop.box;
    el.style.left = Math.max(8, Math.min(innerWidth - el.offsetWidth - 8, r.left)) + 'px';
    el.style.top =
      Math.max(
        8,
        r.bottom + el.offsetHeight + 12 < innerHeight ? r.bottom + 4 : r.top - el.offsetHeight - 4,
      ) + 'px';
    el.querySelector<HTMLElement>('input,button:not(:disabled)')?.focus({ preventScroll: true });
    const outside = (e: Event) => {
      if (!el.contains(e.target as Node) && !pop.owner.contains(e.target as Node)) S.dismiss();
    };
    document.addEventListener('pointerdown', outside, true);
    window.addEventListener('resize', S.dismiss);
    return () => {
      document.removeEventListener('pointerdown', outside, true);
      window.removeEventListener('resize', S.dismiss);
    };
  }, [pop]);
  return (
    <div
      className="popover"
      ref={ref}
      onKeyDown={(e) => {
        if (e.key === 'Escape') {
          e.stopPropagation();
          S.dismiss();
          return;
        }
        if (!['ArrowDown', 'ArrowUp'].includes(e.key)) return;
        e.preventDefault();
        const items = Array.from(e.currentTarget.querySelectorAll<HTMLElement>('button:not(:disabled)'));
        items[
          (items.indexOf(document.activeElement as HTMLElement) +
            items.length +
            (e.key === 'ArrowDown' ? 1 : -1)) %
            items.length
        ]?.focus();
      }}
    >
      {pop.content}
    </div>
  );
}
function Overlay() {
  const ref = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const el = ref.current!;
    el.showModal();
    el.querySelector<HTMLElement>('[autofocus],input:not([type=hidden]),textarea')?.focus();
    return () => el.close();
  }, [S.modal]);
  return (
    <dialog
      ref={ref}
      aria-labelledby="dialogtitle"
      onClick={(e) => {
        if (e.target === e.currentTarget) S.hide();
      }}
      onCancel={(e) => {
        e.preventDefault();
        S.hide();
      }}
    >
      {S.modal}
    </dialog>
  );
}
function ShortcutTip() {
  const [target, show] = useState<HTMLElement | null>(null);
  const box = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    let pending: number;
    const hide = () => {
      clearTimeout(pending);
      show(null);
    };
    const start = (event: Event) => {
      const el = event.target instanceof Element ? event.target.closest<HTMLElement>('[data-tip]') : null;
      if (
        !el?.dataset.tip ||
        el.closest('dialog') ||
        (event.type === 'focusin' && !el.matches(':focus-visible'))
      )
        return;
      if (
        event instanceof PointerEvent &&
        (event.pointerType === 'touch' ||
          (event.relatedTarget instanceof Node && el.contains(event.relatedTarget)))
      )
        return;
      hide();
      pending = window.setTimeout(
        () => {
          if (el.isConnected && el.getClientRects().length) show(el);
        },
        event.type === 'focusin' ? 180 : 420,
      );
    };
    const leave = (e: PointerEvent) => {
      const owner = e.target instanceof Element ? e.target.closest('[data-tip]') : null;
      if (owner && (!(e.relatedTarget instanceof Node) || !owner.contains(e.relatedTarget))) hide();
    };
    const ctrl = new AbortController();
    const options = { capture: true, signal: ctrl.signal };
    document.addEventListener('pointerover', start, options);
    document.addEventListener('focusin', start, options);
    document.addEventListener('pointerout', leave, options);
    for (const name of ['focusout', 'pointerdown', 'keydown', 'scroll', 'resize', 'blur'])
      window.addEventListener(name, hide, options);
    return () => {
      ctrl.abort();
      clearTimeout(pending);
    };
  }, []);
  useLayoutEffect(() => {
    if (!target || !box.current) return;
    const el = box.current,
      r = target.getBoundingClientRect();
    const x = Math.round(r.left + (r.width - el.offsetWidth) / 2);
    el.style.left = Math.max(8, Math.min(x, innerWidth - el.offsetWidth - 8)) + 'px';
    el.style.top =
      (r.bottom + el.offsetHeight + 16 > innerHeight ? r.top - el.offsetHeight - 8 : r.bottom + 8) + 'px';
  }, [target]);
  if (!target?.isConnected || !target.dataset.tip) return null;
  const [, title, key] = target.dataset.tip.match(/^(.+?)(?: \(([^()]+)\))?$/) ?? ['', target.dataset.tip];
  return (
    <div ref={box} className="tip" role="tooltip">
      {title}
      {key && <kbd>{key}</kbd>}
    </div>
  );
}

export function Overlays() {
  return (
    <>
      {!S.modal && <ShortcutTip />}
      {S.pop && <Popover />}
      {S.modal && <Overlay />}
      <div className="toast" role="status">
        {S.toastText}
      </div>
    </>
  );
}
export function Select({
  options,
  ...props
}: { options: [string, string][] } & React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <span className="select">
      <select {...props}>
        {options.map(([v, name]) => (
          <option key={v} value={v}>
            {name}
          </option>
        ))}
      </select>
      <ChevronDown size={13} />
    </span>
  );
}
