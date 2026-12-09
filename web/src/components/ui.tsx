import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { AlertTriangle, Check, CircleCheck, Copy, Eye, EyeOff, Info, LoaderCircle, OctagonAlert } from 'lucide-react';
import { EXPIRATIONS, type Expiration } from '../lib/api';

export function Card({ children, className = '' }: { children: ReactNode; className?: string }) {
  return (
    <div className={`mx-auto max-w-2xl rounded-lg border border-line bg-surface p-5 shadow-card sm:p-8 ${className}`}>
      {children}
    </div>
  );
}

/** Page title. With `focus`, it takes focus when shown, so screen readers announce a new step. */
export function Heading({ children, focus = false }: { children: ReactNode; focus?: boolean }) {
  const ref = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (focus) ref.current?.focus();
  }, [focus]);
  return (
    <h1 ref={ref} tabIndex={-1} className="font-display text-[2rem] leading-9 font-bold tracking-tight outline-none">
      {children}
    </h1>
  );
}

/** Title, intro and the page's scene. The scene sits above the title on small screens, beside it on wider ones. */
export function PageHead({
  title,
  focus,
  scene,
  children,
}: {
  title: ReactNode;
  focus?: boolean;
  scene?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row-reverse sm:items-start sm:justify-between sm:gap-6">
      {scene && <div className="-mt-1 w-20 shrink-0 sm:-mt-3 sm:-mr-2 sm:w-32">{scene}</div>}
      <div className="min-w-0">
        <Heading focus={focus}>{title}</Heading>
        {children && <p className="mt-2 text-ink-subtle">{children}</p>}
      </div>
    </div>
  );
}

const alertStyles = {
  danger: { box: 'border-danger-line bg-danger-bg text-danger-ink', Icon: OctagonAlert },
  warning: { box: 'border-warning-line bg-warning-bg text-warning-ink', Icon: AlertTriangle },
  success: { box: 'border-success-line bg-success-bg text-success-ink', Icon: CircleCheck },
  info: { box: 'border-line bg-muted text-ink', Icon: Info },
};

export function Alert({
  tone,
  title,
  children,
}: {
  tone: keyof typeof alertStyles;
  title?: string;
  children?: ReactNode;
}) {
  const { box, Icon } = alertStyles[tone];
  return (
    <div role={tone === 'danger' ? 'alert' : 'status'} className={`flex gap-3 rounded-md border p-3 text-sm ${box}`}>
      <Icon aria-hidden className="mt-0.5 size-4 shrink-0" />
      <div className="min-w-0 space-y-1">
        {title && <p className="font-medium">{title}</p>}
        {children && <div>{children}</div>}
      </div>
    </div>
  );
}

export function Spinner({ label }: { label: string }) {
  return (
    <span className="inline-flex items-center gap-2">
      <LoaderCircle aria-hidden className="size-4 animate-spin" />
      {label}
    </span>
  );
}

export function useCopy() {
  const [copied, setCopied] = useState<string | null>(null);
  const timer = useRef<number>(undefined);
  async function copy(text: string, key: string) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.append(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    setCopied(key);
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setCopied(null), 2000);
  }
  return { copy, copied };
}

/** A read-only value joined to its copy button. */
export function CopyField({
  label,
  value,
  hint,
  primary = false,
  testId,
}: {
  label: string;
  value: string;
  hint?: string;
  primary?: boolean;
  testId?: string;
}) {
  const id = useId();
  const { copy, copied } = useCopy();
  const isCopied = copied === 'v';
  return (
    <div className="min-w-0">
      <span id={`${id}-label`} className="label">
        {label}
      </span>
      <div className="flex flex-col sm:flex-row">
        <div
          role="textbox"
          aria-readonly="true"
          aria-labelledby={`${id}-label`}
          aria-describedby={hint ? `${id}-hint` : undefined}
          tabIndex={0}
          data-testid={testId}
          className="min-w-0 flex-1 rounded-t-md border border-line-strong bg-mono-100 px-3 py-2 font-mono text-sm leading-6 break-all text-ink select-all sm:rounded-l-md sm:rounded-tr-none sm:border-r-0"
        >
          {value}
        </div>
        <button
          type="button"
          onClick={() => copy(value, 'v')}
          className={`${primary ? 'btn-primary' : 'btn-secondary'} rounded-t-none sm:rounded-l-none sm:rounded-tr-md`}
          aria-label={`Copy ${label.toLowerCase()}`}
        >
          {isCopied ? <Check aria-hidden className="size-4" /> : <Copy aria-hidden className="size-4" />}
          <span aria-hidden>{isCopied ? 'Copied' : 'Copy'}</span>
        </button>
      </div>
      <span aria-live="polite" className="sr-only">
        {isCopied ? `${label} copied` : ''}
      </span>
      {hint && (
        <p id={`${id}-hint`} className="hint">
          {hint}
        </p>
      )}
    </div>
  );
}

export function ExpiryPicker({
  value,
  onChange,
  legend = 'Delete after',
}: {
  value: Expiration;
  onChange: (v: Expiration) => void;
  legend?: string;
}) {
  const name = useId();
  return (
    <fieldset>
      <legend className="label">{legend}</legend>
      <div className="grid grid-cols-3 gap-2">
        {EXPIRATIONS.map((opt) => (
          <label
            key={opt.value}
            className="flex min-h-10 cursor-pointer items-center justify-center rounded-md border border-line-strong bg-surface px-2 text-sm font-medium transition-colors duration-150 hover:bg-muted has-checked:bg-primary has-checked:shadow-brand has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-ink"
          >
            <input
              type="radio"
              name={name}
              value={opt.value}
              checked={value === opt.value}
              onChange={() => onChange(opt.value)}
              className="sr-only"
            />
            {opt.label}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

export function Checkbox({
  checked,
  onChange,
  label,
  hint,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: string;
  hint?: string;
}) {
  const id = useId();
  return (
    <div className="flex gap-3">
      <input
        id={id}
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        aria-describedby={hint ? `${id}-hint` : undefined}
        className="mt-0.5 size-5 shrink-0 cursor-pointer accent-mono-1000"
      />
      <div>
        <label htmlFor={id} className="cursor-pointer text-sm font-medium">
          {label}
        </label>
        {hint && (
          <p id={`${id}-hint`} className="text-sm text-ink-subtle">
            {hint}
          </p>
        )}
      </div>
    </div>
  );
}

export function TextInput({
  label,
  value,
  onChange,
  type = 'text',
  hint,
  error,
  autoComplete,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  type?: 'text' | 'email';
  hint?: string;
  error?: string;
  autoComplete?: string;
}) {
  const id = useId();
  const describedBy = [hint && `${id}-hint`, error && `${id}-error`].filter(Boolean).join(' ') || undefined;
  return (
    <div>
      <label htmlFor={id} className="label">
        {label}
      </label>
      <input
        id={id}
        type={type}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete={autoComplete}
        spellCheck={false}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
        className="field"
      />
      {error && (
        <p id={`${id}-error`} className="mt-1.5 text-sm font-medium text-danger-ink">
          {error}
        </p>
      )}
      {hint && (
        <p id={`${id}-hint`} className="hint">
          {hint}
        </p>
      )}
    </div>
  );
}

export function PasswordInput({
  label,
  value,
  onChange,
  hint,
  error,
  autoFocus,
  autoComplete = 'new-password',
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  hint?: string;
  error?: string;
  autoFocus?: boolean;
  autoComplete?: string;
}) {
  const id = useId();
  const [visible, setVisible] = useState(false);
  const describedBy = [hint && `${id}-hint`, error && `${id}-error`].filter(Boolean).join(' ') || undefined;
  return (
    <div>
      <label htmlFor={id} className="label">
        {label}
      </label>
      <div className="relative">
        <input
          id={id}
          type={visible ? 'text' : 'password'}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoComplete={autoComplete}
          autoFocus={autoFocus}
          spellCheck={false}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy}
          className="field pr-11"
        />
        <button
          type="button"
          onClick={() => setVisible((v) => !v)}
          aria-label={visible ? 'Hide passphrase' : 'Show passphrase'}
          aria-pressed={visible}
          className="absolute inset-y-0 right-0 flex w-10 cursor-pointer items-center justify-center rounded-r-md text-ink-subtle hover:text-ink"
        >
          {visible ? <EyeOff aria-hidden className="size-4" /> : <Eye aria-hidden className="size-4" />}
        </button>
      </div>
      {error && (
        <p id={`${id}-error`} className="mt-1.5 text-sm font-medium text-danger-ink">
          {error}
        </p>
      )}
      {hint && (
        <p id={`${id}-hint`} className="hint">
          {hint}
        </p>
      )}
    </div>
  );
}

export function Facts({ items }: { items: { icon: ReactNode; text: string }[] }) {
  return (
    <ul className="flex flex-wrap gap-2">
      {items.map((f) => (
        <li key={f.text} className="flex items-center gap-2 rounded-md bg-muted px-2.5 py-1.5 text-sm text-ink">
          {f.icon}
          {f.text}
        </li>
      ))}
    </ul>
  );
}
