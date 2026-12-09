import { useId, useRef, useState, type KeyboardEvent } from 'react';
import { FileUp, X } from 'lucide-react';
import { MAX_FILE_BYTES, formatBytes } from '../lib/envelope';

export function SecretTextarea({
  value,
  onChange,
  onSubmit,
  error,
  label = 'Secret',
  placeholder = 'Paste a password, API key or private note',
}: {
  value: string;
  onChange: (v: string) => void;
  onSubmit: () => void;
  error?: string;
  label?: string;
  placeholder?: string;
}) {
  const id = useId();
  const onKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      onSubmit();
    }
  };
  return (
    <div>
      <label htmlFor={id} className="label">
        {label}
      </label>
      <textarea
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={onKeyDown}
        rows={8}
        placeholder={placeholder}
        spellCheck={false}
        autoComplete="off"
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : `${id}-hint`}
        className="field min-h-48 resize-y font-mono text-sm leading-6"
      />
      {error ? (
        <p id={`${id}-error`} className="mt-1.5 text-sm font-medium text-danger-ink">
          {error}
        </p>
      ) : (
        <p id={`${id}-hint`} className="hint hidden sm:block">
          Press <kbd className="rounded-sm border border-line px-1 font-sans text-xs">Ctrl</kbd> +{' '}
          <kbd className="rounded-sm border border-line px-1 font-sans text-xs">Enter</kbd> to encrypt.
        </p>
      )}
    </div>
  );
}

export function FileDrop({
  file,
  onChange,
  error,
}: {
  file: File | null;
  onChange: (f: File | null, error?: string) => void;
  error?: string;
}) {
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  function pick(f: File | undefined) {
    if (!f) return;
    if (f.size > MAX_FILE_BYTES) {
      onChange(null, `${f.name} is ${formatBytes(f.size)}. Files can be up to 10 MB.`);
      return;
    }
    onChange(f);
  }

  if (file) {
    return (
      <div>
        <p className="label">File</p>
        <div className="flex items-center gap-3 rounded-md border border-line-strong bg-surface p-3">
          <FileUp aria-hidden className="size-5 shrink-0 text-ink-subtle" />
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-medium" data-testid="selected-file">
              {file.name}
            </p>
            <p className="text-sm text-ink-subtle">{formatBytes(file.size)}</p>
          </div>
          <button
            type="button"
            className="btn-ghost px-2"
            onClick={() => onChange(null)}
            aria-label={`Remove ${file.name}`}
          >
            <X aria-hidden className="size-4" />
          </button>
        </div>
      </div>
    );
  }

  return (
    <div>
      <label
        htmlFor={id}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          pick(e.dataTransfer.files[0]);
        }}
        className={`flex min-h-48 cursor-pointer flex-col items-center justify-center gap-2 rounded-md border-2 border-dashed px-4 py-8 text-center transition-colors duration-150 has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-ink ${
          dragging ? 'border-ink bg-lime-100' : error ? 'border-danger-ink' : 'border-mono-500 hover:border-ink hover:bg-muted'
        }`}
      >
        <FileUp aria-hidden className="size-6 text-ink-subtle" />
        <span className="text-sm font-medium">Drop a file here or choose one</span>
        <span className="text-sm text-ink-subtle">Up to 10 MB. The file name is encrypted too.</span>
        <input
          ref={input}
          id={id}
          type="file"
          className="sr-only"
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? `${id}-error` : undefined}
          onChange={(e) => {
            pick(e.target.files?.[0]);
            e.target.value = '';
          }}
        />
      </label>
      {error && (
        <p id={`${id}-error`} className="mt-1.5 text-sm font-medium text-danger-ink">
          {error}
        </p>
      )}
    </div>
  );
}
