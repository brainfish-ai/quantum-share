import { Check, Copy } from 'lucide-react';
import { useId, useMemo } from 'react';
import { tokenizeJson } from '../lib/json';
import { tokenize } from '../lib/shell';
import { useCopy } from './ui';

/**
 * A terminal-style block of shell commands, or of JSON config. The `$` prompts are drawn, not part
 * of the text, so selecting or copying gets only the commands.
 */
export function CodeBlock({
  title,
  code,
  label,
  language = 'bash',
}: {
  title: string;
  code: string;
  label: string;
  language?: 'bash' | 'json';
}) {
  const id = useId();
  const lines = useMemo(() => (language === 'json' ? tokenizeJson(code) : tokenize(code)), [code, language]);
  const { copy, copied } = useCopy();
  const isCopied = copied === 'code';

  return (
    <figure aria-labelledby={id} className="overflow-hidden rounded-lg border border-mono-1000 bg-mono-1000 shadow-brand">
      <div className="flex items-center gap-3 border-b border-mono-800 bg-mono-900 py-1.5 pr-1.5 pl-3">
        <span aria-hidden className="flex gap-1.5">
          <span className="size-2.5 rounded-full bg-mono-700" />
          <span className="size-2.5 rounded-full bg-mono-700" />
          <span className="size-2.5 rounded-full bg-primary" />
        </span>
        <figcaption id={id} className="min-w-0 flex-1 truncate font-mono text-xs text-mono-400">
          {title}
        </figcaption>
        <button
          type="button"
          onClick={() => copy(code, 'code')}
          className="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs font-medium text-mono-300 hover:bg-mono-800 hover:text-mono-100 focus-visible:outline-primary motion-safe:transition-colors"
          data-testid="copy-code"
        >
          {isCopied ? <Check aria-hidden className="size-3.5 text-primary" /> : <Copy aria-hidden className="size-3.5" />}
          {/* Both labels share one cell, so the button keeps its width when the label changes. */}
          <span className="grid">
            <span className={`col-start-1 row-start-1 ${isCopied ? 'invisible' : ''}`}>Copy</span>
            <span className={`col-start-1 row-start-1 ${isCopied ? '' : 'invisible'}`}>Copied</span>
          </span>
          <span className="sr-only">{` ${label}`}</span>
        </button>
        <span role="status" className="sr-only">
          {isCopied ? 'Copied to the clipboard' : ''}
        </span>
      </div>
      <pre
        tabIndex={0}
        className="overflow-x-auto p-4 font-mono text-[13px] leading-6 text-mono-300 focus-visible:outline-primary focus-visible:-outline-offset-2"
      >
        <code>
          {lines.map((line, i) => (
            <span key={i} className="block min-h-6">
              {line.prompt && (
                <span aria-hidden className="mr-2 text-mono-500 select-none">
                  $
                </span>
              )}
              {line.tokens.map((t, j) =>
                t.kind === 'text' ? t.text : <span key={j} className={`sh-${t.kind}`}>{t.text}</span>,
              )}
            </span>
          ))}
        </code>
      </pre>
    </figure>
  );
}
