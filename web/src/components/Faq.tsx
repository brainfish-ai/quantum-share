import { ChevronDown } from 'lucide-react';
import { FAQ, REPO_URL } from '../lib/site';

// The same questions and answers are in the page's FAQPage JSON-LD (vite.config.ts), so keep the
// visible text exactly as written in lib/site.ts.
function Answer({ text }: { text: string }) {
  const [before, after] = text.split(REPO_URL);
  if (after === undefined) return <>{text}</>;
  return (
    <>
      {before}
      <a href={REPO_URL} className="link" rel="noopener">
        {REPO_URL}
      </a>
      {after}
    </>
  );
}

export function Faq() {
  return (
    <section aria-labelledby="faq-heading" className="mx-auto max-w-2xl">
      <h2 id="faq-heading" className="font-display text-xl font-bold">
        Questions
      </h2>
      <div className="mt-3 divide-y divide-line rounded-lg border border-line bg-surface">
        {FAQ.map(({ q, a }) => (
          <details key={q} className="group px-4" data-testid="faq-item">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-4 py-3 [&::-webkit-details-marker]:hidden">
              <h3 className="text-sm font-medium">{q}</h3>
              <ChevronDown aria-hidden className="size-4 shrink-0 transition-transform duration-150 group-open:rotate-180" />
            </summary>
            <p className="pb-4 text-sm text-ink-subtle">
              <Answer text={a} />
            </p>
          </details>
        ))}
      </div>
    </section>
  );
}
