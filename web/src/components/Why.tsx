import type { ReactNode } from 'react';

const ink = { strokeWidth: 1.5, strokeLinejoin: 'round' as const };

// Small isometric icons, drawn on the same 30° grid as the main scene.
function Slab({ y, top }: { y: number; top: string }) {
  return (
    <g transform={`translate(0 ${y})`}>
      <path d="M6 20l18 10.4v4L6 24Z" className="fill-white stroke-mono-1000" {...ink} />
      <path d="M24 30.4 42 20v4L24 34.4Z" className="fill-mono-900 stroke-mono-1000" {...ink} />
      <path d="M24 9.6 42 20 24 30.4 6 20Z" className={`${top} stroke-mono-1000`} {...ink} />
    </g>
  );
}

const icons: Record<'harvest' | 'lattice' | 'burn', ReactNode> = {
  // Stored traffic: a stack of recorded data, waiting.
  harvest: (
    <>
      <Slab y={8} top="fill-mono-300" />
      <Slab y={0} top="fill-mono-300" />
      <Slab y={-8} top="fill-lime-400" />
      <path d="M17 12l7 4 7-4" fill="none" className="stroke-mono-1000" strokeWidth="1.5" strokeDasharray="2 2" />
    </>
  ),
  // The lattice cube from the logo.
  lattice: (
    <>
      <path d="M8 15.5 24 24.7v18.5L8 34Z" className="fill-white stroke-mono-1000" {...ink} />
      <path d="M24 24.7 40 15.5V34L24 43.2Z" className="fill-mono-900 stroke-mono-1000" {...ink} />
      <path d="M24 6.3 40 15.5 24 24.7 8 15.5Z" className="fill-lime-400 stroke-mono-1000" {...ink} />
      <path d="M18.7 9.4 34.7 18.6M13.3 12.5 29.3 21.7M29.3 9.4 13.3 18.6M34.7 12.5 18.7 21.7" className="stroke-mono-1000" strokeWidth="1" />
      <path d="M13.3 18.6v18.5M18.7 21.7v18.5" className="stroke-mono-400" strokeWidth="1" />
      <path d="M29.3 21.7v18.5M34.7 18.6v18.5" className="stroke-mono-700" strokeWidth="1" />
    </>
  ),
  // Burned after reading: the outline and a few embers.
  burn: (
    <>
      <path d="M24 6.3 40 15.5V34L24 43.2 8 34V15.5Z M8 15.5 24 24.7 40 15.5M24 24.7v18.5" fill="none" className="stroke-mono-1000" {...ink} strokeDasharray="2.5 2.5" />
      <rect x="20" y="13" width="4" height="4" className="fill-lime-400 stroke-mono-1000" strokeWidth="1" />
      <rect x="28" y="7" width="3" height="3" className="fill-lime-400 stroke-mono-1000" strokeWidth="1" />
      <rect x="14" y="5" width="3" height="3" className="fill-mono-500" />
    </>
  ),
};

const points: { icon: keyof typeof icons; title: string; body: string }[] = [
  {
    icon: 'harvest',
    title: 'Harvest now, decrypt later',
    body: 'Attackers can record encrypted traffic today and wait for a quantum computer to break it.',
  },
  {
    icon: 'lattice',
    title: 'Encrypted before it leaves',
    body: "Your browser uses a 256-bit key, too long for a quantum computer to guess. Requests add ML-KEM-768 + X25519.",
  },
  {
    icon: 'burn',
    title: 'Read once, then gone',
    body: "The server only holds ciphertext it can't read, and deletes it when it's opened.",
  },
];

export function Why() {
  return (
    <section aria-labelledby="why-heading" className="mx-auto max-w-2xl">
      <h2 id="why-heading" className="sr-only">
        Why use Quantum Share
      </h2>
      <ul className="grid gap-3 sm:grid-cols-3">
        {points.map((p) => (
          <li key={p.title} className="flex gap-3 rounded-lg border border-line bg-surface p-4 sm:flex-col">
            <svg viewBox="0 0 48 48" aria-hidden="true" focusable="false" className="size-10 shrink-0 overflow-visible">
              {icons[p.icon]}
            </svg>
            <div>
              <p className="text-sm font-medium">{p.title}</p>
              <p className="mt-1 text-sm text-ink-subtle">{p.body}</p>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
