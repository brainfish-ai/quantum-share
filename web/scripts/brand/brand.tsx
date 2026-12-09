import { createRoot } from 'react-dom/client';
import '../../src/styles.css';
import { IsoScene } from '../../src/components/IsoScene';

// Pages that render-brand.mjs screenshots into public/. ?view= picks one.
const view = new URLSearchParams(window.location.search).get('view');

function Og() {
  return (
    <div className="flex h-[630px] w-[1200px] items-center justify-between overflow-hidden border-b-8 border-primary bg-page px-20">
      <div className="max-w-[720px]">
        <div className="flex items-center gap-5">
          <img src="/quantum-mark.svg" alt="" className="h-16 w-24" />
          <span className="text-3xl text-ink-subtle">by Brainfish</span>
        </div>
        <h1 className="mt-8 font-display text-[96px] leading-none font-bold tracking-tight whitespace-nowrap">Quantum Share</h1>
        <p className="mt-6 text-[34px] leading-tight text-ink-subtle">
          Send a secret that opens once.<br />
          Quantum-safe encryption, in your browser.
        </p>
        <ul className="mt-10 flex gap-3 text-xl font-medium whitespace-nowrap">
          {['ML-KEM-768 + X25519', 'XChaCha20-Poly1305', 'Burns after reading'].map((t) => (
            <li key={t} className="rounded-md border border-line-strong bg-surface px-3 py-1.5 shadow-brand">
              {t}
            </li>
          ))}
        </ul>
      </div>
      <IsoScene state="sent" className="!w-[380px] -mr-6 shrink-0" />
    </div>
  );
}

function Icon({ size }: { size: number }) {
  return <img src="/favicon.svg" alt="" width={size} height={size} className="block" />;
}

// Maskable icons are cropped to a circle 80% of their width, so the mark sits in the middle on
// a full-bleed background.
function Maskable({ size }: { size: number }) {
  return (
    <div className="flex items-center justify-center bg-mono-1000" style={{ width: size, height: size }}>
      <Icon size={Math.round(size * 0.7)} />
    </div>
  );
}

const size = Number(new URLSearchParams(window.location.search).get('size') ?? 32);

createRoot(document.getElementById('root')!).render(
  view === 'og' ? (
    <Og />
  ) : view === 'maskable' ? (
    <Maskable size={size} />
  ) : view === 'apple' ? (
    <div className="bg-mono-1000">
      <Icon size={size} />
    </div>
  ) : (
    <Icon size={size} />
  ),
);
