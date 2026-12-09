import { createRoot } from 'react-dom/client';
import '../../src/styles.css';
import { IsoScene } from '../../src/components/IsoScene';
import { appIcon } from './marks';

// Pages that render-brand.mjs screenshots into public/. ?view= picks one.
const view = new URLSearchParams(window.location.search).get('view');

function Og() {
  return (
    <div className="flex h-[630px] w-[1200px] items-center justify-between overflow-hidden border-b-8 border-primary bg-page px-20">
      <div className="max-w-[720px]">
        <div className="flex items-center gap-5">
          <img src="/quantum-mark.svg" alt="" className="size-16" />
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

// The share card for /security.
function OgSecurity() {
  return (
    <div className="flex h-[630px] w-[1200px] items-center justify-between overflow-hidden border-b-8 border-primary bg-page px-20">
      <div className="max-w-[800px]">
        <div className="flex items-center gap-4">
          <img src="/quantum-mark.svg" alt="" className="size-12" />
          <span className="text-2xl font-medium">Quantum Share</span>
          <span className="text-2xl text-ink-subtle">· Security</span>
        </div>
        <h1 className="mt-8 font-display text-[76px] leading-[1.02] font-bold tracking-tight">How Quantum Share keeps a secret</h1>
        <p className="mt-6 text-[30px] leading-tight whitespace-nowrap text-ink-subtle">Post-quantum, zero-knowledge, burn after reading.</p>
        <ul className="mt-10 flex gap-3 text-xl font-medium whitespace-nowrap">
          {['X-Wing: ML-KEM-768 + X25519', 'XChaCha20-Poly1305', 'Argon2id'].map((t) => (
            <li key={t} className="rounded-md border border-line-strong bg-surface px-3 py-1.5 shadow-brand">
              {t}
            </li>
          ))}
        </ul>
      </div>
      <IsoScene state="locked" className="!w-[340px] -mr-4 shrink-0" />
    </div>
  );
}

const appIconUrl = `data:image/svg+xml,${encodeURIComponent(appIcon())}`;

// Up to 48px the simplified mark; above that the full mark on a tile.
function Icon({ size }: { size: number }) {
  return <img src={size <= 48 ? '/favicon.svg' : appIconUrl} alt="" width={size} height={size} className="block" />;
}

// The full mark on a full-bleed ink background, at `scale` of the width. Maskable icons are
// cropped to a centred circle 80% of their width, and iOS rounds the corners itself.
function OnInk({ size, scale }: { size: number; scale: number }) {
  const mark = Math.round(size * scale);
  return (
    <div className="flex items-center justify-center bg-mono-1000" style={{ width: size, height: size }}>
      <img src="/quantum-mark.svg" alt="" width={mark} height={mark} className="block" />
    </div>
  );
}

const size = Number(new URLSearchParams(window.location.search).get('size') ?? 32);

createRoot(document.getElementById('root')!).render(
  view === 'og' ? (
    <Og />
  ) : view === 'og-security' ? (
    <OgSecurity />
  ) : view === 'maskable' ? (
    <OnInk size={size} scale={0.6} />
  ) : view === 'apple' ? (
    <OnInk size={size} scale={0.72} />
  ) : (
    <Icon size={size} />
  ),
);
