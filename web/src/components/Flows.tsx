import { type ReactNode, useEffect, useRef, useState } from 'react';
import { RotateCcw } from 'lucide-react';

/*
 * Isometric diagrams for the security article. Each one plays once, in under six seconds, when it
 * scrolls into view; the numbered list under it says the same thing in words, so the SVG is
 * hidden from screen readers. As with IsoScene, every element's resting style in styles.css is
 * the last frame, so with reduced motion each diagram shows where the flow ends.
 */

const ink = 'stroke-mono-1000';
const line = { strokeWidth: 1.5, strokeLinejoin: 'round' as const, vectorEffect: 'non-scaling-stroke' as const };
const r = (n: number) => Math.round(n * 10) / 10;

/** The three visible faces of an isometric box whose top face is centred on (cx, cy). */
function faces(cx: number, cy: number, s: number, h: number) {
  const hw = r(s * 0.866);
  const hh = r(s / 2);
  return {
    top: `M${cx} ${cy - hh}L${cx + hw} ${cy}L${cx} ${cy + hh}L${cx - hw} ${cy}Z`,
    left: `M${cx - hw} ${cy}L${cx} ${cy + hh}V${cy + hh + h}L${cx - hw} ${cy + h}Z`,
    right: `M${cx} ${cy + hh}L${cx + hw} ${cy}V${cy + h}L${cx} ${cy + hh + h}Z`,
  };
}

function Box({ cx, cy, s, h, top, left, right, dashed = false }: { cx: number; cy: number; s: number; h: number; top: string; left: string; right: string; dashed?: boolean }) {
  const f = faces(cx, cy, s, h);
  const dash = dashed ? { strokeDasharray: '3 3' } : {};
  return (
    <g>
      <path d={f.left} className={`${left} ${ink}`} {...line} {...dash} />
      <path d={f.right} className={`${right} ${ink}`} {...line} {...dash} />
      <path d={f.top} className={`${top} ${ink}`} {...line} {...dash} />
    </g>
  );
}

const TOP = 100;

/** A browser or the server: a block on a tile, with a label underneath. */
function Node({ x, label, server = false, s = 58 }: { x: number; label: string; server?: boolean; s?: number }) {
  return (
    <g>
      <Box cx={x} cy={TOP + 42} s={s + 26} h={6} top="fill-mono-200" left="fill-mono-300" right="fill-mono-400" />
      {server ? (
        <Box cx={x} cy={TOP} s={s} h={42} top="fill-mono-700" left="fill-mono-800" right="fill-mono-1000" />
      ) : (
        <Box cx={x} cy={TOP} s={58} h={42} top="fill-lime-100" left="fill-white" right="fill-mono-300" />
      )}
      {server && (
        <g className="fill-mono-500">
          {[-1, 0, 1].map((t) => (
            <circle key={t} cx={r(x + t * 15.6)} cy={TOP + t * 9} r="2" />
          ))}
        </g>
      )}
      <text x={x} y={TOP + 122} textAnchor="middle" className="fill-ink text-[20px] font-medium">
        {label}
      </text>
    </g>
  );
}

function Wire({ from, to }: { from: number; to: number }) {
  return <path d={`M${from + 50} ${TOP}H${to - 50}`} className="stroke-mono-600" strokeWidth="1.5" strokeDasharray="4 4" fill="none" />;
}

/** The link: drawn from the sender over the server to the recipient, the way the # part travels. */
const LINK_ARC = 'M100 92Q315 -10 530 100';

function LinkArc() {
  return <path d={LINK_ARC} className="stroke-lime-900" strokeWidth="1.5" strokeDasharray="2 5" strokeLinecap="round" fill="none" />;
}

// Glyphs, drawn around (0, 0) so each can sit on a block's top face.

function Packet() {
  return <Box cx={0} cy={-12} s={18} h={12} top="fill-lime-400" left="fill-white" right="fill-mono-900" />;
}

function Doc() {
  return (
    <g>
      <path d="M0 -20l14 8-14 8-14-8Z" className={`fill-white ${ink}`} {...line} />
      <path d="M-6 -15.5l10 5.8M-9 -12.6l10 5.8" className="stroke-mono-700" strokeWidth="1.4" strokeLinecap="round" />
    </g>
  );
}

function Key({ dark = false }: { dark?: boolean }) {
  return (
    <g transform="translate(0 -12) rotate(-20)">
      <circle r="6" className={`${dark ? 'fill-mono-900' : 'fill-lime-400'} ${ink}`} strokeWidth="1.5" />
      <circle r="1.8" className={dark ? 'fill-lime-400' : 'fill-white'} />
      <path d="M6 0h14M16 0v4M19.5 0v3" className="stroke-mono-1000" strokeWidth="2.2" strokeLinecap="round" />
    </g>
  );
}

function KeyOutline() {
  return (
    <g transform="translate(0 -12) rotate(-20)" fill="none" className="stroke-mono-600" strokeWidth="1.2" strokeDasharray="2 2">
      <circle r="6" />
      <path d="M6 0h14M16 0v4M19.5 0v3" />
    </g>
  );
}

function PublicKey() {
  return (
    <g transform="translate(0 -16)">
      <path d="M-4.5 -2v-3.5a4.5 4.5 0 0 1 9 0" fill="none" className="stroke-mono-1000" strokeWidth="2" />
      <rect x="-7.5" y="-2" width="15" height="11" rx="2" className={`fill-lime-400 ${ink}`} strokeWidth="1.5" />
      <circle cx="0" cy="3" r="1.6" className="fill-mono-1000" />
    </g>
  );
}

function Tag({ children, tone = 'light' }: { children: ReactNode; tone?: 'light' | 'lime' }) {
  return (
    <g transform="translate(0 -14)">
      <rect x="-13" y="-8" width="26" height="16" rx="3" className={`${tone === 'lime' ? 'fill-lime-100' : 'fill-white'} ${ink}`} strokeWidth="1.5" />
      <text y="4.5" textAnchor="middle" className="fill-ink font-mono text-[12px] font-bold">
        {children}
      </text>
    </g>
  );
}

function Check() {
  return (
    <g>
      <circle r="9" className="fill-success-bg stroke-success-ink" strokeWidth="1.5" />
      <path d="M-4 0l3 3 5-6" fill="none" className="stroke-success-ink" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </g>
  );
}

function Embers() {
  return (
    <g className="fill-lime-400 stroke-mono-1000" strokeWidth="1">
      <rect x="-14" y="-18" width="5" height="5" />
      <rect x="2" y="-26" width="4" height="4" />
      <rect x="10" y="-14" width="5" height="5" />
    </g>
  );
}

/** Places a glyph at (x, y). The inner group carries the animation, so it can move from there. */
function At({ x, y = TOP, scale = 1.5, className, children }: { x: number; y?: number; scale?: number; className: string; children: ReactNode }) {
  return (
    <g transform={`translate(${x} ${y})`}>
      <g className={`fl-a ${className}`}>
        <g transform={`scale(${scale})`}>{children}</g>
      </g>
    </g>
  );
}

function Svg({ name, children }: { name: string; children: ReactNode }) {
  return (
    <svg viewBox="0 0 600 236" aria-hidden="true" focusable="false" className={`flow-svg flow-${name} block h-auto w-full overflow-visible`}>
      {children}
    </svg>
  );
}

export function LinkFlow() {
  return (
    <Svg name="link">
      <Wire from={100} to={300} />
      <Wire from={300} to={500} />
      <LinkArc />
      <Node x={100} label="Your browser" />
      <Node x={300} label="Server" server />
      <Node x={500} label="Their browser" />
      <At x={100} className="fl1-doc"><Doc /></At>
      <At x={300} className="fl1-ghost">
        <g fill="none"><Box cx={0} cy={-12} s={18} h={12} top="fill-transparent" left="fill-transparent" right="fill-transparent" dashed /></g>
      </At>
      <At x={300} className="fl1-embers"><Embers /></At>
      <At x={100} className="fl1-packet"><Packet /></At>
      <At x={478} className="fl1-reveal"><Doc /></At>
      <At x={100} y={92} className="fl1-key"><Key /></At>
    </Svg>
  );
}

export function RequestFlow() {
  return (
    <Svg name="request">
      <Wire from={100} to={300} />
      <Wire from={300} to={500} />
      <LinkArc />
      <Node x={100} label="Your browser" />
      <Node x={300} label="Server" server />
      <Node x={500} label="Their browser" />
      <At x={84} className="fl2-seed"><Key dark /></At>
      <At x={84} className="fl2-seed-gone"><KeyOutline /></At>
      <At x={112} className="fl2-pk"><PublicKey /></At>
      <At x={300} className="fl2-pk2"><PublicKey /></At>
      <At x={500} className="fl2-ct"><Packet /></At>
      <At x={112} className="fl2-reveal"><Doc /></At>
      <At x={100} y={92} className="fl2-fp"><Tag tone="lime">#</Tag></At>
      <At x={530} y={60} className="fl2-check"><Check /></At>
    </Svg>
  );
}

export function ServerView() {
  return (
    <Svg name="server">
      <Wire from={130} to={458} />
      <Node x={130} label="Your browser" />
      <Node x={470} label="Server" server s={72} />
      <g className="fl-a fl3-wall">
        <path d="M286 50l28 16v108l-28-16Z" className="fill-lime-100 stroke-lime-900" strokeWidth="1.5" strokeDasharray="4 3" fillOpacity="0.6" />
      </g>
      <g transform="translate(300 34)">
        <circle r="13" className={`fill-lime-400 ${ink}`} strokeWidth="1.5" />
        <text y="5" textAnchor="middle" className="fill-ink font-mono text-[15px] font-bold">
          #
        </text>
      </g>
      <At x={130} scale={1.25} className="fl3-ct"><Packet /></At>
      <At x={130} scale={1.25} className="fl3-meta"><Tag>1h</Tag></At>
      <At x={130} scale={1.25} className="fl3-hash"><Tag>H()</Tag></At>
      <At x={130} scale={1.25} className="fl3-key"><Key /></At>
      <At x={130} scale={1.25} className="fl3-pass"><Tag tone="lime">•••</Tag></At>
    </Svg>
  );
}

function Probe() {
  return (
    <g>
      <path d="M0 -10l10 10-10 10-10-10Z" className="fill-danger-bg stroke-danger-ink" strokeWidth="1.5" />
      <circle r="3" className="fill-danger-ink" />
    </g>
  );
}

function Warning() {
  return (
    <g>
      <path d="M0 -12l12 21h-24Z" className="fill-warning-bg stroke-warning-ink" strokeWidth="1.5" strokeLinejoin="round" />
      <path d="M0 -4v6" className="stroke-warning-ink" strokeWidth="2" strokeLinecap="round" />
      <circle cy="5.5" r="1.3" className="fill-warning-ink" />
    </g>
  );
}

export function ThreatFlow() {
  return (
    <Svg name="threat">
      <g className="fl-a fl4-shield">
        <ellipse cx="300" cy="112" rx="158" ry="86" className="fill-lime-100 stroke-lime-900" fillOpacity="0.5" strokeWidth="1.5" strokeDasharray="6 4" />
      </g>
      <Wire from={100} to={300} />
      <Wire from={300} to={500} />
      <Node x={100} label="Your device" />
      <Node x={300} label="Server" server />
      <Node x={500} label="Their device" />
      <At x={200} y={30} className="fl4-probe"><Probe /></At>
      <At x={300} y={12} className="fl4-probe fl4-probe-2"><Probe /></At>
      <At x={400} y={30} className="fl4-probe fl4-probe-3"><Probe /></At>
      <At x={100} y={46} className="fl4-warn"><Warning /></At>
      <At x={500} y={46} className="fl4-warn"><Warning /></At>
    </Svg>
  );
}

/**
 * A diagram with its description. It starts playing once at least half of it is on screen, and
 * Replay runs it again. Under reduced motion it shows the last frame and offers no replay.
 */
export function Flow({ id, title, steps, children }: { id: string; title: string; steps: ReactNode[]; children: ReactNode }) {
  const ref = useRef<HTMLElement>(null);
  const [play, setPlay] = useState(false);
  const [run, setRun] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setPlay(true);
          io.disconnect();
        }
      },
      { threshold: 0.5 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);
  return (
    <figure ref={ref} aria-labelledby={`${id}-title`} className="my-8 rounded-lg border border-line bg-page p-4 sm:p-6">
      <div key={run} className="flow" data-testid="flow" data-flow={id} data-play={play ? '' : undefined}>
        {children}
      </div>
      <figcaption className="mt-4 border-t border-line pt-4 text-sm text-ink-subtle">
        <div className="flex items-start justify-between gap-4">
          <p id={`${id}-title`} className="font-medium text-ink">
            {title}
          </p>
          <button
            type="button"
            className="btn-ghost -mt-2 -mr-2 min-h-9 shrink-0 px-2 py-1 motion-reduce:hidden"
            onClick={() => {
              setRun((n) => n + 1);
              setPlay(true);
            }}
          >
            <RotateCcw className="size-4" aria-hidden="true" />
            Replay<span className="sr-only">: {title}</span>
          </button>
        </div>
        <ol className="mt-2 list-decimal space-y-1 pl-5">
          {steps.map((s, i) => (
            <li key={i}>{s}</li>
          ))}
        </ol>
      </figcaption>
    </figure>
  );
}
