/**
 * Isometric vault: a lattice cube on a platform that seals, sends, unlocks and burns a secret.
 * Decorative only; page text says the same thing. Each state's resting style is its final
 * picture, and the animations in styles.css play into it, so reduced motion shows a still frame.
 */

export type SceneState =
  | 'idle' // open vault, secret waiting above it
  | 'sealing' // secret drops in, lid closes, lattice lights up
  | 'sent' // sealing, then the link leaves
  | 'emailed' // an envelope leaves
  | 'locked' // closed vault with a lock, key beside it
  | 'unlocking' // key goes in, lock opens
  | 'revealed' // lid opens, secret rises out
  | 'burning' // revealed, then the vault burns away
  | 'burned'; // only ash is left

const ink = 'stroke-mono-1000';
const line = { strokeWidth: 1.5, strokeLinejoin: 'round' as const, vectorEffect: 'non-scaling-stroke' as const };

// Face transforms map a 44×44 square onto the cube's left and right faces.
const LEFT_FACE = 'matrix(0.866 0.5 0 1 61.9 76)';
const RIGHT_FACE = 'matrix(0.866 -0.5 0 1 100 98)';

function Grid({ className }: { className: string }) {
  return (
    <path
      d="M14.67 0v44M29.33 0v44M0 14.67h44M0 29.33h44"
      className={className}
      strokeWidth={1}
      vectorEffect="non-scaling-stroke"
      fill="none"
    />
  );
}

export function IsoScene({
  state,
  item = 'text',
  replay = 0,
  className = '',
}: {
  state: SceneState;
  item?: 'text' | 'file';
  replay?: number;
  className?: string;
}) {
  return (
    <svg
      key={`${state}-${replay}`}
      viewBox="0 0 200 180"
      aria-hidden="true"
      focusable="false"
      data-testid="scene"
      data-state={state}
      className={`iso block h-auto w-full ${className}`}
    >
      {/* Platform */}
      <path d="M30.7 120 100 160v6l-69.3-40Z" className="fill-mono-300" />
      <path d="M100 160l69.3-40v6L100 166Z" className="fill-mono-400" />
      <path d="M100 80l69.3 40L100 160l-69.3-40Z" className={`fill-mono-200 ${ink}`} {...line} />

      {/* Signal rings when the link goes out */}
      <g className="iso-rings" fill="none">
        <ellipse className="iso-ring stroke-mono-1000" cx="100" cy="120" rx="62" ry="35.8" strokeWidth="1.5" />
        <ellipse className="iso-ring stroke-lime-900" cx="100" cy="120" rx="62" ry="35.8" strokeWidth="1.5" />
        <ellipse className="iso-ring stroke-mono-700" cx="100" cy="120" rx="62" ry="35.8" strokeWidth="1.5" />
      </g>

      {/* Ash left after burning */}
      <g className="iso-ash fill-mono-500">
        <path d="M70 128l4 2.3-4 2.3-4-2.3Z" />
        <path d="M84 136l3 1.7-3 1.7-3-1.7Z" />
        <path d="M118 134l4 2.3-4 2.3-4-2.3Z" />
        <path d="M132 124l3 1.7-3 1.7-3-1.7Z" />
        <path d="M101 142l5 2.9-5 2.9-5-2.9Z" className="fill-mono-600" />
      </g>

      {/* Outline of the burned vault */}
      <g className={`iso-ghost fill-none ${ink}`} strokeDasharray="3 3" {...line}>
        <path d="M100 54l38.1 22v44L100 142l-38.1-22V76Z" />
        <path d="M61.9 76 100 98l38.1-22M100 98v44" />
      </g>

      {/* The vault */}
      <g className="iso-body">
        <path d="M100 54l38.1 22L100 98 61.9 76Z" className={`fill-mono-900 ${ink}`} {...line} />
        <g className="iso-tile">
          <path d="M82.68 70 100 80v3l-17.32-10Z" className={`fill-mono-300 ${ink}`} {...line} />
          <path d="M100 80l17.32-10v3L100 83Z" className={`fill-mono-500 ${ink}`} {...line} />
          <path d="M100 60l17.32 10L100 80l-17.32-10Z" className={`fill-lime-100 ${ink}`} {...line} />
          {item === 'file' ? (
            <path d="M92 66.5l9 5.2M95 64.5l9 5.2M98 62.6l5 2.9" className="stroke-mono-1000" strokeWidth="1.6" strokeLinecap="round" />
          ) : (
            <g className="fill-mono-1000">
              <circle cx="93.5" cy="66.25" r="1.7" />
              <circle cx="100" cy="70" r="1.7" />
              <circle cx="106.5" cy="73.75" r="1.7" />
            </g>
          )}
        </g>
        <path d="M61.9 76 100 98v44l-38.1-22Z" className={`fill-white ${ink}`} {...line} />
        <g transform={LEFT_FACE}>
          <Grid className="stroke-mono-300" />
        </g>
        <path d="M100 98l38.1-22v44L100 142Z" className={`fill-mono-900 ${ink}`} {...line} />
        <g transform={RIGHT_FACE}>
          <Grid className="stroke-mono-700" />
          <g className="iso-lock">
            <path className="iso-shackle stroke-lime-400" d="M17 20v-4a5 5 0 0 1 10 0v4" fill="none" strokeWidth="2.5" />
            <rect x="13.5" y="20" width="17" height="13" rx="2" className="fill-lime-400" />
            <circle cx="22" cy="25.5" r="1.8" className="fill-mono-1000" />
            <path d="M22 26.5v3" className="stroke-mono-1000" strokeWidth="1.6" strokeLinecap="round" />
          </g>
        </g>
      </g>

      {/* Lid */}
      <g className="iso-lid">
        <path d="M61.9 71 100 93v5L61.9 76Z" className={`fill-white ${ink}`} {...line} />
        <path d="M100 93l38.1-22v5L100 98Z" className={`fill-mono-900 ${ink}`} {...line} />
        <path d="M100 49l38.1 22L100 93 61.9 71Z" className={`fill-lime-400 ${ink}`} {...line} />
        <g className="iso-dots fill-mono-1000">
          <circle cx="100" cy="60" r="1.6" />
          <circle cx="119.05" cy="71" r="1.6" />
          <circle cx="80.95" cy="71" r="1.6" />
          <circle cx="100" cy="82" r="1.6" />
          <circle cx="109.5" cy="65.5" r="1.6" />
          <circle cx="90.5" cy="65.5" r="1.6" />
          <circle cx="109.5" cy="76.5" r="1.6" />
          <circle cx="90.5" cy="76.5" r="1.6" />
          <circle cx="100" cy="71" r="1.6" />
        </g>
      </g>

      {/* Key, beside the vault until it unlocks */}
      <g className="iso-key">
        <g transform="translate(154.5 133) rotate(30)">
          <circle cx="0" cy="0" r="7" className={`fill-lime-400 ${ink}`} strokeWidth="2" />
          <circle cx="0" cy="0" r="2.2" className="fill-surface" />
          <path d="M-7 0h-20M-21 0v5M-25 0v4" className="stroke-mono-1000" strokeWidth="2.5" strokeLinecap="round" />
        </g>
      </g>

      {/* Embers when it burns */}
      <g className="iso-embers fill-lime-400 stroke-mono-1000" strokeWidth="1">
        <rect className="iso-ember" x="72" y="92" width="5" height="5" />
        <rect className="iso-ember" x="88" y="70" width="4" height="4" />
        <rect className="iso-ember" x="104" y="84" width="6" height="6" />
        <rect className="iso-ember" x="122" y="72" width="4" height="4" />
        <rect className="iso-ember" x="130" y="98" width="5" height="5" />
        <rect className="iso-ember" x="94" y="110" width="4" height="4" />
      </g>

      {/* The link, once it's made */}
      <g className="iso-link">
        <g transform="translate(160 44) rotate(-30)">
          <rect x="-15" y="-6" width="17" height="12" rx="6" fill="none" className="stroke-mono-1000" strokeWidth="3" />
          <rect x="-2" y="-6" width="17" height="12" rx="6" fill="none" className="stroke-lime-900" strokeWidth="3" />
        </g>
      </g>

      {/* An envelope, once the link is emailed */}
      <g className="iso-mail">
        <g transform="matrix(0.866 0.5 0 1 22 22)">
          <rect x="0" y="0" width="34" height="22" rx="1.5" className={`fill-white ${ink}`} {...line} />
          <path d="M0 0l17 13L34 0" className={`fill-lime-400 ${ink}`} {...line} />
        </g>
      </g>
    </svg>
  );
}
