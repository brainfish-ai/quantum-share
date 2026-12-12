import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useLoaderData, type LoaderFunctionArgs } from 'react-router';
import { Check, Clock, Copy, Download, Flame, KeyRound, Repeat } from 'lucide-react';
import { api, ApiError, type OpenedSecret, type SecretStatus } from '../lib/api';
import { forgetFragment, takeFragment } from '../lib/fragment';
import { crypto } from '../lib/crypto';
import { decodeText, downloadFile, formatBytes, unpackFile, type FilePayload } from '../lib/envelope';
import { formatTime } from '../lib/format';
import {
  REVEAL_CLEAR_MS,
  clearUrlHash,
  formatClearCountdown,
  wipeOpened,
} from '../lib/revealClear';
import { IsoScene, type SceneState } from '../components/IsoScene';
import { Alert, Card, Facts, PageHead, PasswordInput, Spinner, useCopy } from '../components/ui';
import { useHumanCheck, useServerConfig } from '../components/HumanCheck';
import { createBotDetector } from '@brainfish-ai/motorprint';

type Unlocked = { key: string; token: string; status: SecretStatus };
type LoaderData = ({ id: string } & Unlocked) | { id: string; needsKey: true } | { id: string; gone: true };

class InvalidKey extends Error {}

async function unlock(id: string, key: string): Promise<Unlocked> {
  const token = await crypto.retrievalToken(key).catch(() => {
    throw new InvalidKey();
  });
  return { key, token, status: await api.secretStatus(id, token) };
}

/** Nothing reaches the server until the key is known: it asks for a token derived from the key. */
export async function openLoader({ params, request }: LoaderFunctionArgs): Promise<LoaderData> {
  const id = params.id!;
  const key = takeFragment(new URL(request.url).pathname);
  if (!key) return { id, needsKey: true };
  try {
    return { id, ...(await unlock(id, key)) };
  } catch (err) {
    if (err instanceof InvalidKey || (err instanceof ApiError && err.notFound)) return { id, gone: true };
    throw err;
  }
}

export type Opened = { kind: 'text'; text: string } | { kind: 'file'; file: FilePayload };

export default function OpenPage() {
  const data = useLoaderData() as LoaderData;
  return <OpenFlow key={data.id} data={data} />;
}

function OpenFlow({ data }: { data: LoaderData }) {
  const [unlocked, setUnlocked] = useState<Unlocked | null>('status' in data ? data : null);
  const [opened, setOpened] = useState<{ value: Opened; status: SecretStatus } | null>(null);
  const [cleared, setCleared] = useState<{ oneTime: boolean } | null>(null);

  function clearReveal(value: Opened, oneTime: boolean) {
    wipeOpened(value);
    forgetFragment(window.location.pathname);
    clearUrlHash();
    setOpened(null);
    setCleared({ oneTime });
  }

  if (cleared) return <Cleared oneTime={cleared.oneTime} />;
  if (opened)
    return (
      <Revealed
        opened={opened.value}
        notice={openedNotice(opened.value, opened.status)}
        scene={opened.status.one_time ? 'burning' : 'revealed'}
        onClear={() => clearReveal(opened.value, opened.status.one_time)}
      />
    );
  if ('gone' in data) return <Gone />;
  if (!unlocked) return <AskKey id={data.id} onUnlocked={setUnlocked} />;
  if (unlocked.status.mode !== 'classic') return <Gone />;
  return (
    <Reveal
      id={data.id}
      unlocked={unlocked}
      onOpened={(value) => {
        forgetFragment(window.location.pathname);
        setOpened({ value, status: unlocked.status });
      }}
    />
  );
}

function AskKey({ id, onUnlocked }: { id: string; onUnlocked: (u: Unlocked) => void }) {
  const [key, setKey] = useState('');
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const value = key.trim();
    if (!value) return setError('Enter the decryption key you were sent.');
    setBusy(true);
    setError(undefined);
    try {
      onUnlocked(await unlock(id, value));
    } catch (err) {
      if (err instanceof InvalidKey) setError("That isn't a decryption key. Check you copied all of it.");
      else if (err instanceof ApiError && err.notFound)
        setError("Nothing matches this link and key. Check the key, or the secret may have been opened or expired.");
      else setError(err instanceof Error ? err.message : 'Something went wrong. Try again.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <PageHead title="Someone sent you a secret" scene={<IsoScene state={busy ? 'unlocking' : 'locked'} />}>
        This link has no key in it. The sender should have sent the key separately. It stays in your browser; the
        server only sees a value derived from it that can't decrypt anything.
      </PageHead>
      <form onSubmit={submit} noValidate className="mt-6 space-y-6">
        <div>
          <label htmlFor="key" className="label">
            Decryption key
          </label>
          <input
            id="key"
            className="field font-mono text-sm"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            autoComplete="off"
            spellCheck={false}
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? 'key-error' : undefined}
          />
          {error && (
            <p id="key-error" className="mt-1.5 text-sm font-medium text-danger-ink">
              {error}
            </p>
          )}
        </div>
        <button type="submit" className="btn-primary w-full sm:w-auto" disabled={busy}>
          {busy ? <Spinner label="Checking" /> : 'Continue'}
        </button>
      </form>
    </Card>
  );
}

function Reveal({ id, unlocked, onOpened }: { id: string; unlocked: Unlocked; onOpened: (o: Opened) => void }) {
  const { key, token, status } = unlocked;
  const [passphrase, setPassphrase] = useState('');
  const [errors, setErrors] = useState<Partial<Record<'passphrase' | 'form', string>>>({});
  const [busy, setBusy] = useState(false);
  const [gone, setGone] = useState(false);
  // A one-time secret is deleted when fetched, so keep what came back to retry a wrong passphrase.
  const fetched = useRef<OpenedSecret | null>(null);
  const config = useServerConfig();
  const [needsInteractive, setNeedsInteractive] = useState(false);
  
  // Run motorprint bot detection if human check is required
  useEffect(() => {
    if (!status.requires_human_check) return;
    const detector = createBotDetector({
      onScore: ({ isBot, windows, reasons }) => {
        // Escalate to interactive challenge when:
        // - Signals like teleportClick fire immediately (reasons other than 'motion')
        // - Motion score alone needs multiple windows for confidence (>= 4)
        // Once escalated, stay escalated (don't flip back)
        if (isBot && (windows >= 4 || reasons.some((r) => r !== 'motion'))) {
          setNeedsInteractive(true);
        }
      },
    });
    return () => {
      detector.stop();
    };
  }, [status.requires_human_check]);

  const siteKey = status.requires_human_check && config?.turnstile_site_key ? config.turnstile_site_key : null;
  const humanCheck = useHumanCheck(siteKey, needsInteractive);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (status.has_passphrase && !passphrase) {
      setErrors({ passphrase: 'Enter the passphrase you were given.' });
      return;
    }
    setErrors({});
    setBusy(true);
    try {
      const headers = status.requires_human_check ? await humanCheck.headers() : {};
      fetched.current ??= await api.openSecret(id, token, headers);
      const { encrypted_data, metadata } = fetched.current;
      const ctx = {
        id,
        ttl: metadata.expires_at - metadata.created_at,
        oneTime: metadata.one_time,
        isFile: metadata.is_file,
      };
      let plain: Uint8Array;
      try {
        plain = await crypto.decryptSecret(
          JSON.stringify(encrypted_data),
          key,
          ctx,
          status.has_passphrase ? passphrase : undefined,
        );
      } catch {
        const burned = status.one_time ? ' The secret is already deleted from the server, so keep this tab open while you try again.' : '';
        setErrors(
          status.has_passphrase
            ? { passphrase: `That passphrase is wrong.${burned}` }
            : { form: "This secret couldn't be decrypted. The link may be damaged, or the stored copy was changed." },
        );
        return;
      }
      onOpened(metadata.is_file ? { kind: 'file', file: unpackFile(plain) } : { kind: 'text', text: decodeText(plain) });
    } catch (err) {
      if (err instanceof ApiError && err.notFound) setGone(true);
      else setErrors({ form: err instanceof Error ? err.message : 'Something went wrong. Try again.' });
      if (status.requires_human_check) humanCheck.reset();
    } finally {
      setBusy(false);
    }
  }

  if (gone) return <Gone />;

  const facts = [
    { icon: <Clock aria-hidden className="size-4" />, text: `Deleted ${formatTime(status.expires_at)} at the latest` },
    status.one_time
      ? { icon: <Flame aria-hidden className="size-4" />, text: 'Opens once' }
      : { icon: <Repeat aria-hidden className="size-4" />, text: 'Can be opened more than once' },
    ...(status.has_passphrase ? [{ icon: <KeyRound aria-hidden className="size-4" />, text: 'Passphrase required' }] : []),
  ];

  return (
    <Card>
      <PageHead
        title={status.is_file ? 'Someone sent you a file' : 'Someone sent you a secret'}
        scene={<IsoScene state={busy ? 'unlocking' : 'locked'} item={status.is_file ? 'file' : 'text'} />}
      >
        {status.one_time
          ? "You can open it once. It's deleted from the server as soon as you do, so have somewhere ready to save it."
          : 'It stays available until it expires. Your browser decrypts it; the server never sees the content.'}
      </PageHead>
      <form onSubmit={submit} noValidate className="mt-6 space-y-6">
        <Facts items={facts} />
        {status.has_passphrase && (
          <PasswordInput
            label="Passphrase"
            value={passphrase}
            onChange={setPassphrase}
            error={errors.passphrase}
            autoComplete="off"
            hint="The sender should have given you this separately."
          />
        )}
        {status.requires_human_check && humanCheck.element}
        {errors.form && <Alert tone="danger" title="Couldn't open the secret">{errors.form}</Alert>}
        <button type="submit" className="btn-primary w-full sm:w-auto" disabled={busy}>
          {busy ? <Spinner label="Decrypting" /> : status.is_file ? 'Decrypt and download' : 'Show secret'}
        </button>
      </form>
    </Card>
  );
}

export function openedNotice(opened: Opened, status: { one_time: boolean; expires_at: number }) {
  return status.one_time ? (
    <Alert tone="warning" title="Deleted from the server">
      {opened.kind === 'file'
        ? "Save the file now. Reloading this page won't bring it back."
        : "Copy it now. Reloading this page won't bring it back."}
    </Alert>
  ) : (
    <Alert tone="info">This secret can be opened again until {formatTime(status.expires_at)}.</Alert>
  );
}

/** Wall-clock deadline + interval/visibility ticks so backgrounded tabs still clear on time. */
function useRevealClearTimer(onClear: () => void) {
  const deadlineRef = useRef(Date.now() + REVEAL_CLEAR_MS);
  const onClearRef = useRef(onClear);
  onClearRef.current = onClear;
  const firedRef = useRef(false);
  const [remainingMs, setRemainingMs] = useState(() => Math.max(0, deadlineRef.current - Date.now()));

  useEffect(() => {
    const fire = () => {
      if (firedRef.current) return;
      firedRef.current = true;
      onClearRef.current();
    };
    const tick = () => {
      const left = deadlineRef.current - Date.now();
      if (left <= 0) {
        setRemainingMs(0);
        fire();
        return;
      }
      setRemainingMs(left);
    };
    tick();
    const id = window.setInterval(tick, 1000);
    document.addEventListener('visibilitychange', tick);
    return () => {
      window.clearInterval(id);
      document.removeEventListener('visibilitychange', tick);
    };
  }, []);

  return {
    remainingMs,
    clearNow: () => {
      if (firedRef.current) return;
      firedRef.current = true;
      onClearRef.current();
    },
  };
}

export function Revealed({
  opened,
  notice,
  title,
  scene = 'revealed',
  onClear,
}: {
  opened: Opened;
  notice: ReactNode;
  title?: string;
  scene?: SceneState;
  onClear: () => void;
}) {
  const { copy, copied } = useCopy();
  const { remainingMs, clearNow } = useRevealClearTimer(onClear);
  const downloaded = useRef(false);
  useEffect(() => {
    if (opened.kind === 'file' && !downloaded.current) {
      downloaded.current = true;
      downloadFile(opened.file);
    }
  }, [opened]);

  return (
    <Card>
      <PageHead
        focus
        title={title ?? (opened.kind === 'file' ? 'Your file is decrypted' : 'Your secret')}
        scene={<IsoScene state={scene} item={opened.kind} />}
      />
      <div className="mt-6 space-y-6">
        {notice}
        {opened.kind === 'text' ? (
          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <span id="secret-label" className="text-sm font-medium">
                Secret
              </span>
              <button type="button" className="btn-secondary min-h-8 px-3 py-1" onClick={() => copy(opened.text, 'secret')}>
                {copied === 'secret' ? <Check aria-hidden className="size-4" /> : <Copy aria-hidden className="size-4" />}
                {copied === 'secret' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre
              aria-labelledby="secret-label"
              tabIndex={0}
              data-testid="secret-text"
              className="max-h-96 overflow-auto rounded-md border border-line-strong bg-mono-100 p-3 font-mono text-sm leading-6 break-words whitespace-pre-wrap"
            >
              {opened.text}
            </pre>
            <span aria-live="polite" className="sr-only">
              {copied === 'secret' ? 'Secret copied' : ''}
            </span>
          </div>
        ) : (
          <div className="flex flex-col gap-4 rounded-md border border-line-strong p-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <p className="truncate font-medium" data-testid="file-name">
                {opened.file.name}
              </p>
              <p className="text-sm text-ink-subtle">{formatBytes(opened.file.bytes.length)}</p>
            </div>
            <button type="button" className="btn-primary" onClick={() => downloadFile(opened.file)}>
              <Download aria-hidden className="size-4" />
              Download again
            </button>
          </div>
        )}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-sm text-ink-subtle" data-testid="clear-countdown" aria-live="polite">
            {formatClearCountdown(remainingMs)}
          </p>
          <button type="button" className="btn-secondary min-h-8 px-3 py-1" data-testid="clear-now" onClick={clearNow}>
            Clear now
          </button>
        </div>
        <p className="text-sm text-ink-subtle">
          Want to send one back?{' '}
          <Link to="/" className="link">
            Send a secret
          </Link>
        </p>
      </div>
    </Card>
  );
}

export function Cleared({ oneTime }: { oneTime: boolean }) {
  return (
    <Card>
      <PageHead focus title="Cleared from this tab" scene={<IsoScene state="burned" />}>
        The secret was cleared from this tab for safety.
        {oneTime ? " It's already deleted from the server and can't be opened again." : ''}
      </PageHead>
      <p className="mt-6 text-sm text-ink-subtle" data-testid="cleared-message">
        Nothing from the decrypted secret remains on this page.
      </p>
      <Link to="/" className="btn-secondary mt-4">
        Send a secret
      </Link>
    </Card>
  );
}

export function Gone({ kind = 'secret' }: { kind?: 'secret' | 'request' }) {
  const reasons =
    kind === 'secret'
      ? [
          ['It was already opened.', 'Secrets set to open once are deleted the moment someone reads them.'],
          ['It expired.', 'Every secret is deleted after 1 hour, 1 day or 1 week, whichever the sender picked.'],
          ['The link is incomplete.', 'Check you copied the whole link, including everything after the #.'],
        ]
      : [
          ['It was already answered.', 'Each request link accepts one reply.'],
          ['It expired or was cancelled.', 'The person who made it can create a new one.'],
          ['The link is incomplete.', 'Check you copied the whole link.'],
        ];
  return (
    <Card>
      <PageHead
        focus
        title={kind === 'secret' ? 'This secret is no longer here' : 'This request link no longer works'}
        scene={<IsoScene state="burned" />}
      >
        Nothing is stored for this link. Usually that's because:
      </PageHead>
      <ul className="mt-4 space-y-3">
        {reasons.map(([title, body]) => (
          <li key={title} className="border-l-2 border-line-strong pl-3">
            <p className="font-medium">{title}</p>
            <p className="text-sm text-ink-subtle">{body}</p>
          </li>
        ))}
      </ul>
      <p className="mt-6 text-ink-subtle">
        {kind === 'secret' ? 'Ask the sender to create a new one.' : 'Ask for a new request link.'}
      </p>
      <Link to="/" className="btn-secondary mt-4">
        Send a secret
      </Link>
    </Card>
  );
}
