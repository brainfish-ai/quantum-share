import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useLoaderData, useLocation, type LoaderFunctionArgs } from 'react-router';
import { Check, Clock, Copy, Download, Flame, KeyRound, Repeat } from 'lucide-react';
import { api, ApiError, type SecretStatus } from '../lib/api';
import { crypto } from '../lib/crypto';
import { decodeText, downloadFile, formatBytes, unpackFile, type FilePayload } from '../lib/envelope';
import { formatTime } from '../lib/format';
import { IsoScene, type SceneState } from '../components/IsoScene';
import { Alert, Card, Facts, PageHead, PasswordInput, Spinner, useCopy } from '../components/ui';

type LoaderData = { id: string; status: SecretStatus } | { id: string; gone: true };

export async function openLoader({ params }: LoaderFunctionArgs): Promise<LoaderData> {
  const id = params.id!;
  try {
    return { id, status: await api.secretStatus(id) };
  } catch (err) {
    if (err instanceof ApiError && err.notFound) return { id, gone: true };
    throw err;
  }
}

export type Opened = { kind: 'text'; text: string } | { kind: 'file'; file: FilePayload };

export default function OpenPage() {
  const data = useLoaderData() as LoaderData;
  const [opened, setOpened] = useState<{ value: Opened; status: SecretStatus } | null>(null);
  if (opened)
    return (
      <Revealed
        opened={opened.value}
        notice={openedNotice(opened.value, opened.status)}
        scene={opened.status.one_time ? 'burning' : 'revealed'}
      />
    );
  if ('gone' in data) return <Gone />;
  if (data.status.mode !== 'classic') return <Gone />;
  return <Reveal key={data.id} id={data.id} status={data.status} onOpened={(value) => setOpened({ value, status: data.status })} />;
}

function Reveal({ id, status, onOpened }: { id: string; status: SecretStatus; onOpened: (o: Opened) => void }) {
  const { hash } = useLocation();
  const linkKey = decodeURIComponent(hash.replace(/^#/, ''));
  const [key, setKey] = useState(linkKey);
  const [passphrase, setPassphrase] = useState('');
  const [errors, setErrors] = useState<Partial<Record<'key' | 'passphrase' | 'form', string>>>({});
  const [busy, setBusy] = useState(false);
  const [gone, setGone] = useState(false);
  // A one-time secret is deleted when fetched, so keep the ciphertext to retry a wrong key or passphrase.
  const ciphertext = useRef<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const next: typeof errors = {};
    if (!key.trim()) next.key = 'Enter the decryption key you were sent.';
    if (status.has_passphrase && !passphrase) next.passphrase = 'Enter the passphrase you were given.';
    setErrors(next);
    if (Object.keys(next).length) return;

    setBusy(true);
    try {
      if (!ciphertext.current) {
        const res = await api.openSecret(id);
        ciphertext.current = JSON.stringify(res.encrypted_data);
      }
      let plain: Uint8Array;
      try {
        plain = await crypto.decryptClassic(ciphertext.current, key.trim(), status.has_passphrase ? passphrase : undefined);
      } catch {
        const burned = status.one_time ? ' The secret is already deleted from the server, so keep this tab open while you try again.' : '';
        setErrors(
          status.has_passphrase
            ? { passphrase: `That passphrase or key is wrong.${burned}` }
            : { key: `That key doesn't open this secret. Check you copied all of it.${burned}` },
        );
        return;
      }
      onOpened(status.is_file ? { kind: 'file', file: unpackFile(plain) } : { kind: 'text', text: decodeText(plain) });
    } catch (err) {
      if (err instanceof ApiError && err.notFound) setGone(true);
      else setErrors({ form: err instanceof Error ? err.message : 'Something went wrong. Try again.' });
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
        {!linkKey && (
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
              aria-invalid={errors.key ? true : undefined}
              aria-describedby={errors.key ? 'key-error' : 'key-hint'}
            />
            {errors.key ? (
              <p id="key-error" className="mt-1.5 text-sm font-medium text-danger-ink">
                {errors.key}
              </p>
            ) : (
              <p id="key-hint" className="hint">
                This link has no key in it. The sender should have sent it separately.
              </p>
            )}
          </div>
        )}
        {linkKey && errors.key && <Alert tone="danger">{errors.key}</Alert>}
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

export function Revealed({
  opened,
  notice,
  title,
  scene = 'revealed',
}: {
  opened: Opened;
  notice: ReactNode;
  title?: string;
  scene?: SceneState;
}) {
  const { copy, copied } = useCopy();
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
