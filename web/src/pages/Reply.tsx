import { useEffect, useState, type FormEvent } from 'react';
import { Link, useLoaderData, useLocation, type LoaderFunctionArgs } from 'react-router';
import { api, ApiError, type RequestStatus } from '../lib/api';
import { crypto } from '../lib/crypto';
import { encodeText, packFile } from '../lib/envelope';
import { formatTime, groupFingerprint } from '../lib/format';
import { FileDrop, SecretTextarea } from '../components/SecretInput';
import { IsoScene } from '../components/IsoScene';
import { Alert, Card, Checkbox, PageHead, PasswordInput, Spinner } from '../components/ui';
import { Gone } from './Open';

type LoaderData = { id: string; status: RequestStatus; fingerprint: string } | { id: string; gone: true };

export async function replyLoader({ params }: LoaderFunctionArgs): Promise<LoaderData> {
  const id = params.id!;
  try {
    const status = await api.requestStatus(id);
    return { id, status, fingerprint: await crypto.fingerprint(status.public_key) };
  } catch (err) {
    if (err instanceof ApiError && err.notFound) return { id, gone: true };
    throw err;
  }
}

type Check = 'match' | 'mismatch' | 'missing';

export default function ReplyPage() {
  const data = useLoaderData() as LoaderData;
  const [sent, setSent] = useState(false);
  if (sent) return <Sent />;
  if ('gone' in data || data.status.fulfilled) return <Gone kind="request" />;
  return <ReplyForm key={data.id} id={data.id} status={data.status} fingerprint={data.fingerprint} onSent={() => setSent(true)} />;
}

function ReplyForm({
  id,
  status,
  fingerprint,
  onSent,
}: {
  id: string;
  status: RequestStatus;
  fingerprint: string;
  onSent: () => void;
}) {
  const { hash } = useLocation();
  const expected = hash.replace(/^#/, '').toLowerCase();
  const check: Check = !expected ? 'missing' : expected === fingerprint ? 'match' : 'mismatch';

  const [mode, setMode] = useState<'text' | 'file'>('text');
  const [text, setText] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [usePassphrase, setUsePassphrase] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [errors, setErrors] = useState<Partial<Record<'content' | 'passphrase' | 'form', string>>>({});
  const [busy, setBusy] = useState(false);

  useEffect(() => setErrors({}), [mode]);

  async function submit(e?: FormEvent) {
    e?.preventDefault();
    if (busy || check === 'mismatch') return;
    const next: typeof errors = {};
    if (mode === 'text' && !text.trim()) next.content = 'Enter the text you want to send.';
    if (mode === 'file' && !file) next.content = errors.content ?? 'Choose a file to send.';
    if (usePassphrase && !passphrase) next.passphrase = 'Enter a passphrase, or untick the option above.';
    setErrors(next);
    if (Object.keys(next).length) return;

    setBusy(true);
    try {
      const data = mode === 'file' ? await packFile(file!) : encodeText(text);
      const encrypted = await crypto.encryptPqc(data, status.public_key, usePassphrase ? passphrase : undefined);
      await api.reply(id, { encrypted_data: JSON.parse(encrypted), is_file: mode === 'file' });
      onSent();
    } catch (err) {
      setErrors({ form: err instanceof Error ? err.message : 'Something went wrong. Try again.' });
    } finally {
      setBusy(false);
    }
  }

  const tab = (active: boolean) =>
    `flex-1 cursor-pointer rounded-md px-3 py-1.5 text-sm font-medium transition-colors duration-150 ${
      active ? 'border border-line-strong bg-surface text-ink shadow-brand' : 'border border-transparent text-ink-subtle hover:text-ink'
    }`;

  return (
    <Card>
      <PageHead title="Someone asked you for a secret" scene={<IsoScene state={busy ? 'sealing' : 'idle'} item={mode} />}>
        What you enter is encrypted in your browser for the person who sent you this link. Only their browser can
        decrypt it. The link accepts one reply and works until {formatTime(status.expires_at)}.
      </PageHead>

      <div className="mt-6" data-testid={`fingerprint-${check}`}>
        {check === 'match' && (
          <Alert tone="success" title="Key fingerprint matches">
            <span className="font-mono">{groupFingerprint(fingerprint)}</span>. If they told you their fingerprint, it
            should be the same.
          </Alert>
        )}
        {check === 'mismatch' && (
          <Alert tone="danger" title="This link has been changed">
            The key on the server doesn't match the fingerprint in the link, so sending is turned off. Ask for a new
            link.
          </Alert>
        )}
        {check === 'missing' && (
          <Alert tone="warning" title="This link has no fingerprint">
            We can't check the key, so only send if you trust where the link came from. Key fingerprint:{' '}
            <span className="font-mono">{groupFingerprint(fingerprint)}</span>
          </Alert>
        )}
      </div>

      <form onSubmit={submit} noValidate className="mt-6 space-y-6">
        <div className="flex gap-1 rounded-lg bg-muted p-1 sm:w-64" role="group" aria-label="What to send">
          <button type="button" className={tab(mode === 'text')} aria-pressed={mode === 'text'} onClick={() => setMode('text')}>
            Text
          </button>
          <button type="button" className={tab(mode === 'file')} aria-pressed={mode === 'file'} onClick={() => setMode('file')}>
            File
          </button>
        </div>
        {mode === 'text' ? (
          <SecretTextarea value={text} onChange={setText} onSubmit={submit} error={errors.content} />
        ) : (
          <FileDrop
            file={file}
            error={errors.content}
            onChange={(f, error) => {
              setFile(f);
              setErrors((prev) => ({ ...prev, content: error }));
            }}
          />
        )}
        <div className="space-y-4">
          <Checkbox
            checked={usePassphrase}
            onChange={setUsePassphrase}
            label="Also require a passphrase"
            hint="Optional. They'll need it as well as their key. Tell it to them another way."
          />
          {usePassphrase && (
            <div className="pl-8">
              <PasswordInput label="Passphrase" value={passphrase} onChange={setPassphrase} error={errors.passphrase} autoFocus />
            </div>
          )}
        </div>
        {errors.form && <Alert tone="danger" title="Couldn't send">{errors.form}</Alert>}
        <button type="submit" className="btn-primary w-full sm:w-auto" disabled={busy || check === 'mismatch'}>
          {busy ? <Spinner label="Encrypting" /> : 'Encrypt and send'}
        </button>
      </form>
    </Card>
  );
}

function Sent() {
  return (
    <Card>
      <PageHead focus title="Sent" scene={<IsoScene state="sent" />}>
        Your reply is encrypted and waiting for them. Only the browser that made the request can open it, and it's
        deleted once they do. You can close this page.
      </PageHead>
      <Link to="/" className="btn-secondary mt-6">
        Send a secret
      </Link>
    </Card>
  );
}
