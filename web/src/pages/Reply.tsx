import { useEffect, useState, type FormEvent } from 'react';
import { Link, useLoaderData, type LoaderFunctionArgs } from 'react-router';
import { api, ApiError, type RequestStatus } from '../lib/api';
import { crypto } from '../lib/crypto';
import { encodeText, packFile } from '../lib/envelope';
import { forgetFragment, takeFragment } from '../lib/fragment';
import { formatTime, groupFingerprint, safetyCode } from '../lib/format';
import { slackTokenRejection } from '../lib/slack';
import { FileDrop, SecretTextarea } from '../components/SecretInput';
import { IsoScene } from '../components/IsoScene';
import { Alert, Card, Checkbox, PageHead, PasswordInput, Spinner } from '../components/ui';
import { Gone } from './Open';

type Problem = 'missing' | 'outdated' | 'damaged';
type LoaderData =
  | { id: string; status: RequestStatus; fingerprint: string; token: string; matches: boolean }
  | { id: string; problem: Problem }
  | { id: string; gone: true };

/**
 * The fingerprint after `#` does two jobs: it checks the key the server hands out, and the
 * token that lets this browser see the request is derived from it.
 */
export async function replyLoader({ params, request }: LoaderFunctionArgs): Promise<LoaderData> {
  const id = params.id!;
  const fragment = takeFragment(new URL(request.url).pathname);
  if (!fragment) return { id, problem: 'missing' };
  if (await crypto.isLegacyFingerprint(fragment)) return { id, problem: 'outdated' };
  let fingerprint: string;
  try {
    fingerprint = await crypto.normalizeFingerprint(fragment);
  } catch {
    return { id, problem: 'damaged' };
  }
  const token = await crypto.replyToken(fingerprint);
  try {
    const status = await api.requestStatus(id, token);
    const matches = (await crypto.fingerprint(status.public_key)) === fingerprint;
    return { id, status, fingerprint, token, matches };
  } catch (err) {
    if (err instanceof ApiError && err.notFound) return { id, gone: true };
    throw err;
  }
}

export default function ReplyPage() {
  const data = useLoaderData() as LoaderData;
  const [sent, setSent] = useState(false);
  if (sent) return <Sent />;
  if ('problem' in data) return <BadLink problem={data.problem} />;
  if ('gone' in data || data.status.fulfilled) return <Gone kind="request" />;
  return (
    <ReplyForm
      key={data.id}
      id={data.id}
      status={data.status}
      fingerprint={data.fingerprint}
      token={data.token}
      matches={data.matches}
      onSent={() => {
        forgetFragment(window.location.pathname);
        setSent(true);
      }}
    />
  );
}

function BadLink({ problem }: { problem: Problem }) {
  const text: Record<Problem, [string, string]> = {
    missing: [
      'This request link is incomplete',
      "The part after the # is missing. It identifies the person's key, so without it we can't check who you'd be sending to. Ask them to send the whole link again.",
    ],
    damaged: [
      'This request link is damaged',
      "The part after the # isn't a key fingerprint. Check you copied the whole link, or ask for it again.",
    ],
    outdated: [
      'This request link is from an older version',
      'Quantum Share now uses stronger request keys and longer fingerprints, and links made before that no longer accept replies. Ask the person to create a new request link.',
    ],
  };
  const [title, body] = text[problem];
  return (
    <Card>
      <PageHead focus title={title} scene={<IsoScene state="burned" />}>
        {body}
      </PageHead>
      <Link to="/" className="btn-secondary mt-6">
        Send a secret
      </Link>
    </Card>
  );
}

function ReplyForm({
  id,
  status,
  fingerprint,
  token,
  matches,
  onSent,
}: {
  id: string;
  status: RequestStatus;
  fingerprint: string;
  token: string;
  matches: boolean;
  onSent: () => void;
}) {
  const [mode, setMode] = useState<'text' | 'file'>('text');
  const [text, setText] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [usePassphrase, setUsePassphrase] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [errors, setErrors] = useState<Partial<Record<'content' | 'passphrase' | 'form', string>>>({});
  const [busy, setBusy] = useState(false);
  const safetyCodeValue = safetyCode(fingerprint);
  
  // Extract and clear slack_token and slack_recipient from URL immediately (before any other state)
  const [slackInfo] = useState<{ token: string; recipient?: string } | null>(() => {
    const params = new URLSearchParams(window.location.search);
    const slackTok = params.get('slack_token');
    const recipient = params.get('slack_recipient');
    if (slackTok || recipient) {
      // Strip Slack params from URL before anything else
      params.delete('slack_token');
      params.delete('slack_recipient');
      const newUrl = `${window.location.pathname}${params.toString() ? '?' + params.toString() : ''}${window.location.hash}`;
      window.history.replaceState({}, '', newUrl);
    }
    return slackTok ? { token: slackTok, recipient: recipient || undefined } : null;
  });

  useEffect(() => setErrors({}), [mode]);

  async function submit(e?: FormEvent) {
    e?.preventDefault();
    if (busy || !matches) return;
    const next: typeof errors = {};
    if (mode === 'text' && !text.trim()) next.content = 'Enter the text you want to send.';
    if (mode === 'file' && !file) next.content = errors.content ?? 'Choose a file to send.';
    if (usePassphrase && !passphrase) next.passphrase = 'Enter a passphrase, or untick the option above.';
    setErrors(next);
    if (Object.keys(next).length) return;

    setBusy(true);
    try {
      const data = mode === 'file' ? await packFile(file!) : encodeText(text);
      const isFile = mode === 'file';
      const encrypted = await crypto.encryptReply(data, status.public_key, id, isFile, usePassphrase ? passphrase : undefined);
      data.fill(0);
      const headers = slackInfo?.token ? { 'x-slack-token': slackInfo.token } : undefined;
      await api.reply(id, token, { encrypted_data: JSON.parse(encrypted), is_file: isFile }, headers);
      onSent();
    } catch (err) {
      const rejected = slackInfo ? slackTokenRejection(err) : null;
      if (rejected) {
        window.location.href = `/expired?reason=${rejected}`;
        return;
      }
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
        {slackInfo?.recipient ? (
          <>@{slackInfo.recipient} is ready to receive your secret. What you enter is encrypted in your browser.
          Only their browser can decrypt it. The link accepts one reply and works until {formatTime(status.expires_at)}.</>
        ) : (
          <>What you enter is encrypted in your browser for the person who sent you this link. Only their browser can
          decrypt it. The link accepts one reply and works until {formatTime(status.expires_at)}.</>
        )}
      </PageHead>

      <div className="mt-6 space-y-4">
        {slackInfo && (
          <div className="rounded-md border border-line-strong bg-mono-50 dark:bg-mono-900/20 p-4">
            <div className="text-sm font-medium text-ink mb-1">Safety code</div>
            <div className="font-mono text-2xl font-bold text-primary tracking-wider">{safetyCodeValue}</div>
            <p className="text-xs text-ink-subtle mt-2">
              The recipient should see this same code. If theirs is different, the link was tampered with.
            </p>
          </div>
        )}
        <div data-testid={`fingerprint-${matches ? 'match' : 'mismatch'}`}>
          {matches ? (
            <Alert tone="success" title="Key fingerprint matches">
              <span className="font-mono">{groupFingerprint(fingerprint)}</span>. If they told you their fingerprint, it
              should be the same.
            </Alert>
          ) : (
            <Alert tone="danger" title="This link has been changed">
              The key on the server doesn't match the fingerprint in the link, so sending is turned off. Ask for a new
              link.
            </Alert>
          )}
        </div>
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
        <button type="submit" className="btn-primary w-full sm:w-auto" disabled={busy || !matches}>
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
