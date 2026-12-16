import { useState, type FormEvent } from 'react';
import { Link, useLoaderData, type LoaderFunctionArgs } from 'react-router';
import { api, ApiError, type RequestStatus } from '../lib/api';
import { crypto } from '../lib/crypto';
import { encodeText } from '../lib/envelope';
import { forgetFragment, takeFragment } from '../lib/fragment';
import { formatTime, groupFingerprint, safetyCode } from '../lib/format';
import { SecretTextarea } from '../components/SecretInput';
import { IsoScene } from '../components/IsoScene';
import { Alert, Card, PageHead, Spinner } from '../components/ui';
import { Gone } from './Open';

type Problem = 'missing' | 'outdated' | 'damaged';
type LoaderData =
  | { id: string; status: RequestStatus; fingerprint: string; token: string; matches: boolean }
  | { id: string; problem: Problem }
  | { id: string; gone: true };

export async function mcpCollectLoader({ params, request }: LoaderFunctionArgs): Promise<LoaderData> {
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

export default function McpCollectPage() {
  const data = useLoaderData() as LoaderData;
  const [sent, setSent] = useState(false);
  if (sent) {
    return (
      <Card>
        <PageHead focus title="Secret submitted" scene={<IsoScene state="sealed" />}>
          The ciphertext is on the server. The agent that created this request can collect it once.
          This path is not zero-knowledge.
        </PageHead>
        <Link to="/" className="btn-secondary mt-6">
          Back to Quantum Share
        </Link>
      </Card>
    );
  }
  if ('problem' in data) {
    return (
      <Card>
        <PageHead focus title="Incomplete collect link" scene={<IsoScene state="burned" />}>
          This MCP collect link is missing or damaged. Ask for a new form URL from the agent.
        </PageHead>
      </Card>
    );
  }
  if ('gone' in data || data.status.fulfilled) return <Gone kind="request" />;
  if (!data.matches) {
    return (
      <Card>
        <PageHead focus title="Key mismatch" scene={<IsoScene state="burned" />}>
          The server's public key does not match this link. Do not send anything.
        </PageHead>
      </Card>
    );
  }
  return (
    <CollectForm
      id={data.id}
      status={data.status}
      fingerprint={data.fingerprint}
      token={data.token}
      onSent={() => {
        forgetFragment(window.location.pathname);
        setSent(true);
      }}
    />
  );
}

function CollectForm({
  id,
  status,
  fingerprint,
  token,
  onSent,
}: {
  id: string;
  status: RequestStatus;
  fingerprint: string;
  token: string;
  onSent: () => void;
}) {
  const [text, setText] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e?: FormEvent) {
    e?.preventDefault();
    if (busy) return;
    if (!text.trim()) {
      setError('Enter the secret to send.');
      return;
    }
    try {
      setBusy(true);
      setError(null);
      const data = encodeText(text);
      const encrypted = await crypto.encryptReply(data, status.public_key, id, false);
      data.fill(0);
      await api.reply(id, token, { encrypted_data: JSON.parse(encrypted), is_file: false });
      onSent();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not send. Try again.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <PageHead title="Send a secret to an agent" scene={<IsoScene state={busy ? 'sealing' : 'idle'} />}>
        This form is for the hosted MCP remote-collect path. It is <strong>not zero-knowledge</strong>:
        the Quantum Share server holds a decryption key and will decrypt your reply in memory once for
        the OAuth user who created the request. Prefer local <code className="font-mono text-sm">qshare mcp</code>{' '}
        when keys must stay on the requester's machine.
      </PageHead>
      <div className="mt-4 rounded-md border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-950">
        NOT zero-knowledge · single read · expires {formatTime(status.expires_at)} · fingerprint{' '}
        <span className="font-mono">{groupFingerprint(fingerprint)}</span> (safety {safetyCode(fingerprint)})
      </div>
      <form onSubmit={submit} noValidate className="mt-6 space-y-6">
        <SecretTextarea value={text} onChange={setText} onSubmit={submit} />
        {error && <Alert tone="danger" title="Couldn't send">{error}</Alert>}
        <div className="flex flex-col-reverse gap-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-sm text-ink-subtle">
            Looking for zero-knowledge sharing?{' '}
            <Link to="/" className="link">
              Use the normal share form
            </Link>
            .
          </p>
          <button type="submit" className="btn-primary w-full sm:w-auto" disabled={busy}>
            {busy ? <Spinner label="Encrypting…" /> : 'Send encrypted secret'}
          </button>
        </div>
      </form>
    </Card>
  );
}
