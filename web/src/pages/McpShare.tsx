import { useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { api, ApiError, type Expiration } from '../lib/api';
import { crypto } from '../lib/crypto';
import { encodeText } from '../lib/envelope';
import { formatTime, secretLink } from '../lib/format';
import { SecretTextarea } from '../components/SecretInput';
import { useHumanCheck, useServerConfig } from '../components/HumanCheck';
import { IsoScene } from '../components/IsoScene';
import { Alert, Card, Checkbox, CopyField, ExpiryPicker, PageHead, PasswordInput, Spinner } from '../components/ui';

const ALLOWED: Expiration[] = [3600, 86_400, 604_800];

function expiryFromQuery(raw: string | null): Expiration {
  if (raw === '1d') return 86_400;
  if (raw === '1w') return 604_800;
  return 3600;
}

interface Created {
  id: string;
  key: string;
  expiresAt: number;
  hasPassphrase: boolean;
}

export default function McpSharePage() {
  const [params] = useSearchParams();
  const initialExpiry = useMemo(() => expiryFromQuery(params.get('expiry')), [params]);
  const [created, setCreated] = useState<Created | null>(null);
  if (created) {
    return (
      <Card>
        <PageHead focus title="Share link ready" scene={<IsoScene state="sealed" />}>
          Encrypted in this browser. The Quantum Share server never saw the plaintext or the key after #.
          Copy the link below and send it yourself — the agent does not receive it.
        </PageHead>
        <div className="mt-6 space-y-4">
          <CopyField label="One-time link" value={secretLink(created.id, created.key)} />
          <p className="text-sm text-ink-subtle">
            Expires {formatTime(created.expiresAt)}
            {created.hasPassphrase ? '. A passphrase is required to open it.' : '.'}
          </p>
        </div>
      </Card>
    );
  }
  return <ShareForm initialExpiry={initialExpiry} onCreated={setCreated} />;
}

function ShareForm({
  initialExpiry,
  onCreated,
}: {
  initialExpiry: Expiration;
  onCreated: (c: Created) => void;
}) {
  const [text, setText] = useState('');
  const [expiration, setExpiration] = useState<Expiration>(
    ALLOWED.includes(initialExpiry) ? initialExpiry : 3600,
  );
  const [usePassphrase, setUsePassphrase] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const config = useServerConfig();
  const human = useHumanCheck(config?.turnstile_site_key);

  async function submit(e?: FormEvent) {
    e?.preventDefault();
    if (busy) return;
    if (!text.trim()) {
      setError('Enter the secret in this form — never in chat.');
      return;
    }
    if (usePassphrase && !passphrase) {
      setError('Enter a passphrase, or untick the option.');
      return;
    }
    try {
      setBusy(true);
      setError(null);
      const data = encodeText(text);
      const id = await crypto.generateId();
      const sealed = await crypto.encryptSecret(
        data,
        { id, ttl: expiration, oneTime: true, isFile: false },
        usePassphrase ? passphrase : undefined,
      );
      data.fill(0);
      const res = await api
        .createSecret(
          {
            id,
            retrieval_token_hash: sealed.tokenHash,
            encrypted_data: JSON.parse(sealed.encrypted),
            expiration,
            one_time: true,
            is_file: false,
          },
          await human.headers(),
        )
        .finally(human.reset);
      onCreated({
        id: res.id,
        key: sealed.key,
        expiresAt: res.expires_at,
        hasPassphrase: usePassphrase,
      });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not create the link. Try again.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <PageHead title="Share a secret for MCP" scene={<IsoScene state={busy ? 'sealing' : 'idle'} />}>
        Zero-knowledge share form for the hosted MCP connector. Type the secret here; it is encrypted
        in this browser before upload. The agent never receives the plaintext or the link key.
      </PageHead>
      <form onSubmit={submit} noValidate className="mt-6 space-y-6">
        <SecretTextarea value={text} onChange={setText} onSubmit={submit} />
        <ExpiryPicker value={expiration} onChange={setExpiration} />
        <Checkbox
          checked={usePassphrase}
          onChange={setUsePassphrase}
          label="Require a passphrase"
          hint="Share the passphrase separately from the link."
        />
        {usePassphrase && (
          <PasswordInput label="Passphrase" value={passphrase} onChange={setPassphrase} />
        )}
        {human.element}
        {error && <Alert tone="danger" title="Couldn't share">{error}</Alert>}
        <div className="flex flex-col-reverse gap-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-sm text-ink-subtle">
            Prefer keys only on your machine? Use local{' '}
            <Link to="/how-it-works" className="link">
              qshare mcp
            </Link>
            .
          </p>
          <button type="submit" className="btn-primary w-full sm:w-auto" disabled={busy}>
            {busy ? <Spinner label="Encrypting…" /> : 'Create one-time link'}
          </button>
        </div>
      </form>
    </Card>
  );
}
