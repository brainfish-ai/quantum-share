import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { Clock, Flame, KeyRound, Repeat } from 'lucide-react';
import { api, ApiError, type Expiration } from '../lib/api';
import { crypto } from '../lib/crypto';
import { encodeText, packFile } from '../lib/envelope';
import { formatTime, secretLink } from '../lib/format';
import { FileDrop, SecretTextarea } from '../components/SecretInput';
import { Alert, Card, Checkbox, CopyField, ExpiryPicker, Facts, Heading, PasswordInput, Spinner } from '../components/ui';

type Mode = 'text' | 'file';

interface Created {
  id: string;
  key: string;
  expiresAt: number;
  oneTime: boolean;
  hasPassphrase: boolean;
  isFile: boolean;
}

export default function CreatePage({ mode }: { mode: Mode }) {
  const [created, setCreated] = useState<Created | null>(null);
  if (created) return <Result created={created} onReset={() => setCreated(null)} />;
  return <CreateForm key={mode} mode={mode} onCreated={setCreated} />;
}

function ModeTabs({ mode }: { mode: Mode }) {
  const tab = (active: boolean) =>
    `flex-1 rounded-md px-3 py-1.5 text-center text-sm font-medium transition-colors duration-150 ${
      active ? 'bg-surface text-ink shadow-brand border border-line-strong' : 'border border-transparent text-ink-subtle hover:text-ink'
    }`;
  return (
    <nav aria-label="What to send" className="flex gap-1 rounded-lg bg-muted p-1 sm:w-64">
      <Link to="/" className={tab(mode === 'text')} aria-current={mode === 'text' ? 'page' : undefined}>
        Text
      </Link>
      <Link to="/upload" className={tab(mode === 'file')} aria-current={mode === 'file' ? 'page' : undefined}>
        File
      </Link>
    </nav>
  );
}

type Errors = Partial<Record<'content' | 'passphrase' | 'form', string>>;

function CreateForm({ mode, onCreated }: { mode: Mode; onCreated: (c: Created) => void }) {
  const [text, setText] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [expiration, setExpiration] = useState<Expiration>(3600);
  const [oneTime, setOneTime] = useState(true);
  const [usePassphrase, setUsePassphrase] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [errors, setErrors] = useState<Errors>({});
  const [busy, setBusy] = useState<null | 'encrypting' | 'uploading'>(null);

  async function submit(e?: FormEvent) {
    e?.preventDefault();
    if (busy) return;
    const next: Errors = {};
    if (mode === 'text' && !text.trim()) next.content = 'Enter the text you want to share.';
    if (mode === 'file' && !file && !errors.content) next.content = 'Choose a file to share.';
    if (mode === 'file' && errors.content && !file) next.content = errors.content;
    if (usePassphrase && !passphrase) next.passphrase = 'Enter a passphrase, or untick the option above.';
    setErrors(next);
    if (Object.keys(next).length) return;

    try {
      setBusy('encrypting');
      const data = mode === 'file' ? await packFile(file!) : encodeText(text);
      const pass = usePassphrase ? passphrase : undefined;
      const { encrypted, key } = await crypto.encryptClassic(data, pass);
      setBusy('uploading');
      const res = await api.createSecret({
        encrypted_data: JSON.parse(encrypted),
        expiration,
        one_time: oneTime,
        is_file: mode === 'file',
      });
      onCreated({
        id: res.id,
        key,
        expiresAt: res.expires_at,
        oneTime: res.one_time,
        hasPassphrase: !!pass,
        isFile: mode === 'file',
      });
    } catch (err) {
      setErrors({ form: err instanceof ApiError ? err.message : 'Encryption failed. Reload the page and try again.' });
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card>
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <Heading>{mode === 'text' ? 'Send a secret' : 'Send a file'}</Heading>
          <p className="mt-2 text-ink-subtle">
            Encrypted in your browser. The server only stores ciphertext it can't read.
          </p>
        </div>
      </div>
      <form onSubmit={submit} noValidate className="mt-6 space-y-6">
        <ModeTabs mode={mode} />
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

        <ExpiryPicker value={expiration} onChange={setExpiration} />

        <div className="space-y-4">
          <Checkbox
            checked={oneTime}
            onChange={setOneTime}
            label="Delete after it's opened once"
            hint="Recommended. If you untick this, anyone with the link can open it until it expires."
          />
          <Checkbox
            checked={usePassphrase}
            onChange={(v) => {
              setUsePassphrase(v);
              if (!v) setErrors((prev) => ({ ...prev, passphrase: undefined }));
            }}
            label="Require a passphrase"
            hint="The link alone won't open it. Share the passphrase another way, such as by phone."
          />
          {usePassphrase && (
            <div className="pl-8">
              <PasswordInput label="Passphrase" value={passphrase} onChange={setPassphrase} error={errors.passphrase} autoFocus />
            </div>
          )}
        </div>

        {errors.form && <Alert tone="danger" title="Couldn't create the link">{errors.form}</Alert>}

        <div className="flex flex-col-reverse gap-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-sm text-ink-subtle">
            Need someone to send you a secret?{' '}
            <Link to="/request" className="link">
              Request one
            </Link>
          </p>
          <button type="submit" className="btn-primary w-full sm:w-auto" disabled={!!busy}>
            {busy === 'encrypting' ? (
              <Spinner label="Encrypting" />
            ) : busy === 'uploading' ? (
              <Spinner label="Saving" />
            ) : mode === 'text' ? (
              'Encrypt and create link'
            ) : (
              'Encrypt file and create link'
            )}
          </button>
        </div>
      </form>
    </Card>
  );
}

function Result({ created, onReset }: { created: Created; onReset: () => void }) {
  const [separate, setSeparate] = useState(false);
  const full = secretLink(created.id, created.key);
  const facts = [
    { icon: <Clock aria-hidden className="size-4" />, text: `Deleted ${formatTime(created.expiresAt)}` },
    created.oneTime
      ? { icon: <Flame aria-hidden className="size-4" />, text: "Opens once, so don't open it yourself" }
      : { icon: <Repeat aria-hidden className="size-4" />, text: 'Can be opened until then' },
    ...(created.hasPassphrase ? [{ icon: <KeyRound aria-hidden className="size-4" />, text: 'Passphrase required' }] : []),
  ];

  return (
    <Card>
      <Heading focus>{created.isFile ? 'Your file is encrypted' : 'Your secret is encrypted'}</Heading>
      <p className="mt-2 text-ink-subtle">Send this link to the recipient. It's the only way to open the secret.</p>
      <div className="mt-6 space-y-6">
        <Facts items={facts} />
        <CopyField label="Link" value={full} primary testId="secret-link" />

        {created.hasPassphrase && (
          <Alert tone="info" title="Send the passphrase separately">
            Use a different channel from the link. We can't recover a lost passphrase.
          </Alert>
        )}

        <div>
          <button
            type="button"
            className="btn-ghost -ml-3"
            aria-expanded={separate}
            aria-controls="separate-key"
            onClick={() => setSeparate((v) => !v)}
          >
            {separate ? 'Hide separate link and key' : 'Send link and key separately'}
          </button>
          {separate && (
            <div id="separate-key" className="mt-3 space-y-4 rounded-md border border-line p-4">
              <p className="text-sm text-ink-subtle">
                Send these over two different channels, such as email and chat. Someone needs both to open the
                secret.
              </p>
              <CopyField label="Link without key" value={secretLink(created.id)} testId="short-link" />
              <CopyField label="Decryption key" value={created.key} testId="decryption-key" />
            </div>
          )}
        </div>

        <div className="border-t border-line pt-6">
          <button type="button" className="btn-secondary" onClick={onReset}>
            Create another secret
          </button>
        </div>
      </div>
    </Card>
  );
}
