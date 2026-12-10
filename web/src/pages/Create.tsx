import { useState, useEffect, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ChevronDown, Clock, Flame, KeyRound, Mail, Repeat } from 'lucide-react';
import { api, ApiError, type Expiration } from '../lib/api';
import { crypto } from '../lib/crypto';
import { encodeText, packFile } from '../lib/envelope';
import { formatTime, isEmail, secretLink } from '../lib/format';
import { parseAndClearSlackContext, verifySlackContext, postToSlack, slackPostMessage, type SlackContext } from '../lib/slack';
import { FileDrop, SecretTextarea } from '../components/SecretInput';
import { useHumanCheck, useServerConfig } from '../components/HumanCheck';
import { IsoScene } from '../components/IsoScene';
import { SlackButton } from '../components/SlackButton';
import { Why } from '../components/Why';
import { Alert, Card, Checkbox, CopyField, ExpiryPicker, Facts, PageHead, PasswordInput, Spinner, TextInput } from '../components/ui';

type Mode = 'text' | 'file';

interface Created {
  id: string;
  key: string;
  /** Proves to the server that this browser holds the key, for emailing the link. */
  token: string;
  expiresAt: number;
  oneTime: boolean;
  hasPassphrase: boolean;
  isFile: boolean;
}

export default function CreatePage({ mode }: { mode: Mode }) {
  const [created, setCreated] = useState<Created | null>(null);
  if (created) return <Result created={created} onReset={() => setCreated(null)} />;
  return (
    <div className="space-y-10">
      <CreateForm key={mode} mode={mode} onCreated={setCreated} />
      <SlackPromo />
      <Why />
    </div>
  );
}

function SlackPromo() {
  return (
    <Card className="bg-muted border-line">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <h2 className="font-semibold text-ink">Share secrets from Slack</h2>
          <p className="text-sm text-ink-subtle">
            Use <code className="rounded bg-surface px-1.5 py-0.5 text-xs font-mono">/qshare</code> to encrypt and share directly from your workspace.
          </p>
        </div>
        <SlackButton className="w-full sm:w-auto justify-center" />
      </div>
    </Card>
  );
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
  const config = useServerConfig();
  const human = useHumanCheck(config?.turnstile_site_key);
  
  // Check for Slack context at compose time (before encrypt/create)
  const [slackPostIntended] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return params.has('slack_context');
  });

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
      const id = await crypto.generateId();
      const isFile = mode === 'file';
      const sealed = await crypto.encryptSecret(data, { id, ttl: expiration, oneTime, isFile }, pass);
      data.fill(0);
      setBusy('uploading');
      const res = await api
        .createSecret(
          {
            id,
            retrieval_token_hash: sealed.tokenHash,
            encrypted_data: JSON.parse(sealed.encrypted),
            expiration,
            one_time: oneTime,
            is_file: isFile,
            ...(slackPostIntended ? { slack_post_intended: true } : {}),
          },
          await human.headers(),
        )
        .finally(human.reset);
      onCreated({
        id: res.id,
        key: sealed.key,
        token: sealed.token,
        expiresAt: res.expires_at,
        oneTime: res.one_time,
        hasPassphrase: !!pass,
        isFile,
      });
    } catch (err) {
      setErrors({ form: err instanceof ApiError ? err.message : 'Encryption failed. Reload the page and try again.' });
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card>
      <PageHead
        title={mode === 'text' ? 'Send a secret' : 'Send a file'}
        scene={<IsoScene state={busy ? 'sealing' : 'idle'} item={mode} />}
      >
        Encrypted in your browser. The server only stores ciphertext it can't read.
      </PageHead>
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

        {human.element}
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
  const [emailed, setEmailed] = useState(0);
  const [slackContext, setSlackContext] = useState<{ token: string; context: SlackContext } | null>(null);
  const [slackPosting, setSlackPosting] = useState(false);
  const [slackPosted, setSlackPosted] = useState(false);
  const [slackError, setSlackError] = useState<string>();

  const full = secretLink(created.id, created.key);
  const facts = [
    { icon: <Clock aria-hidden className="size-4" />, text: `Deleted ${formatTime(created.expiresAt)}` },
    created.oneTime
      ? { icon: <Flame aria-hidden className="size-4" />, text: "Opens once, so don't open it yourself" }
      : { icon: <Repeat aria-hidden className="size-4" />, text: 'Can be opened until then' },
    ...(created.hasPassphrase ? [{ icon: <KeyRound aria-hidden className="size-4" />, text: 'Passphrase required' }] : []),
  ];

  // Check for Slack context on mount
  useEffect(() => {
    const token = parseAndClearSlackContext();
    if (token) {
      verifySlackContext(token).then((context) => {
        if (context) {
          setSlackContext({ token, context });
        }
      });
    }
  }, []);

  async function handlePostToSlack() {
    if (!slackContext) return;
    setSlackPosting(true);
    setSlackError(undefined);
    try {
      await postToSlack(slackContext.token, full);
      setSlackPosted(true);
    } catch (err) {
      setSlackError(err instanceof Error ? err.message : slackPostMessage('unknown'));
    } finally {
      setSlackPosting(false);
    }
  }

  return (
    <Card>
      <PageHead
        focus
        title={created.isFile ? 'Your file is encrypted' : 'Your secret is encrypted'}
        scene={<IsoScene state={emailed ? 'emailed' : 'sent'} replay={emailed} item={created.isFile ? 'file' : 'text'} />}
      >
        Send this link to the recipient. It's the only way to open the secret.
      </PageHead>
      <div className="mt-6 space-y-6">
        <Facts items={facts} />
        
        {/* Hide duplicate URL fields when in Slack context - the Slack panel below shows the link */}
        {!slackContext && (
          <>
            <CopyField label="Link" value={full} primary testId="secret-link" />

            {created.hasPassphrase && (
              <Alert tone="info" title="Send the passphrase separately">
                Use a different channel from the link. We can't recover a lost passphrase.
              </Alert>
            )}

            <div className="space-y-2">
              <div>
                <button
                  type="button"
                  className="btn-ghost -ml-3"
                  aria-expanded={separate}
                  aria-controls="separate-key"
                  onClick={() => setSeparate((v) => !v)}
                >
                  Send link and key separately
                  <ChevronDown aria-hidden className={`size-4 transition-transform duration-150 ${separate ? 'rotate-180' : ''}`} />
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

                  <EmailLink created={created} onSent={() => setEmailed((n) => n + 1)} />
            </div>
          </>
        )}

        {/* Slack post-to-Slack panel */}
        {slackContext && !slackPosted && (
            <div className="rounded-md border border-line p-4">
              {/* Slack context banner */}
              <div className="mb-4 flex items-center gap-2 text-sm text-ink-subtle">
                <svg className="size-4" viewBox="0 0 24 24" fill="currentColor" aria-hidden>
                  <path d="M6 15a2 2 0 0 1-2 2 2 2 0 0 1-2-2 2 2 0 0 1 2-2h2v2zm1 0a2 2 0 0 1 2-2 2 2 0 0 1 2 2v5a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-5z"/>
                  <path d="M9 6a2 2 0 0 1-2-2 2 2 0 0 1 2-2 2 2 0 0 1 2 2v2H9zm0 1a2 2 0 0 1 2 2 2 2 0 0 1-2 2H4a2 2 0 0 1-2-2 2 2 0 0 1 2-2h5z"/>
                  <path d="M18 9a2 2 0 0 1 2-2 2 2 0 0 1 2 2 2 2 0 0 1-2 2h-2V9zm-1 0a2 2 0 0 1-2 2 2 2 0 0 1-2-2V4a2 2 0 0 1 2-2 2 2 0 0 1 2 2v5z"/>
                  <path d="M15 18a2 2 0 0 1 2 2 2 2 0 0 1-2 2 2 2 0 0 1-2-2v-2h2zm0-1a2 2 0 0 1-2-2 2 2 0 0 1 2-2h5a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-5z"/>
                </svg>
                <span>
                  From Slack · for sharing in{' '}
                  {slackContext.context.target
                    ? slackContext.context.target.startsWith('C')
                      ? 'a channel'
                      : 'a DM'
                    : 'Slack'}
                </span>
              </div>

              {/* When targeting a user DM: prioritize request flow */}
              {slackContext.context.target && !slackContext.context.target.startsWith('C') ? (
                <>
                  <Alert tone="info" title="Send to a Slack user securely">
                    Use <code className="rounded bg-surface px-1.5 py-0.5 text-xs font-mono">/qshare @user</code> in Slack
                    to send it through the request flow instead. The recipient's browser makes the encryption key, so the key
                    that opens the secret never passes through Slack or our server.
                  </Alert>

                  <div className="mt-4">
                    <button
                      type="button"
                      className="btn-ghost -ml-3"
                      aria-expanded={separate}
                      aria-controls="share-link-anyway"
                      onClick={() => setSeparate((v) => !v)}
                    >
                      Or share a link instead
                      <ChevronDown aria-hidden className={`size-4 transition-transform duration-150 ${separate ? 'rotate-180' : ''}`} />
                    </button>
                    {separate && (
                      <div id="share-link-anyway" className="mt-3 space-y-4 rounded-md border border-line p-4">
                        <button
                          type="button"
                          className="btn-secondary w-full"
                          onClick={handlePostToSlack}
                          disabled={slackPosting}
                        >
                          {slackPosting ? <Spinner label="Posting" /> : 'Send DM'}
                        </button>

                        <CopyField label="Or copy link" value={full} />

                        <Alert tone="warning" title="The key goes through Slack and our server">
                          The link, including its key, passes through Slack and our server on its way to the DM. We never
                          store or log it, but the request flow is more secure for user-to-user sharing.
                        </Alert>

                        {slackError && (
                          <Alert tone="danger" title="Couldn't post to Slack">
                            {slackError}
                          </Alert>
                        )}
                      </div>
                    )}
                  </div>
                </>
              ) : (
                <>
                  {/* Primary action: Post to Slack (for channels) */}
                  <button
                    type="button"
                    className="btn-primary w-full mb-3"
                    onClick={handlePostToSlack}
                    disabled={slackPosting}
                  >
                    {slackPosting ? (
                      <Spinner label="Posting" />
                    ) : slackContext.context.target ? (
                      'Post to channel'
                    ) : (
                      'Post to Slack'
                    )}
                  </button>

                  {/* Secondary action: Copy link instead */}
                  <CopyField label="Or copy link instead" value={full} />

                  {/* Info about key transit */}
                  <Alert tone="info" title="What happens when you post">
                    The link, including its key, goes through Slack and our server on its way to the channel. We never
                    store or log it. Choose "Copy link instead" if you'd rather nothing but your own browser touch the key.
                  </Alert>

                  {slackError && (
                    <div className="mt-3">
                      <Alert tone="danger" title="Couldn't post to Slack">
                        {slackError}
                      </Alert>
                    </div>
                  )}
                </>
              )}
            </div>
          )}

        {slackPosted && (
            <Alert tone="success" title="Posted to Slack">
              The link has been sent.
            </Alert>
          )}

        <div className="border-t border-line pt-6">
          <button type="button" className="btn-secondary" onClick={onReset}>
            Create another secret
          </button>
        </div>
      </div>
    </Card>
  );
}

function EmailLink({ created, onSent }: { created: Created; onSent: () => void }) {
  const config = useServerConfig();
  const human = useHumanCheck(config?.email ? config.turnstile_site_key : null);
  const [open, setOpen] = useState(false);
  const [to, setTo] = useState('');
  const [withKey, setWithKey] = useState(false);
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState<{ to: string; withKey: boolean } | null>(null);

  if (!config?.email) return null;

  async function send(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    const address = to.trim();
    if (!isEmail(address)) {
      setError('Enter one email address, like name@example.com.');
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      await api
        .emailSecret(
          created.id,
          created.token,
          { to: address, ...(withKey ? { key: created.key } : {}) },
          await human.headers(),
        )
        .finally(human.reset);
      setSent({ to: address, withKey });
      onSent();
      setTo('');
      setWithKey(false);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Couldn't send the email. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const keyElsewhere = created.hasPassphrase ? 'the key and the passphrase' : 'the key';

  return (
    <div>
      <button
        type="button"
        className="btn-ghost -ml-3"
        aria-expanded={open}
        aria-controls="email-link"
        onClick={() => setOpen((v) => !v)}
      >
        <Mail aria-hidden className="size-4" />
        Email the link
        <ChevronDown aria-hidden className={`size-4 transition-transform duration-150 ${open ? 'rotate-180' : ''}`} />
      </button>
      {open && (
        <form id="email-link" onSubmit={send} noValidate className="mt-3 space-y-4 rounded-md border border-line p-4">
          <p className="text-sm text-ink-subtle">
            We email the link without its key, so the email alone can't open the secret. Send {keyElsewhere} another
            way, such as chat or a call.
          </p>
          <TextInput label="Recipient's email" type="email" value={to} onChange={setTo} autoComplete="email" />
          <Checkbox
            checked={withKey}
            onChange={setWithKey}
            label="Put the key in the email too"
            hint="Not recommended. The whole link then goes through our server and our email provider."
          />
          {withKey && (
            <Alert tone="warning" title="Anyone who can read this email can open the secret">
              The key passes through our server, our email provider and the recipient's mailbox. Only do this if a
              second channel isn't possible.
              {created.hasPassphrase && ' The passphrase is never emailed, so they still need it from you.'}
            </Alert>
          )}
          {human.element}
          {error && <Alert tone="danger">{error}</Alert>}
          {sent && (
            <Alert tone="success" title={`Sent to ${sent.to}`}>
              {sent.withKey
                ? "The email has the full link. We don't keep the address."
                : `Now send them ${keyElsewhere}. We don't keep the address.`}
            </Alert>
          )}
          {sent && !sent.withKey && <CopyField label="Decryption key" value={created.key} testId="email-key" />}
          <button type="submit" className="btn-secondary" disabled={busy}>
            {busy ? <Spinner label="Sending" /> : 'Send email'}
          </button>
        </form>
      )}
    </div>
  );
}
