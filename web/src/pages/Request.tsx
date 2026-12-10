import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import { Link, useLoaderData, useRevalidator, type LoaderFunctionArgs } from 'react-router';
import { Clock, Download, Fingerprint, Trash2, Upload } from 'lucide-react';
import { api, ApiError, type Expiration, type RequestStatus } from '../lib/api';
import { crypto } from '../lib/crypto';
import { decodeText, unpackFile } from '../lib/envelope';
import { formatTime, groupFingerprint, safetyCode, isEmail, requestLink } from '../lib/format';
import { humanCheckMessage, parseAndClearSlackContext, slackTokenRejection, verifySlackContext, postToSlack, slackPostMessage, type SlackContext } from '../lib/slack';
import {
  addRequest,
  finishRequest,
  fromKeyFile,
  keyFileJson,
  loadRequests,
  prepareStorage,
  removeRequest,
  saveReply,
  type StoredRequest,
} from '../lib/requests';
import { useHumanCheck, useServerConfig } from '../components/HumanCheck';
import { IsoScene } from '../components/IsoScene';
import { Alert, Card, Checkbox, CopyField, ExpiryPicker, Facts, Heading, PageHead, PasswordInput, Spinner, TextInput } from '../components/ui';
import { Revealed, type Opened } from './Open';
import { createBotDetector } from '@brainfish-ai/motorprint';

type State = 'waiting' | 'ready' | 'gone' | 'collected' | 'unknown' | 'lost';
type Row = StoredRequest & { state: State; fingerprint: string };

async function stateOf(r: StoredRequest): Promise<State> {
  if (r.lost) return 'lost';
  if (r.reply) return 'ready';
  if (r.collected || !r.token) return 'collected';
  if (r.expires_at * 1000 < Date.now()) return 'gone';
  try {
    return (await api.requestStatus(r.id, r.token)).fulfilled ? 'ready' : 'waiting';
  } catch (err) {
    return err instanceof ApiError && err.notFound ? 'gone' : 'unknown';
  }
}

export async function requestsLoader(): Promise<Row[]> {
  const list = await loadRequests();
  return Promise.all(
    list.map(async (r) => ({ ...r, state: await stateOf(r), fingerprint: await crypto.fingerprint(r.public_key) })),
  );
}

function downloadKeyFile(r: StoredRequest) {
  const blob = new Blob([keyFileJson(r)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `qshare-request-${r.id.slice(0, 8)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
}

export default function RequestPage() {
  const rows = useLoaderData() as Row[];
  const revalidator = useRevalidator();
  const [created, setCreated] = useState<(Row & { slackSender?: string }) | null>(null);

  useEffect(() => {
    if (!rows.some((r) => r.state === 'waiting')) return;
    const t = window.setInterval(() => {
      if (document.visibilityState === 'visible') revalidator.revalidate();
    }, 10_000);
    return () => window.clearInterval(t);
  }, [rows, revalidator]);

  return (
    <div className="space-y-8">
      {created ? (
        <CreatedRequest row={created} slackSender={created.slackSender} onDone={() => setCreated(null)} />
      ) : (
        <CreateRequest
          onCreated={async (r, slackSender) => {
            setCreated({ ...r, state: 'waiting', fingerprint: await crypto.fingerprint(r.public_key), slackSender });
            revalidator.revalidate();
          }}
        />
      )}
      <RequestList rows={rows} onChange={() => revalidator.revalidate()} />
    </div>
  );
}

function CreateRequest({ onCreated }: { onCreated: (r: StoredRequest, slackSender?: string) => void }) {
  const [expiration, setExpiration] = useState<Expiration>(86400);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [notify, setNotify] = useState(false);
  const [email, setEmail] = useState('');
  const [emailError, setEmailError] = useState<string>();
  const config = useServerConfig();
  const human = useHumanCheck(config?.turnstile_site_key);
  
  // Extract and clear slack_token and slack_sender from URL immediately (before any other state)
  const [slackInfo] = useState<{ token: string; sender?: string } | null>(() => {
    const params = new URLSearchParams(window.location.search);
    const token = params.get('slack_token');
    const sender = params.get('slack_sender');
    if (token || sender) {
      // Strip Slack params from URL before anything else
      params.delete('slack_token');
      params.delete('slack_sender');
      const newUrl = `${window.location.pathname}${params.toString() ? '?' + params.toString() : ''}${window.location.hash}`;
      window.history.replaceState({}, '', newUrl);
    }
    return token ? { token, sender: sender || undefined } : null;
  });

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    const address = email.trim();
    const badEmail =
      notify && !isEmail(address)
        ? 'Enter one email address, like name@example.com.'
        : undefined;
    setEmailError(badEmail);
    if (badEmail) return;
    setBusy(true);
    setError(undefined);
    try {
      await prepareStorage();
      const k = await crypto.generateRequestKey();
      const headers = await human.headers();
      if (slackInfo?.token) {
        headers['x-slack-token'] = slackInfo.token;
      }
      const res = await api
        .createRequest(
          {
            v: 2,
            public_key: k.publicKey,
            collect_token_hash: k.collectTokenHash,
            expiration,
            ...(notify ? { notify_email: address } : {}),
          },
          headers,
        )
        .finally(human.reset);
      const stored: StoredRequest = {
        v: 2,
        server: window.location.origin,
        id: res.id,
        public_key: k.publicKey,
        key: { seed: k.seed },
        token: k.collectToken,
        expires_at: res.expires_at,
        created_at: Math.floor(Date.now() / 1000),
      };
      await addRequest(stored);
      // From a Slack request-flow link the server has now told the sender, in Slack, that this
      // browser is ready; keep the name to say so on the next screen.
      onCreated(stored, slackInfo ? slackInfo.sender ?? '' : undefined);
    } catch (err) {
      const rejected = slackInfo ? slackTokenRejection(err) : null;
      if (rejected) {
        window.location.href = `/expired?reason=${rejected}`;
        return;
      }
      setError(humanCheckMessage(err) ?? (err instanceof Error ? err.message : 'Something went wrong. Try again.'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <PageHead title="Request a secret" scene={<IsoScene state={busy ? 'sealing' : 'idle'} />}>
        {slackInfo?.sender ? (
          <>@{slackInfo.sender} wants to send you a secret securely. Create a key here first: the secret is
          encrypted to a post-quantum key that only this browser holds, so nobody else can read it, including us.</>
        ) : (
          <>Send someone a link, and they can send a password or file back to you. It's encrypted in their browser with
          a post-quantum key that only this browser holds, so nobody else can read the reply, including us.</>
        )}
      </PageHead>
      <form onSubmit={submit} className="mt-6 space-y-6">
        <ExpiryPicker value={expiration} onChange={setExpiration} legend="Link works for" />
        <details className="group rounded-md border border-line p-4 text-sm">
          <summary className="cursor-pointer font-medium marker:text-ink-subtle">How is this different from sending a link?</summary>
          <div className="mt-3 space-y-2 text-ink-subtle">
            <p>
              A normal secret link carries its own key. Request mode keeps the key on your side: this browser creates a
              key pair, and the link only carries the public half.
            </p>
            <p>
              The encryption is post-quantum. It uses X-Wing, which combines ML-KEM-768 (the NIST standard FIPS 203)
              with X25519, so the reply stays private as long as either one holds, including against someone who
              records it now and tries to decrypt it with a quantum computer later.
            </p>
          </div>
        </details>
        {config?.email && (
          <div className="space-y-4">
            <Checkbox
              checked={notify}
              onChange={(v) => {
                setNotify(v);
                if (!v) setEmailError(undefined);
              }}
              label="Email me when someone replies"
              hint="One email saying a reply is waiting. It doesn't contain the reply, and we delete the address once it's sent."
            />
            {notify && (
              <div className="pl-8">
                <TextInput
                  label="Your email"
                  type="email"
                  value={email}
                  onChange={setEmail}
                  autoComplete="email"
                  error={emailError}
                />
              </div>
            )}
          </div>
        )}
        {human.element}
        {error && <Alert tone="danger" title="Couldn't create the request">{error}</Alert>}
        <button type="submit" className="btn-primary w-full sm:w-auto" disabled={busy}>
          {busy ? <Spinner label="Creating keys" /> : slackInfo ? 'Generate encryption key' : 'Create request link'}
        </button>
      </form>
    </Card>
  );
}

function CreatedRequest({ row, slackSender, onDone }: { row: Row; slackSender?: string; onDone: () => void }) {
  const [slackContext, setSlackContext] = useState<{ token: string; context: SlackContext } | null>(null);
  const [slackPosting, setSlackPosting] = useState(false);
  const [slackPosted, setSlackPosted] = useState(false);
  const [slackError, setSlackError] = useState<string>();
  const link = requestLink(row.id, row.fingerprint);
  const safetyCodeValue = safetyCode(row.fingerprint);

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
      await postToSlack(slackContext.token, link);
      setSlackPosted(true);
    } catch (err) {
      setSlackError(err instanceof Error ? err.message : slackPostMessage('unknown'));
    } finally {
      setSlackPosting(false);
    }
  }

  return (
    <Card>
      {slackSender !== undefined ? (
        <PageHead focus title="You're ready to receive" scene={<IsoScene state="sent" />}>
          We've told {slackSender ? `@${slackSender}` : 'the sender'} in Slack. They'll encrypt the secret to your key, and
          you'll get a Slack message when it's ready. Compare the safety code with them if you like.
        </PageHead>
      ) : (
        <PageHead focus title="Your request link is ready" scene={<IsoScene state="sent" />}>
          Send it to the person who has the secret. It accepts one reply.
        </PageHead>
      )}
      <div className="mt-6 space-y-6">
        <Facts
          items={[
            { icon: <Clock aria-hidden className="size-4" />, text: `Works until ${formatTime(row.expires_at)}` },
            {
              icon: <Fingerprint aria-hidden className="size-4" />,
              text: `Fingerprint ${groupFingerprint(row.fingerprint)}`,
            },
          ]}
        />
        <div className="rounded-md border border-line-strong bg-mono-50 dark:bg-mono-900/20 p-4">
          <div className="text-sm font-medium text-ink mb-1">Safety code</div>
          <div className="font-mono text-2xl font-bold text-primary tracking-wider">{safetyCodeValue}</div>
          <p className="text-xs text-ink-subtle mt-2">
            The sender will see this same code. If theirs is different, the link was tampered with.
          </p>
        </div>
        <CopyField
          label="Request link"
          value={link}
          primary
          testId="request-link"
          hint="Share this link with the person who has the secret."
        />
        
        {slackContext && !slackPosted && (
          <div className="rounded-md border border-line p-4">
            <p className="mb-3 text-sm text-ink-subtle">
              {slackContext.context.target
                ? `Send this request via Slack ${slackContext.context.target.startsWith('C') ? 'channel' : 'DM'}`
                : 'Send this request via Slack DM'}
            </p>
            <button
              type="button"
              className="btn-primary w-full"
              onClick={handlePostToSlack}
              disabled={slackPosting}
            >
              {slackPosting ? <Spinner label="Sending" /> : 'Send via Slack'}
            </button>
            {slackError && (
              <Alert tone="danger" title="Couldn't send via Slack">
                {slackError}
              </Alert>
            )}
          </div>
        )}

        {slackPosted && (
          <Alert tone="success" title="Sent via Slack">
            The request link has been sent. You'll see the reply here when it's ready.
          </Alert>
        )}

        <Alert tone="warning" title="The key that reads the reply is only in this browser">
          If you clear site data or switch browsers, you won't be able to read it.{' '}
          <button type="button" className="link cursor-pointer" onClick={() => downloadKeyFile(row)}>
            Download the key file
          </button>{' '}
          to keep a copy. It also works with <code className="font-mono">qshare collect</code>.
        </Alert>
        <div className="border-t border-line pt-6">
          <button type="button" className="btn-secondary" onClick={onDone}>
            Create another request
          </button>
        </div>
      </div>
    </Card>
  );
}

const stateLabel: Record<State, { text: string; className: string }> = {
  waiting: { text: 'Waiting for reply', className: 'bg-muted text-ink-subtle' },
  ready: { text: 'Reply ready', className: 'bg-primary text-primary-ink' },
  gone: { text: 'Expired', className: 'bg-muted text-ink-subtle' },
  collected: { text: 'Read', className: 'bg-success-bg text-success-ink' },
  unknown: { text: "Couldn't check", className: 'bg-warning-bg text-warning-ink' },
  lost: { text: 'Key unavailable', className: 'bg-warning-bg text-warning-ink' },
};

function RequestList({ rows, onChange }: { rows: Row[]; onChange: () => void }) {
  const fileInput = useRef<HTMLInputElement>(null);
  const [importError, setImportError] = useState<string>();

  async function importKeyFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const imported = await fromKeyFile(JSON.parse(await file.text()));
      if (!imported) throw new Error();
      await addRequest(imported);
      setImportError(undefined);
      onChange();
    } catch {
      setImportError(`${file.name} isn't a Quantum Share key file.`);
    }
  }

  return (
    <section aria-labelledby="requests-heading" className="mx-auto max-w-2xl">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <h2 id="requests-heading" className="font-display text-xl font-bold">
          Requests in this browser
        </h2>
        <button type="button" className="btn-secondary min-h-8 px-3 py-1" onClick={() => fileInput.current?.click()}>
          <Upload aria-hidden className="size-4" />
          Import key file
        </button>
        <input
          ref={fileInput}
          type="file"
          accept="application/json,.json"
          className="sr-only"
          aria-label="Import key file"
          tabIndex={-1}
          onChange={importKeyFile}
        />
      </div>
      {importError && (
        <div className="mb-3">
          <Alert tone="danger">{importError}</Alert>
        </div>
      )}
      {rows.length === 0 ? (
        <p className="rounded-lg border border-dashed border-mono-500 p-6 text-center text-sm text-ink-subtle">
          None yet. Requests you create here, or key files you import from <code className="font-mono">qshare request</code>
          , show up in this list.
        </p>
      ) : (
        <ul className="divide-y divide-line overflow-hidden rounded-lg border border-line bg-surface">
          {rows.map((r) => (
            <li key={r.id} className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between" data-testid="request-row">
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-sm px-2 py-0.5 text-xs font-medium ${stateLabel[r.state].className}`}>
                    {stateLabel[r.state].text}
                  </span>
                  <span className="font-mono text-sm">{groupFingerprint(r.fingerprint)}</span>
                </div>
                <p className="text-sm text-ink-subtle">
                  Created {formatTime(r.created_at)}
                  {r.state === 'waiting' && ` · expires ${formatTime(r.expires_at)}`}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {r.state === 'ready' && (
                  <Link to={`/requests/${r.id}`} className="btn-primary min-h-8 px-3 py-1">
                    Read reply
                  </Link>
                )}
                {r.state === 'waiting' && (
                  <CopyLinkButton link={requestLink(r.id, r.fingerprint)} />
                )}
                {(r.state === 'waiting' || r.state === 'ready') && r.key && (
                  <button
                    type="button"
                    className="btn-ghost min-h-8 px-2 py-1"
                    onClick={() => downloadKeyFile(r)}
                    aria-label="Download key file"
                    title="Download key file"
                  >
                    <Download aria-hidden className="size-4" />
                  </button>
                )}
                <button
                  type="button"
                  className="btn-ghost min-h-8 px-2 py-1"
                  aria-label="Remove from this browser"
                  title="Remove from this browser"
                  onClick={async () => {
                    if (r.state === 'waiting' || r.state === 'ready') {
                      if (!window.confirm('Remove this request? The link stops working and any reply is deleted.')) return;
                      if (r.token) await api.revoke(r.id, r.token).catch(() => undefined);
                    }
                    await removeRequest(r.id);
                    onChange();
                  }}
                >
                  <Trash2 aria-hidden className="size-4" />
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function CopyLinkButton({ link }: { link: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="btn-secondary min-h-8 px-3 py-1"
      onClick={async () => {
        await navigator.clipboard.writeText(link).catch(() => undefined);
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      }}
    >
      <span aria-live="polite">{copied ? 'Copied' : 'Copy link'}</span>
    </button>
  );
}

type DetailData = { stored: StoredRequest; status: Pick<RequestStatus, 'fulfilled' | 'has_passphrase' | 'requires_human_check'> | null } | null;

export async function requestDetailLoader({ params }: LoaderFunctionArgs): Promise<DetailData> {
  const stored = (await loadRequests()).find((r) => r.id === params.id);
  if (!stored?.key || !stored.token) return null;
  if (stored.reply) return { stored, status: { fulfilled: true, has_passphrase: stored.reply.has_passphrase } };
  try {
    return { stored, status: await api.requestStatus(stored.id, stored.token) };
  } catch (err) {
    if (err instanceof ApiError && err.notFound) return { stored, status: null };
    throw err;
  }
}

export function RequestDetailPage() {
  const data = useLoaderData() as DetailData;
  const [opened, setOpened] = useState<Opened | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const config = useServerConfig();
  const [needsInteractive, setNeedsInteractive] = useState(false);
  
  // Extract and clear slack_token and slack_sender from URL immediately (before any other state)
  const [slackInfo] = useState<{ token: string; sender?: string } | null>(() => {
    const params = new URLSearchParams(window.location.search);
    const token = params.get('slack_token');
    const sender = params.get('slack_sender');
    if (token || sender) {
      // Strip Slack params from URL before anything else
      params.delete('slack_token');
      params.delete('slack_sender');
      const newUrl = `${window.location.pathname}${params.toString() ? '?' + params.toString() : ''}${window.location.hash}`;
      window.history.replaceState({}, '', newUrl);
    }
    return token ? { token, sender: sender || undefined } : null;
  });

  // Run motorprint bot detection if human check is required (for Slack-originated replies)
  const requiresHumanCheck = data?.status?.requires_human_check ?? false;
  useEffect(() => {
    if (!requiresHumanCheck) return;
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
  }, [requiresHumanCheck]);

  const siteKey = requiresHumanCheck && config?.turnstile_site_key ? config.turnstile_site_key : null;
  const humanCheck = useHumanCheck(siteKey, needsInteractive);

  if (opened) {
    return (
      <Revealed
        opened={opened}
        title={opened.kind === 'file' ? 'They sent you a file' : 'They sent you a secret'}
        scene="burning"
        notice={
          <Alert tone="warning" title="Deleted from the server">
            {opened.kind === 'file' ? 'Save the file now.' : 'Copy it now.'} The reply can't be opened again.
          </Alert>
        }
      />
    );
  }

  if (!data || !data.status || !data.status.fulfilled) {
    return (
      <Card>
        <Heading focus>{!data ? 'This request isn\'t in this browser' : !data.status ? 'This request has expired' : 'No reply yet'}</Heading>
        <p className="mt-2 text-ink-subtle">
          {!data
            ? 'Its key is stored in the browser that created it. Import the key file to read the reply here.'
            : !data.status
              ? 'Its reply, if there was one, has been deleted from the server.'
              : "The link hasn't been answered. This page updates when you come back to it."}
        </p>
        <Link to="/request" className="btn-secondary mt-6">
          Back to requests
        </Link>
      </Card>
    );
  }

  const { stored, status } = data;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (status.has_passphrase && !passphrase) {
      setError('Enter the passphrase the sender gave you.');
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      let reply = (await loadRequests()).find((r) => r.id === stored.id)?.reply;
      if (!reply) {
        // Get human check headers if required (for Slack-originated replies)
        const headers = status.requires_human_check 
          ? { ...await humanCheck.headers(), ...(slackInfo?.token ? { 'x-slack-token': slackInfo.token } : {}) }
          : slackInfo?.token ? { 'x-slack-token': slackInfo.token } : undefined;
        reply = await api.collect(stored.id, stored.token!, headers);
        await saveReply(stored.id, reply);
      }
      let plain: Uint8Array;
      try {
        plain = await crypto.decryptReply(
          JSON.stringify(reply.encrypted_data),
          stored.key!,
          stored.id,
          reply.is_file,
          status.has_passphrase ? passphrase : undefined,
        );
      } catch {
        setError(
          status.has_passphrase
            ? 'That passphrase is wrong. Try again; the encrypted reply is kept in this browser until it opens.'
            : "This browser's key doesn't open the reply.",
        );
        return;
      }
      await finishRequest(stored.id);
      setOpened(reply.is_file ? { kind: 'file', file: unpackFile(plain) } : { kind: 'text', text: decodeText(plain) });
    } catch (err) {
      const rejected = slackInfo ? slackTokenRejection(err) : null;
      if (rejected) {
        window.location.href = `/expired?reason=${rejected}`;
        return;
      }
      setError(humanCheckMessage(err) ?? (err instanceof Error ? err.message : 'Something went wrong. Try again.'));
      if (status.requires_human_check) humanCheck.reset();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <PageHead title="Someone replied to your request" scene={<IsoScene state={busy ? 'unlocking' : 'locked'} />}>
        {slackInfo?.sender ? (
          <>@{slackInfo.sender} sent you a secret. It's decrypted here with the key in this browser, then deleted from the server.</>
        ) : (
          <>It's decrypted here with the key in this browser, then deleted from the server.</>
        )}
      </PageHead>
      <form onSubmit={submit} noValidate className="mt-6 space-y-6">
        {status.has_passphrase && (
          <PasswordInput
            label="Passphrase"
            value={passphrase}
            onChange={setPassphrase}
            autoComplete="off"
            error={error}
            hint="The sender added a passphrase. They should have given it to you separately."
          />
        )}
        {status.requires_human_check && humanCheck.element}
        {!status.has_passphrase && error && <Alert tone="danger">{error}</Alert>}
        <button type="submit" className="btn-primary w-full sm:w-auto" disabled={busy}>
          {busy ? <Spinner label="Decrypting" /> : 'Decrypt reply'}
        </button>
      </form>
    </Card>
  );
}
