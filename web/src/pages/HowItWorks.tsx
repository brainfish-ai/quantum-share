import { type ReactNode, useEffect, useState } from 'react';
import { Link } from 'react-router';
import { CodeBlock } from '../components/CodeBlock';
import { IsoScene } from '../components/IsoScene';
import { SlackButton } from '../components/SlackButton';
import { Card, PageHead } from '../components/ui';
import { serverConfig } from '../lib/config';

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-3">
      <h2 className="font-display text-xl font-bold">{title}</h2>
      <div className="space-y-3 text-ink-subtle">{children}</div>
    </section>
  );
}

const REPO = 'https://github.com/brainfish-ai/quantum-share';

const INSTALL = `# Linux: x86_64-unknown-linux-musl or aarch64-unknown-linux-musl
# macOS: aarch64-apple-darwin or x86_64-apple-darwin, and use shasum -a 256 for sha256sum
TARGET=x86_64-unknown-linux-musl
LATEST=$(curl -fsSI -o /dev/null -w '%{redirect_url}' ${REPO}/releases/latest)
VERSION=\${LATEST##*/v}
URL=${REPO}/releases/download/v$VERSION
curl -fsSLO "$URL/qshare-$VERSION-$TARGET.tar.gz"
curl -fsSLO "$URL/SHA256SUMS"
grep "qshare-$VERSION-$TARGET.tar.gz" SHA256SUMS | sha256sum --check \\
  && tar -xzf "qshare-$VERSION-$TARGET.tar.gz" \\
  && sudo install "qshare-$VERSION-$TARGET/qshare" /usr/local/bin/qshare`;

const BUILD = `# Installs qshare to ~/.cargo/bin
cargo install --locked --git ${REPO} quantum-share-cli`;

/** The server `qshare` uses when neither `--server` nor `QSHARE_SERVER` is set. */
const CLI_DEFAULT_SERVER = 'https://share.brainfish.ai';

const usage = (server: string) => `${
  server === CLI_DEFAULT_SERVER
    ? `# qshare uses ${CLI_DEFAULT_SERVER} unless --server or QSHARE_SERVER says otherwise`
    : `export QSHARE_SERVER=${server}   # qshare defaults to ${CLI_DEFAULT_SERVER}`
}

qshare create "db password: hunter2" -e 1d   # prints a link that opens once
qshare create --file report.pdf -e 1w        # a file, kept for a week
echo "$API_TOKEN" | qshare create            # reads the secret from stdin
qshare get "${server}/s/…#…"

qshare request                               # prints a request link, saves qshare-request.json
qshare reply "${server}/r/…#…" "the secret"
qshare collect                               # decrypts the reply; the server then deletes it`;

const mcpAdd = (server: string) =>
  server === CLI_DEFAULT_SERVER
    ? `# Claude Code: adds the server for every project
claude mcp add --transport stdio --scope user \\
  quantum-share -- qshare mcp`
    : `# Claude Code: adds the server for every project, pointed at this server
claude mcp add --env QSHARE_SERVER=${server} \\
  --transport stdio --scope user quantum-share -- qshare mcp`;

const mcpConfig = (server: string) => {
  const env =
    server === CLI_DEFAULT_SERVER ? '' : `,\n      "env": { "QSHARE_SERVER": ${JSON.stringify(server)} }`;
  return `{
  "mcpServers": {
    "quantum-share": {
      "command": "qshare",
      "args": ["mcp"]${env}
    }
  }
}`;
};

/** This server's `PUBLIC_URL`, or the page's origin until the config arrives or if it isn't set. */
function useServerUrl() {
  const [url, setUrl] = useState(() => (typeof window === 'undefined' ? CLI_DEFAULT_SERVER : window.location.origin));
  useEffect(() => {
    let live = true;
    serverConfig().then((c) => {
      if (live && c.public_url) setUrl(c.public_url);
    });
    return () => {
      live = false;
    };
  }, []);
  return url;
}

export default function HowItWorksPage() {
  const serverUrl = useServerUrl();
  return (
    <Card className="max-w-3xl">
      <PageHead title="How it works" scene={<IsoScene state="locked" />}>
        Quantum Share encrypts in your browser and stores only the ciphertext. Here's what happens to a secret and
        what the server can see. For the cryptography in depth, read{' '}
        <Link to="/security" className="link">
          how Quantum Share keeps a secret
        </Link>
        .
      </PageHead>
      <div className="mt-8 space-y-8">
        <Section title="Sending a secret">
          <ol className="list-decimal space-y-2 pl-5">
            <li>Your browser makes a random 256-bit key and encrypts the text or file with XChaCha20-Poly1305.</li>
            <li>
              The ciphertext goes to the server. The key goes in the link after the <code className="font-mono">#</code>,
              which browsers don't send to servers.
            </li>
            <li>
              When the recipient opens the link, their browser fetches the ciphertext and decrypts it. A secret set to
              open once is deleted in the same step, so a second visit finds nothing.
            </li>
          </ol>
          <p>
            Before decrypting, the recipient sees a confirmation screen. That stops link previews in chat apps from
            opening a one-time secret before the recipient does.
          </p>
        </Section>

        <Section title="Passphrases">
          <p>
            A passphrase adds a second key, derived with Argon2id (64 MiB of memory, 3 passes). Both keys are needed,
            so a leaked link isn't enough on its own. We can't recover a forgotten passphrase.
          </p>
        </Section>

        <Section title="Requesting a secret">
          <p>
            Sometimes you need someone to send you a secret, and you don't want the key travelling in a link. On the{' '}
            <Link to="/request" className="link">
              Request
            </Link>{' '}
            page, your browser creates a key pair. The link carries a 160-bit fingerprint of the public key, and the
            sender's browser checks the key against it before encrypting. The private key stays in your browser,
            sealed with a key the browser won't export, and is deleted once you've read the reply.
          </p>
          <p>
            The sender's browser encrypts their reply to your public key. Only your browser can decrypt it. The link
            takes one reply.
          </p>
        </Section>

        <Section title="Why post-quantum">
          <p>
            Public-key encryption in wide use today, such as X25519, could be broken by a large enough quantum
            computer. Someone could record encrypted data now and decrypt it later. Request mode uses X-Wing, which
            combines X25519 with ML-KEM-768, the post-quantum key exchange NIST standardised as FIPS 203, so the reply
            stays private as long as either one holds.
          </p>
          <p>
            Ordinary secret links don't need this: they use a random symmetric key, which quantum computers don't
            meaningfully weaken.
          </p>
        </Section>

        <Section title="What the server stores">
          <ul className="list-disc space-y-1 pl-5">
            <li>The ciphertext, which it can't decrypt.</li>
            <li>When it expires, whether it opens once, whether it needs a passphrase, and whether it's a file.</li>
            <li>For requests, the public key.</li>
            <li>
              Hashes of tokens derived from the link, so it only answers someone who holds the link. An id on its own
              can't open or delete anything.
            </li>
            <li>If you ask to be emailed about a reply, your address, until that email is sent.</li>
          </ul>
          <p>
            It never receives the key, the passphrase, the file name or the content. Everything is deleted when it
            expires: after 1 hour, 1 day or 1 week.
          </p>
        </Section>

        <Section title="Email">
          <p>
            If you email a link from here, the email has the link without its key, so it can't open the secret by
            itself. You send the key another way. You can choose to put the key in the email, but then it passes
            through our server, our email provider and the recipient's mailbox, so anyone who can read that email can
            open the secret.
          </p>
          <p>
            A request can email you when its reply arrives. That email only says a reply is waiting. We don't keep
            addresses after sending: a request's address is deleted when the notice goes out, or when the request
            ends if nobody replies.
          </p>
        </Section>

        <Section title="What it can't protect against">
          <p>
            Encryption doesn't help if the sender's or recipient's device is compromised, or if the full link is
            forwarded to someone else. Once a recipient has read a secret, they can copy it. The{' '}
            <Link to="/security#limits" className="link">
              threat model
            </Link>{' '}
            covers the rest.
          </p>
        </Section>

        <Section title="Command line">
          <p>
            The <code className="font-mono">qshare</code> CLI uses the same encryption and works with links made here.
            Builds for Linux and macOS are on{' '}
            <a href={`${REPO}/releases/latest`} className="link" rel="noopener">
              GitHub Releases
            </a>
            , with a <code className="font-mono">SHA256SUMS</code> file to check them against. On Windows, download the{' '}
            <code className="font-mono">.zip</code> and compare its <code className="font-mono">Get-FileHash</code>{' '}
            with the same file.
          </p>
          <CodeBlock title="bash — install from GitHub Releases" label="the install commands" code={INSTALL} />
          <p>Or build it from source with Rust:</p>
          <CodeBlock title="bash — build from source" label="the build command" code={BUILD} />
          <p>Then point it at this server and share:</p>
          <CodeBlock title="bash — usage" label="the usage examples" code={usage(serverUrl)} />
        </Section>

        <Section title="AI agents (MCP)">
          <p>
            <code className="font-mono">qshare mcp</code> is an MCP server, so agents in Claude, Cursor or VS Code can
            share and open secrets, and ask for them. Your agent's app starts it on your machine, where it encrypts
            and decrypts with the same code as the CLI, so this server still only sees ciphertext. There's no hosted
            MCP server, because it would have to see your secrets. What an agent shares or opens does pass through
            the model, so use the web app for anything the model shouldn't see.
          </p>
          <CodeBlock title="bash — add to Claude Code" label="the Claude Code command" code={mcpAdd(serverUrl)} />
          <p>
            For Cursor, put this in <code className="font-mono">.cursor/mcp.json</code>; Claude Desktop takes the same
            entry in <code className="font-mono">claude_desktop_config.json</code>, and VS Code in{' '}
            <code className="font-mono">.mcp.json</code> with <code className="font-mono">"type": "stdio"</code>{' '}
            added. The{' '}
            <a href={`${REPO}/blob/main/docs/mcp.md`} className="link" rel="noopener">
              MCP guide
            </a>{' '}
            lists the tools and what the model sees.
          </p>
          <CodeBlock
            title="json — .cursor/mcp.json"
            label="the MCP config"
            language="json"
            code={mcpConfig(serverUrl)}
          />
        </Section>

        <Section title="Slack">
          <p>
            Add Quantum Share to your Slack workspace to share secrets directly from Slack. Use <code className="font-mono">/qshare</code> to
            encrypt a secret or <code className="font-mono">/qshare @user</code> to ask for one with post-quantum encryption.
            Secrets are encrypted in your browser. Quantum Share stores only ciphertext, and each link opens once.
          </p>
          <p>
            Quantum Share never posts a secret link to Slack. <code className="font-mono">/qshare</code> opens the site, where you
            copy the link yourself, and <code className="font-mono">/qshare @user</code> never lets the key pass through Slack or our server.
          </p>
          <div className="mt-4">
            <SlackButton />
          </div>
        </Section>

        <p className="border-t border-line pt-6 text-sm text-ink-subtle">
          The code is open source.{' '}
          <a href={REPO} className="link" rel="noopener">
            Read it on GitHub
          </a>
          .
        </p>
      </div>
    </Card>
  );
}
