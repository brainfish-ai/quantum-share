import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { IsoScene } from '../components/IsoScene';
import { Card, PageHead } from '../components/ui';

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-3">
      <h2 className="font-display text-xl font-bold">{title}</h2>
      <div className="space-y-3 text-ink-subtle">{children}</div>
    </section>
  );
}

const Code = ({ children }: { children: ReactNode }) => (
  <pre className="overflow-x-auto rounded-md border border-line bg-mono-100 p-3 font-mono text-sm text-ink">{children}</pre>
);

export default function HowItWorksPage() {
  return (
    <Card className="max-w-3xl">
      <PageHead title="How it works" scene={<IsoScene state="locked" />}>
        Quantum Share encrypts in your browser and stores only the ciphertext. Here's what happens to a secret and
        what the server can see.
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
            page, your browser creates a key pair. The link carries the public key's fingerprint; the private key
            stays in your browser.
          </p>
          <p>
            The sender's browser encrypts their reply to your public key. Only your browser can decrypt it. The link
            takes one reply.
          </p>
        </Section>

        <Section title="Why post-quantum">
          <p>
            Public-key encryption in wide use today, such as X25519, could be broken by a large enough quantum
            computer. Someone could record encrypted data now and decrypt it later. Request mode combines X25519 with
            ML-KEM-768, the post-quantum key exchange NIST standardised as FIPS 203. The two shared keys are mixed with
            HKDF-SHA3-256, so the reply stays private as long as either one holds.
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
            <li>For requests, the public key and a token that lets the requester collect the reply.</li>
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
            forwarded to someone else. Once a recipient has read a secret, they can copy it.
          </p>
        </Section>

        <Section title="Command line">
          <p>
            The <code className="font-mono">qshare</code> CLI uses the same encryption and works with links made here.
          </p>
          <Code>{`qshare create "db password: hunter2" -e 1d
qshare create --file report.pdf -p
qshare get "https://share.example.com/s/…#…"

qshare request            # writes qshare-request.json
qshare reply "https://share.example.com/r/…#…" "the secret"
qshare collect`}</Code>
        </Section>

        <p className="border-t border-line pt-6 text-sm text-ink-subtle">
          The code is open source.{' '}
          <a href="https://github.com/brainfish-ai/quantum-share" className="link" rel="noopener">
            Read it on GitHub
          </a>
          .
        </p>
      </div>
    </Card>
  );
}
