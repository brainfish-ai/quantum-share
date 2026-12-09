import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { Flow, LinkFlow, RequestFlow, ServerView, ThreatFlow } from '../components/Flows';
import { IsoScene } from '../components/IsoScene';
import { Card, PageHead } from '../components/ui';
import { ARTICLE, REFERENCES, REPO_URL } from '../lib/site';

const byId = new Map(REFERENCES.map((r) => [r.id, r]));

/** An inline citation: the reference's short name, linking to the publisher's page. */
function Cite({ id, children }: { id: string; children?: ReactNode }) {
  const ref = byId.get(id);
  if (!ref) throw new Error(`no reference ${id}`);
  return (
    <a href={ref.url} className="link" rel="noopener">
      {children ?? id}
    </a>
  );
}

function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="scroll-mt-6">
      <h2 id={id} className="mt-10 font-display text-2xl font-bold tracking-tight">
        {title}
      </h2>
      <div className="mt-3 space-y-4 text-ink-subtle">{children}</div>
    </section>
  );
}

const Code = ({ children }: { children: ReactNode }) => <code className="rounded-sm bg-muted px-1 font-mono text-[0.9em] text-ink">{children}</code>;

const SECTIONS = [
  ['sending', 'Sending a link'],
  ['requesting', 'Asking for a secret'],
  ['x-wing', 'Why X-Wing'],
  ['server', 'What the server sees'],
  ['limits', 'The threat model, and its limits'],
  ['primitives', 'Primitives'],
  ['checking', 'Checking our work'],
  ['references', 'References'],
] as const;

const PRIMITIVES: [string, string, string[]][] = [
  ['XChaCha20-Poly1305', 'Encrypts secrets and replies. Its 192-bit nonce is safe to pick at random.', ['RFC 8439', 'XChaCha draft']],
  ['ML-KEM-768', 'The post-quantum half of X-Wing.', ['FIPS 203']],
  ['X25519', 'The elliptic-curve half of X-Wing.', ['RFC 7748']],
  ['X-Wing', 'Hybrid key encapsulation for request replies.', ['X-Wing draft', 'ePrint 2024/039']],
  ['HKDF-SHA3-256', 'Derives the encryption key and every token from one secret, each under its own label.', ['RFC 5869', 'FIPS 202']],
  ['SHA3-256', 'Fingerprints of public keys, and the token hashes the server keeps.', ['FIPS 202']],
  ['Argon2id', 'Turns a passphrase into a key, with 64 MiB of memory and 3 passes.', ['RFC 9106']],
  ['AES-GCM', 'Seals request keys in browser storage, under a non-extractable WebCrypto key.', ['SP 800-38D']],
];

const published = new Date(`${ARTICLE.modified}T00:00:00Z`).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

export default function SecurityPage() {
  return (
    <Card className="max-w-3xl">
      <article>
        <PageHead title="How Quantum Share keeps a secret" scene={<IsoScene state="locked" />}>
          Post-quantum, zero-knowledge, burn after reading. What happens to a secret, which cryptography protects it,
          and where that protection stops.
        </PageHead>
        <p className="mt-4 text-sm text-ink-subtlest">
          By Brainfish · Updated <time dateTime={ARTICLE.modified}>{published}</time> · Describes format v2
        </p>

        <div className="mt-8 space-y-4 text-ink-subtle">
          <p>
            Quantum Share turns a password, an API key or a file into a link that opens once. Your browser encrypts the
            secret before anything is uploaded, the server stores only ciphertext it can’t read, and that ciphertext is
            deleted when it’s opened or when it expires, whichever comes first.
          </p>
          <p>
            This page explains how that works, why it uses the cryptography it does, and where its protection stops.
            It describes format v2, which every new link and request uses, and each claim can be checked against the{' '}
            <a href={REPO_URL} className="link" rel="noopener">
              source code
            </a>
            .
          </p>
          <p>
            A note on wording: by <em>zero-knowledge</em> we mean that the server stores and serves your secret without
            ever being able to read it. It isn’t a reference to zero-knowledge proofs, which are something else.
          </p>
        </div>

        <nav aria-labelledby="toc" className="mt-8 rounded-lg border border-line bg-page p-4 text-sm">
          <h2 id="toc" className="font-medium text-ink">
            On this page
          </h2>
          <ol className="mt-2 grid gap-x-6 gap-y-1 sm:grid-cols-2">
            {SECTIONS.map(([id, title]) => (
              <li key={id}>
                <a href={`#${id}`} className="link">
                  {title}
                </a>
              </li>
            ))}
          </ol>
        </nav>

        <Section id="sending" title="Sending a link">
          <p>
            When you create a link, your browser picks two random values: a 128-bit id and a 256-bit link key. From the
            link key it derives two unrelated keys with HKDF-SHA3-256, each under its own label. One encrypts your
            secret with XChaCha20-Poly1305. The other becomes a retrieval token.
          </p>
          <p>
            The upload carries the ciphertext, the id and a SHA3-256 hash of the retrieval token. The link has the form{' '}
            <Code>/s/id#key</Code>. Browsers never send the part after <Code>#</Code> to a server, so the key goes only
            where you send the link.
          </p>
          <Flow
            id="flow-link"
            title="Sending a link"
            steps={[
              'Your browser encrypts the secret with a key derived from the link key.',
              'The ciphertext, the id and a hash of the retrieval token go to the server.',
              'The link key travels inside the link, after the #, which browsers never send to a server.',
              'Their browser derives the same token, proves it holds the link and gets the ciphertext. A one-time secret is deleted in that same step.',
              'Their browser decrypts the secret. It took the key out of the address bar as soon as the page loaded.',
            ]}
          >
            <LinkFlow />
          </Flow>
          <p>
            Opening works in reverse. The recipient’s browser derives the token from the key and presents it. The
            server compares hashes, hands over the ciphertext and, for a secret set to open once, deletes it in the same
            atomic step, so two people opening at the same moment can’t both get it. The page asks for a click before
            it fetches the ciphertext, which stops link previews in chat apps from using up a one-time secret. As soon
            as it has read the key, it removes it from the address bar and from the history entry.
          </p>
          <p>
            The id, the expiry and the flags are bound into the encryption as associated data. If the server changed
            “opens once” to “opens many times”, or put one secret’s ciphertext under another id, decryption would fail
            instead of succeeding on altered terms.
          </p>
          <p>
            A passphrase adds a second key. Your browser stretches it with Argon2id, using 64 MiB of memory and 3
            passes, and feeds the result into the same HKDF as the link key, so both are needed. A leaked link alone
            opens nothing, and someone holding only the ciphertext can’t even start guessing the passphrase, because
            every guess also needs the link key.
          </p>
        </Section>

        <Section id="requesting" title="Asking for a secret">
          <p>
            Sometimes the secret has to travel the other way. You need a colleague’s database password, and you’d
            rather no key travelled in a message at all. The{' '}
            <Link to="/request" className="link">
              Request
            </Link>{' '}
            page handles this with public-key cryptography.
          </p>
          <p>
            Your browser makes a random 32-byte seed and expands it into an X-Wing key pair. The public key goes to the
            server. The link you send carries a fingerprint of that public key: 160 bits of SHA3-256, written as 32
            characters.
          </p>
          <Flow
            id="flow-request"
            title="Asking for a secret"
            steps={[
              'Your browser makes a key pair. The private seed stays with you, sealed in browser storage.',
              'The public key goes to the server. The link carries its fingerprint, after the #.',
              'Their browser fetches the public key and checks it against the fingerprint. If the two differ, it won’t send.',
              'Their browser encrypts the reply to your public key and uploads it.',
              'Your browser decrypts the reply, then deletes the seed and the reply.',
            ]}
          >
            <RequestFlow />
          </Flow>
          <p>
            When your colleague opens the link, their browser fetches the public key and checks it against the
            fingerprint. If the server, or anyone in its place, hands over a different key, the check fails and the page
            refuses to send. Finding another key with the same fingerprint would take around 2<sup>160</sup> attempts.
            If it matches, their browser runs X-Wing encapsulation against your public key, derives an encryption key
            from the shared secret, and encrypts and uploads the reply. Only your seed can recover that shared secret.
          </p>
          <p>
            The seed isn’t kept in readable form. Your browser encrypts it with AES-GCM under a key that WebCrypto
            created as non-extractable and keeps in IndexedDB. The page can use that key but can’t read it out, and the
            stored request doesn’t contain the seed itself. Once you’ve read the reply, the seed and the reply are
            deleted.
          </p>
        </Section>

        <Section id="x-wing" title="Why X-Wing">
          <p>
            The public-key cryptography in wide use today, X25519 included, would fall to a large quantum computer
            running Shor’s algorithm. No such computer exists yet. Encrypted traffic can be recorded now and kept,
            though, so a reply that has to stay private for years shouldn’t depend on when one arrives. NIST’s transition
            plan, <Cite id="IR 8547" />, sets out the move away from these algorithms.
          </p>
          <p>
            ML-KEM-768 is NIST’s post-quantum key encapsulation mechanism, standardised as <Cite id="FIPS 203" />. It’s
            built on module lattices and designed to resist the quantum attacks that break X25519. It’s also much younger, and has
            had less time under public attack. X-Wing runs both, then hashes the two shared secrets together with the
            X25519 ciphertext and public key under SHA3-256. The key it produces stays secret as long as either
            ML-KEM-768 or X25519 holds.
          </p>
          <p>
            X-Wing is specified in an <Cite id="X-Wing draft">IETF draft</Cite>, with a security proof in{' '}
            <Cite id="ePrint 2024/039" /> that builds on earlier work on combining KEMs, <Cite id="ePrint 2018/903" />.
            Our library is tested against the draft’s vectors, which haven’t changed between draft 06 and the current
            draft 11. NIST’s <Cite id="SP 800-227" /> covers combining KEMs this way, and Signal’s{' '}
            <Cite id="PQXDH" /> and Apple’s iMessage <Cite id="PQ3" /> also pair a post-quantum KEM with an
            elliptic-curve exchange.
          </p>
          <p>
            Two implementation details matter as much as the choice of algorithm. Both the server and the sender’s
            browser reject an X25519 public key that would produce an all-zero shared secret, the simplest way to force
            a predictable key. And timing leaks have broken real Kyber implementations:{' '}
            <Cite id="ePrint 2024/1049">KyberSlash</Cite> recovered keys from code that divided by a secret value. The
            ml-kem crate we use does that step with a multiplication and a shift instead, and decapsulation only runs on
            your own device, once per request, so there’s no remote service to time.
          </p>
          <p>
            Links don’t need any of this. They use a random 256-bit symmetric key and no key exchange. Grover’s
            algorithm, the best known quantum attack on such a key, would still need on the order of 2<sup>128</sup>{' '}
            operations.
          </p>
        </Section>

        <Section id="server" title="What the server sees">
          <p>The server is built to be an uninteresting target. This is everything it handles, and what it never gets.</p>
          <Flow
            id="flow-server"
            title="What crosses the # boundary"
            steps={[
              'The ciphertext, its expiry and flags, and a hash of the retrieval token cross to the server.',
              'The key and the passphrase stay in the browser. The key lives after the #, and the passphrase never leaves the page.',
            ]}
          >
            <ServerView />
          </Flow>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="rounded-lg border border-line p-4">
              <h3 className="font-medium text-ink">The server sees</h3>
              <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
                <li>The ciphertext and its size</li>
                <li>The expiry, and whether it opens once, needs a passphrase or is a file</li>
                <li>SHA3-256 hashes of the tokens</li>
                <li>For requests, the public key</li>
                <li>IP addresses and the timing of each request</li>
                <li>An email address, only if you ask for a notice, until it’s sent</li>
              </ul>
            </div>
            <div className="rounded-lg border border-line p-4">
              <h3 className="font-medium text-ink">It never receives</h3>
              <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
                <li>The link key</li>
                <li>The passphrase</li>
                <li>The plaintext</li>
                <li>The file name</li>
                <li>A request’s private seed</li>
              </ul>
            </div>
          </div>
          <p>
            The tokens are why an id on its own is useless. Opening, emailing, collecting and revoking all need a token
            derived from the link, and the server keeps only a hash of each, so an id that turns up in a log can’t open
            or burn anything.
          </p>
        </Section>

        <Section id="limits" title="The threat model, and its limits">
          <p>
            Quantum Share protects a secret from the server’s operator, from anyone who breaches its storage or backups,
            from someone watching the network, from someone recording traffic for a future quantum computer, from a
            server that swaps a request’s public key or edits a secret’s terms, and from link previewers.
          </p>
          <Flow
            id="flow-threat"
            title="Where the protection stops"
            steps={[
              'The protected zone covers the network and the server, which only ever handle ciphertext.',
              'Attacks on the server, on stored data, or on traffic recorded for later meet ciphertext they can’t open.',
              'The two devices sit outside that zone. If either is compromised, so is the secret.',
            ]}
          >
            <ThreatFlow />
          </Flow>
          <p>It doesn’t protect against:</p>
          <ul className="list-disc space-y-3 pl-5">
            <li>
              <strong className="font-medium text-ink">A compromised device.</strong> Malware, a malicious browser
              extension or someone at the keyboard sees what you see.
            </li>
            <li>
              <strong className="font-medium text-ink">The server sending malicious JavaScript.</strong> This is the
              hard limit for any web app that encrypts in the browser: whoever runs the server controls the code your
              browser runs. Subresource Integrity doesn’t change that, because the same server sends the page that lists
              the hashes. What we do instead is make the code checkable. The build is reproducible, every release
              publishes the hash of each file it serves with build provenance, and a script compares a live site against
              a release. That shows what the site served when you checked. The <Code>qshare</Code> command-line tool, or
              running your own server, removes the dependency on served code.
            </li>
            <li>
              <strong className="font-medium text-ink">A full link that’s forwarded or pasted somewhere public.</strong>{' '}
              Anyone with it can open the secret, once. For a channel you don’t trust, add a passphrase and send it
              another way.
            </li>
            <li>
              <strong className="font-medium text-ink">The recipient keeping a copy.</strong> Once it’s decrypted, it’s
              theirs.
            </li>
            <li>
              <strong className="font-medium text-ink">Traffic analysis.</strong> The server sees who uploads and
              opens, when, from which IP addresses, and how large the ciphertext is.
            </li>
            <li>
              <strong className="font-medium text-ink">A weak passphrase, once the link has leaked.</strong> Argon2id
              slows guessing down. It doesn’t make a short passphrase safe.
            </li>
          </ul>
          <p>
            None of this makes Quantum Share impossible to compromise; nothing is. It moves the risk to the two ends,
            where you can see it, and it says plainly what the design relies on.
          </p>
        </Section>

        <Section id="primitives" title="Primitives">
          <dl className="divide-y divide-line border-y border-line text-sm sm:hidden">
            {PRIMITIVES.map(([name, use, refs]) => (
              <div key={name} className="py-3">
                <dt className="font-mono text-[0.85rem] font-medium text-ink">{name}</dt>
                <dd className="mt-1">{use}</dd>
                <dd className="mt-1">
                  {refs.map((id, i) => (
                    <span key={id}>
                      {i > 0 && ', '}
                      <Cite id={id} />
                    </span>
                  ))}
                </dd>
              </div>
            ))}
          </dl>
          <div className="hidden sm:block">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-line-strong text-ink">
                  <th scope="col" className="py-2 pr-4 font-medium">
                    Primitive
                  </th>
                  <th scope="col" className="py-2 pr-4 font-medium">
                    What it does here
                  </th>
                  <th scope="col" className="py-2 font-medium">
                    Specification
                  </th>
                </tr>
              </thead>
              <tbody>
                {PRIMITIVES.map(([name, use, refs]) => (
                  <tr key={name} className="border-b border-line align-top">
                    <th scope="row" className="py-2 pr-4 font-mono text-[0.85rem] font-medium whitespace-nowrap text-ink">
                      {name}
                    </th>
                    <td className="py-2 pr-4">{use}</td>
                    <td className="py-2">
                      {refs.map((id, i) => (
                        <span key={id}>
                          {i > 0 && ', '}
                          <Cite id={id} />
                        </span>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>

        <Section id="checking" title="Checking our work">
          <p>
            The cryptography is one Rust library, compiled to WebAssembly for the browser and used directly by the CLI,
            so both run the same code. It’s tested against known-answer vectors for ML-KEM-768, X-Wing,
            XChaCha20-Poly1305, HKDF, Argon2id and SHA3-256, and against frozen vectors for both envelope formats, so a
            change that breaks old links fails the build. End-to-end tests run every flow in desktop and mobile browsers
            against both server backends, including a server that swaps the request key.
          </p>
          <p>
            The full{' '}
            <a href={`${REPO_URL}/blob/main/docs/threat-model.md`} className="link" rel="noopener">
              threat model
            </a>{' '}
            and our{' '}
            <a href={`${REPO_URL}/blob/main/SECURITY.md`} className="link" rel="noopener">
              security policy
            </a>{' '}
            explain how to verify a release or a live deployment. To report a vulnerability, email{' '}
            <a href="mailto:security@brainfish.ai" className="link">
              security@brainfish.ai
            </a>
            . For how the app works day to day, see{' '}
            <Link to="/how-it-works" className="link">
              How it works
            </Link>
            .
          </p>
        </Section>

        <Section id="references" title="References">
          <ol className="list-decimal space-y-2 pl-5 text-sm">
            {REFERENCES.map((r) => (
              <li key={r.id}>
                <a href={r.url} className="link" rel="noopener">
                  {r.id}: {r.title}
                </a>
                . {r.publisher}.
              </li>
            ))}
          </ol>
        </Section>
      </article>
    </Card>
  );
}
