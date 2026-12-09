import type { FAQPage, Organization, SoftwareApplication, WithContext } from 'schema-dts';

// Public facts about the site, shared by the page head, the visible FAQ and the JSON-LD that
// vite.config.ts writes into index.html. Nothing here may depend on the current secret.

export const SITE_URL = 'https://share.brainfish.ai';
export const SITE_NAME = 'Quantum Share by Brainfish';
export const HOME_TITLE = `${SITE_NAME} · Quantum-safe links that open once`;
export const REPO_URL = 'https://github.com/brainfish-ai/quantum-share';
export const DESCRIPTION =
  'Send a password or file as a link that opens once. Encrypted in your browser with quantum-safe cryptography; the server only stores ciphertext.';

export const FAQ: { q: string; a: string }[] = [
  {
    q: 'What is post-quantum encryption?',
    a: 'Encryption built to hold up against quantum computers. Requests use X-Wing: ML-KEM-768, the NIST standard FIPS 203, together with X25519. Links use a random 256-bit key, which a quantum computer can’t guess.',
  },
  {
    q: 'Why share secrets this way?',
    a: 'A password pasted into chat or email stays in message history for years. A Quantum Share link opens once and is then deleted, so there’s nothing left to leak.',
  },
  {
    q: 'Does the server see my secret?',
    a: 'No. Your browser encrypts it before it’s uploaded. The key is in the part of the link after the #, which browsers never send to a server, so the server only ever stores ciphertext.',
  },
  {
    q: 'How long do links last?',
    a: 'You choose 1 hour, 1 day or 1 week. A secret set to open once is deleted as soon as it’s read, even if it hasn’t expired.',
  },
  {
    q: 'Is it open source?',
    a: `Yes. The web app, server, Cloudflare Worker and the qshare command-line tool are on GitHub at ${REPO_URL}.`,
  },
];

const ORG_ID = 'https://www.brainfishai.com/#organization';

export function jsonLd(): WithContext<Organization | SoftwareApplication | FAQPage>[] {
  const organization: WithContext<Organization> = {
    '@context': 'https://schema.org',
    '@type': 'Organization',
    '@id': ORG_ID,
    name: 'Brainfish',
    legalName: 'Brainfish Pty Ltd',
    url: 'https://www.brainfishai.com',
    logo: 'https://www.brainfishai.com/assets/brand-logo.svg',
    sameAs: ['https://x.com/brainfishai', 'https://www.linkedin.com/company/brainfishai/'],
  };
  const app: WithContext<SoftwareApplication> = {
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    '@id': `${SITE_URL}/#software`,
    name: 'Quantum Share',
    url: `${SITE_URL}/`,
    description: DESCRIPTION,
    applicationCategory: 'SecurityApplication',
    operatingSystem: 'Web, Linux, macOS, Windows',
    image: `${SITE_URL}/og-image.png`,
    isAccessibleForFree: true,
    offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
    featureList: [
      'End-to-end encryption in the browser with XChaCha20-Poly1305',
      'Hybrid post-quantum key exchange: X-Wing (ML-KEM-768 + X25519)',
      'Optional passphrase, derived with Argon2id',
      'Links that open once, or expire after 1 hour, 1 day or 1 week',
      'Request mode: ask someone to send you a secret',
      'Command-line tool: qshare',
    ],
    publisher: { '@id': ORG_ID },
    creator: { '@id': ORG_ID },
    sameAs: REPO_URL,
  };
  const faq: WithContext<FAQPage> = {
    '@context': 'https://schema.org',
    '@type': 'FAQPage',
    '@id': `${SITE_URL}/#faq`,
    mainEntity: FAQ.map(({ q, a }) => ({
      '@type': 'Question',
      name: q,
      acceptedAnswer: { '@type': 'Answer', text: a },
    })),
  };
  return [organization, app, faq];
}

export interface PageMeta {
  title?: string;
  description?: string;
  /** Path to index under SITE_URL. Pages without one get `noindex`. */
  canonical?: string;
}
