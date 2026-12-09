import type { FAQPage, Organization, SoftwareApplication, TechArticle, WithContext } from 'schema-dts';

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

export interface Reference {
  /** Short name used in the text, such as "FIPS 203". */
  id: string;
  title: string;
  publisher: string;
  url: string;
}

// Each link was checked against the publisher's page. Keep the titles as the publishers write them.
export const REFERENCES: Reference[] = [
  { id: 'FIPS 203', title: 'Module-Lattice-Based Key-Encapsulation Mechanism Standard', publisher: 'NIST, 2024', url: 'https://csrc.nist.gov/pubs/fips/203/final' },
  { id: 'FIPS 202', title: 'SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions', publisher: 'NIST, 2015', url: 'https://csrc.nist.gov/pubs/fips/202/final' },
  { id: 'SP 800-227', title: 'Recommendations for Key-Encapsulation Mechanisms', publisher: 'NIST, 2025', url: 'https://csrc.nist.gov/pubs/sp/800/227/final' },
  { id: 'IR 8547', title: 'Transition to Post-Quantum Cryptography Standards', publisher: 'NIST, 2026', url: 'https://csrc.nist.gov/pubs/ir/8547/final' },
  { id: 'SP 800-38D', title: 'Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC', publisher: 'NIST, 2007', url: 'https://csrc.nist.gov/pubs/sp/800/38/d/final' },
  { id: 'RFC 7748', title: 'Elliptic Curves for Security', publisher: 'IRTF, 2016', url: 'https://www.rfc-editor.org/rfc/rfc7748' },
  { id: 'RFC 8439', title: 'ChaCha20 and Poly1305 for IETF Protocols', publisher: 'IRTF, 2018', url: 'https://www.rfc-editor.org/rfc/rfc8439' },
  { id: 'XChaCha draft', title: 'XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305', publisher: 'IRTF CFRG, draft-irtf-cfrg-xchacha', url: 'https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/' },
  { id: 'RFC 5869', title: 'HMAC-based Extract-and-Expand Key Derivation Function (HKDF)', publisher: 'IETF, 2010', url: 'https://www.rfc-editor.org/rfc/rfc5869' },
  { id: 'RFC 9106', title: 'Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications', publisher: 'IRTF, 2021', url: 'https://www.rfc-editor.org/rfc/rfc9106' },
  { id: 'X-Wing draft', title: 'X-Wing: general-purpose hybrid post-quantum KEM', publisher: 'IETF, draft-connolly-cfrg-xwing-kem', url: 'https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/' },
  { id: 'ePrint 2024/039', title: 'X-Wing: The Hybrid KEM You’ve Been Looking For', publisher: 'Barbosa, Connolly, Duarte, Kaiser, Schwabe, Varner and Westerbaan', url: 'https://eprint.iacr.org/2024/039' },
  { id: 'ePrint 2018/903', title: 'Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange', publisher: 'Bindel, Brendel, Fischlin, Goncalves and Stebila', url: 'https://eprint.iacr.org/2018/903' },
  { id: 'ePrint 2024/1049', title: 'KyberSlash: Exploiting secret-dependent division timings in Kyber implementations', publisher: 'Bernstein, Bhargavan, Bhasin, Chattopadhyay, Chia, Kannwischer, Kiefer, Paiva, Ravi and Tamvada', url: 'https://eprint.iacr.org/2024/1049' },
  { id: 'PQXDH', title: 'The PQXDH Key Agreement Protocol', publisher: 'Signal', url: 'https://signal.org/docs/specifications/pqxdh/' },
  { id: 'PQ3', title: 'iMessage with PQ3: The new state of the art in quantum-secure messaging at scale', publisher: 'Apple Security Research', url: 'https://security.apple.com/blog/imessage-pq3/' },
];

export const ARTICLE = {
  path: '/security',
  headline: 'How Quantum Share keeps a secret: post-quantum, zero-knowledge, burn after reading',
  description:
    'How Quantum Share encrypts a secret in your browser, why requests use the X-Wing hybrid of ML-KEM-768 and X25519, what the server can and can’t see, and where the protection ends.',
  image: '/og-security.png',
  imageAlt: 'How Quantum Share keeps a secret: a locked lattice vault, with X-Wing, XChaCha20-Poly1305 and Argon2id.',
  published: '2026-12-09',
  modified: '2026-12-09',
};

export function articleJsonLd(): WithContext<TechArticle> {
  return {
    '@context': 'https://schema.org',
    '@type': 'TechArticle',
    '@id': `${SITE_URL}${ARTICLE.path}#article`,
    headline: ARTICLE.headline,
    description: ARTICLE.description,
    url: `${SITE_URL}${ARTICLE.path}`,
    mainEntityOfPage: `${SITE_URL}${ARTICLE.path}`,
    image: `${SITE_URL}${ARTICLE.image}`,
    datePublished: ARTICLE.published,
    dateModified: ARTICLE.modified,
    inLanguage: 'en',
    author: { '@id': ORG_ID },
    publisher: { '@id': ORG_ID },
    about: { '@id': `${SITE_URL}/#software` },
    proficiencyLevel: 'Expert',
    keywords: ['post-quantum cryptography', 'X-Wing', 'ML-KEM-768', 'X25519', 'XChaCha20-Poly1305', 'zero-knowledge encryption'],
    citation: REFERENCES.map((r) => ({ '@type': 'CreativeWork', name: `${r.id}: ${r.title}`, url: r.url })),
  };
}
