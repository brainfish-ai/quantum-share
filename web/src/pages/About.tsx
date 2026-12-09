export default function About() {
  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8 py-12">
      <h1 className="text-4xl font-bold text-gray-900 mb-6">About Quantum Share</h1>

      <div className="prose prose-lg max-w-none space-y-8">
        <section className="bg-white rounded-lg shadow-md p-6">
          <h2 className="text-2xl font-semibold text-gray-900 mb-4">What is Quantum Share?</h2>
          <p className="text-gray-700">
            Quantum Share is an open-source, post-quantum secure alternative to Yopass for sharing
            secrets (passwords, API keys, files) via one-time links. It uses modern cryptography
            to protect your secrets against both classical and quantum adversaries.
          </p>
        </section>

        <section className="bg-white rounded-lg shadow-md p-6">
          <h2 className="text-2xl font-semibold text-gray-900 mb-4">Why Post-Quantum?</h2>
          <p className="text-gray-700 mb-4">
            Large-scale quantum computers threaten many widely-used cryptographic algorithms.
            NIST has standardized post-quantum cryptography (PQC) algorithms to protect against
            these future threats.
          </p>
          <p className="text-gray-700">
            Quantum Share uses{' '}
            <strong>ML-KEM-768 (Module-Lattice Key Encapsulation Mechanism)</strong>, also known
            as CRYSTALS-Kyber, which is standardized in NIST FIPS 203. This provides security
            against adversaries with access to large quantum computers.
          </p>
        </section>

        <section className="bg-white rounded-lg shadow-md p-6">
          <h2 className="text-2xl font-semibold text-gray-900 mb-4">Encryption Modes</h2>

          <div className="space-y-4">
            <div>
              <h3 className="text-lg font-semibold text-gray-900 mb-2">Classic Mode</h3>
              <ul className="list-disc list-inside text-gray-700 space-y-1 ml-4">
                <li>Uses XChaCha20-Poly1305 authenticated encryption</li>
                <li>256-bit random key stored in URL fragment (never sent to server)</li>
                <li>Already quantum-resistant against passive adversaries (Grover's algorithm only
                  provides quadratic speedup, so 256-bit keys remain secure)</li>
                <li>Simpler and faster than PQC mode</li>
              </ul>
            </div>

            <div>
              <h3 className="text-lg font-semibold text-gray-900 mb-2">Post-Quantum Mode</h3>
              <ul className="list-disc list-inside text-gray-700 space-y-1 ml-4">
                <li>Hybrid construction: X25519 + ML-KEM-768</li>
                <li>XChaCha20-Poly1305 for data encryption</li>
                <li>Recipient generates a keypair; sender encrypts to their public key</li>
                <li>Secure against both classical and quantum adversaries</li>
                <li>Even if ML-KEM is broken, X25519 provides fallback security</li>
              </ul>
            </div>
          </div>
        </section>

        <section className="bg-white rounded-lg shadow-md p-6">
          <h2 className="text-2xl font-semibold text-gray-900 mb-4">Threat Model</h2>
          <p className="text-gray-700 mb-4">
            Quantum Share protects against:
          </p>
          <ul className="list-disc list-inside text-gray-700 space-y-1 ml-4 mb-4">
            <li>Server compromise (server never sees plaintext or keys)</li>
            <li>Network eavesdropping (end-to-end encryption)</li>
            <li>Future quantum computers (post-quantum algorithms)</li>
            <li>"Store now, decrypt later" attacks</li>
          </ul>
          <p className="text-gray-700">
            <strong>Not protected against:</strong>
          </p>
          <ul className="list-disc list-inside text-gray-700 space-y-1 ml-4">
            <li>Compromised sender or recipient devices</li>
            <li>Man-in-the-middle attacks (use HTTPS!)</li>
            <li>Weak passphrases (if used)</li>
          </ul>
        </section>

        <section className="bg-white rounded-lg shadow-md p-6">
          <h2 className="text-2xl font-semibold text-gray-900 mb-4">Comparison to Yopass</h2>
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-gray-200">
              <thead>
                <tr>
                  <th className="px-4 py-3 text-left text-sm font-semibold text-gray-900">
                    Feature
                  </th>
                  <th className="px-4 py-3 text-left text-sm font-semibold text-gray-900">
                    Yopass
                  </th>
                  <th className="px-4 py-3 text-left text-sm font-semibold text-gray-900">
                    Quantum Share
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200">
                <tr>
                  <td className="px-4 py-3 text-sm text-gray-700">Encryption</td>
                  <td className="px-4 py-3 text-sm text-gray-700">OpenPGP symmetric</td>
                  <td className="px-4 py-3 text-sm text-gray-700">
                    XChaCha20-Poly1305 / ML-KEM-768
                  </td>
                </tr>
                <tr>
                  <td className="px-4 py-3 text-sm text-gray-700">Post-Quantum</td>
                  <td className="px-4 py-3 text-sm text-gray-700">No</td>
                  <td className="px-4 py-3 text-sm text-gray-700">
                    Yes (NIST FIPS 203)
                  </td>
                </tr>
                <tr>
                  <td className="px-4 py-3 text-sm text-gray-700">Key in URL</td>
                  <td className="px-4 py-3 text-sm text-gray-700">Yes</td>
                  <td className="px-4 py-3 text-sm text-gray-700">Yes (classic) / No (PQC)</td>
                </tr>
                <tr>
                  <td className="px-4 py-3 text-sm text-gray-700">One-time links</td>
                  <td className="px-4 py-3 text-sm text-gray-700">Yes</td>
                  <td className="px-4 py-3 text-sm text-gray-700">Yes</td>
                </tr>
                <tr>
                  <td className="px-4 py-3 text-sm text-gray-700">File sharing</td>
                  <td className="px-4 py-3 text-sm text-gray-700">Yes</td>
                  <td className="px-4 py-3 text-sm text-gray-700">Yes</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section className="bg-white rounded-lg shadow-md p-6">
          <h2 className="text-2xl font-semibold text-gray-900 mb-4">Self-Hosting</h2>
          <p className="text-gray-700 mb-4">
            Quantum Share is designed to be easy to self-host. Use the provided Docker Compose
            setup:
          </p>
          <pre className="bg-gray-900 text-gray-100 p-4 rounded-lg overflow-x-auto text-sm">
            {`docker-compose up -d`}
          </pre>
          <p className="text-gray-700 mt-4">
            See the{' '}
            <a
              href="https://github.com/brainfish-ai/quantum-share"
              className="text-brainfish-600 hover:text-brainfish-700 font-medium"
            >
              GitHub repository
            </a>{' '}
            for full documentation.
          </p>
        </section>

        <section className="bg-white rounded-lg shadow-md p-6">
          <h2 className="text-2xl font-semibold text-gray-900 mb-4">Open Source</h2>
          <p className="text-gray-700">
            Quantum Share is open source under the MIT License. Contributions are welcome!
            Visit our{' '}
            <a
              href="https://github.com/brainfish-ai/quantum-share"
              className="text-brainfish-600 hover:text-brainfish-700 font-medium"
            >
              GitHub repository
            </a>{' '}
            to learn more.
          </p>
        </section>

        <section className="bg-brainfish-50 border border-brainfish-200 rounded-lg p-6">
          <h2 className="text-2xl font-semibold text-brainfish-900 mb-4">
            Built by Brainfish
          </h2>
          <p className="text-brainfish-800">
            Quantum Share is developed by{' '}
            <a
              href="https://brainfish.ai"
              className="text-brainfish-600 hover:text-brainfish-700 font-medium"
            >
              Brainfish
            </a>
            , a company focused on AI-powered solutions. We believe in building secure,
            privacy-respecting tools that protect users' data against future threats.
          </p>
        </section>
      </div>
    </div>
  );
}
