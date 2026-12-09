import { useState } from 'react';
import CreateSecret from '../components/CreateSecret';

export default function Home() {
  const [mode, setMode] = useState<'classic' | 'pqc'>('classic');

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8 py-12">
      <div className="text-center mb-12">
        <h1 className="text-4xl font-bold text-gray-900 mb-4">
          Share Secrets Securely
        </h1>
        <p className="text-lg text-gray-600 max-w-2xl mx-auto">
          End-to-end encrypted, one-time secret sharing with post-quantum cryptography.
          Your secrets are encrypted in your browser and never stored in plaintext.
        </p>
      </div>

      <div className="bg-white rounded-lg shadow-md p-6 mb-8">
        <div className="flex justify-center mb-6">
          <div className="inline-flex rounded-lg border border-gray-300 p-1">
            <button
              onClick={() => setMode('classic')}
              className={`px-6 py-2 rounded-md font-medium transition-colors ${
                mode === 'classic'
                  ? 'bg-brainfish-600 text-white'
                  : 'text-gray-700 hover:bg-gray-100'
              }`}
            >
              Classic Mode
            </button>
            <button
              onClick={() => setMode('pqc')}
              className={`px-6 py-2 rounded-md font-medium transition-colors ${
                mode === 'pqc'
                  ? 'bg-brainfish-600 text-white'
                  : 'text-gray-700 hover:bg-gray-100'
              }`}
            >
              Post-Quantum Mode
            </button>
          </div>
        </div>

        <div className="mb-6 p-4 bg-blue-50 rounded-lg border border-blue-200">
          {mode === 'classic' ? (
            <div>
              <h3 className="font-semibold text-blue-900 mb-2">Classic Mode</h3>
              <p className="text-sm text-blue-800">
                Uses XChaCha20-Poly1305 symmetric encryption with a 256-bit key stored in the
                URL fragment. The key never leaves your browser and is never sent to the server.
                Already quantum-resistant against passive attacks.
              </p>
            </div>
          ) : (
            <div>
              <h3 className="font-semibold text-blue-900 mb-2">
                Post-Quantum Mode (ML-KEM-768)
              </h3>
              <p className="text-sm text-blue-800">
                Uses hybrid X25519 + ML-KEM-768 (NIST FIPS 203) key encapsulation with
                XChaCha20-Poly1305 encryption. Provides security against both classical and
                quantum adversaries. The recipient generates a keypair, and you encrypt to
                their public key.
              </p>
            </div>
          )}
        </div>

        <CreateSecret mode={mode} />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="text-center">
          <div className="w-12 h-12 bg-brainfish-100 rounded-full flex items-center justify-center mx-auto mb-3">
            <span className="text-2xl">🔐</span>
          </div>
          <h3 className="font-semibold text-gray-900 mb-2">End-to-End Encrypted</h3>
          <p className="text-sm text-gray-600">
            Encryption happens in your browser. The server never sees your plaintext or keys.
          </p>
        </div>
        <div className="text-center">
          <div className="w-12 h-12 bg-brainfish-100 rounded-full flex items-center justify-center mx-auto mb-3">
            <span className="text-2xl">⚡</span>
          </div>
          <h3 className="font-semibold text-gray-900 mb-2">One-Time Secrets</h3>
          <p className="text-sm text-gray-600">
            Secrets are deleted after being viewed once and expire automatically.
          </p>
        </div>
        <div className="text-center">
          <div className="w-12 h-12 bg-brainfish-100 rounded-full flex items-center justify-center mx-auto mb-3">
            <span className="text-2xl">🛡️</span>
          </div>
          <h3 className="font-semibold text-gray-900 mb-2">Quantum-Resistant</h3>
          <p className="text-sm text-gray-600">
            Uses NIST-standardized post-quantum cryptography to protect against future threats.
          </p>
        </div>
      </div>
    </div>
  );
}
