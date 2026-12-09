import { useState } from 'react';
import { encryptString, bytesToBase64Url } from '@quantum-share/crypto';

interface CreateSecretProps {
  mode: 'classic' | 'pqc';
}

export default function CreateSecret({ mode }: CreateSecretProps) {
  const [secret, setSecret] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [expiry, setExpiry] = useState<'1h' | '1d' | '1w'>('1d');
  const [oneTime, setOneTime] = useState(true);
  const [loading, setLoading] = useState(false);
  const [shareUrl, setShareUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleCreateSecret(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      if (mode === 'classic') {
        // Classic mode: encrypt with random key
        const { encrypted, key } = await encryptString(
          secret,
          undefined,
          passphrase || undefined
        );

        // Send to API
        const response = await fetch('/api/secrets', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            encrypted,
            expiry,
            oneTime,
            hasPassphrase: !!passphrase,
            isFile: false,
          }),
        });

        if (!response.ok) {
          throw new Error('Failed to create secret');
        }

        const data = await response.json();

        // Build share URL with key in fragment
        const keyFragment = bytesToBase64Url(key);
        const url = `${window.location.origin}/s/${data.id}#${keyFragment}`;
        setShareUrl(url);
      } else {
        // PQC mode: Not implemented in UI yet (requires recipient keypair generation flow)
        setError('PQC mode UI coming soon. Use CLI for now.');
      }
    } catch (err) {
      console.error('Failed to create secret:', err);
      setError('Failed to create secret. Please try again.');
    } finally {
      setLoading(false);
    }
  }

  function copyToClipboard() {
    if (shareUrl) {
      navigator.clipboard.writeText(shareUrl);
      alert('Link copied to clipboard!');
    }
  }

  function reset() {
    setSecret('');
    setPassphrase('');
    setShareUrl(null);
    setError(null);
  }

  if (shareUrl) {
    return (
      <div className="space-y-4">
        <div className="bg-green-50 border border-green-200 rounded-lg p-4">
          <p className="text-sm text-green-800 font-medium mb-2">
            ✅ Secret created successfully!
          </p>
          <p className="text-sm text-green-700">
            Share this link with the recipient. It will expire in{' '}
            {expiry === '1h' ? '1 hour' : expiry === '1d' ? '1 day' : '1 week'}.
          </p>
        </div>

        <div className="bg-gray-50 rounded-lg p-4 border border-gray-300">
          <label className="block text-sm font-medium text-gray-700 mb-2">
            Share URL
          </label>
          <div className="flex space-x-2">
            <input
              type="text"
              readOnly
              value={shareUrl}
              className="flex-1 px-3 py-2 border border-gray-300 rounded-md bg-white text-sm font-mono"
            />
            <button
              onClick={copyToClipboard}
              className="px-4 py-2 bg-brainfish-600 text-white rounded-md hover:bg-brainfish-700 transition-colors text-sm font-medium"
            >
              Copy
            </button>
          </div>
        </div>

        <div className="bg-yellow-50 border border-yellow-200 rounded-lg p-4">
          <p className="text-sm text-yellow-800">
            ⚠️ <strong>Important:</strong> Copy this link now. For security reasons, you won't
            be able to retrieve it later.
          </p>
        </div>

        <button
          onClick={reset}
          className="w-full px-4 py-2 bg-gray-200 text-gray-700 rounded-md hover:bg-gray-300 transition-colors font-medium"
        >
          Create Another Secret
        </button>
      </div>
    );
  }

  return (
    <form onSubmit={handleCreateSecret} className="space-y-6">
      <div>
        <label htmlFor="secret" className="block text-sm font-medium text-gray-700 mb-2">
          Secret <span className="text-red-500">*</span>
        </label>
        <textarea
          id="secret"
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
          required
          rows={6}
          placeholder="Enter your secret text, password, or API key..."
          className="w-full px-3 py-2 border border-gray-300 rounded-md focus:ring-2 focus:ring-brainfish-500 focus:border-transparent"
        />
        <p className="text-xs text-gray-500 mt-1">
          Max 10 MB. Your secret is encrypted in your browser before being sent.
        </p>
      </div>

      <div>
        <label htmlFor="passphrase" className="block text-sm font-medium text-gray-700 mb-2">
          Passphrase (optional)
        </label>
        <input
          type="password"
          id="passphrase"
          value={passphrase}
          onChange={(e) => setPassphrase(e.target.value)}
          placeholder="Additional passphrase for extra security"
          className="w-full px-3 py-2 border border-gray-300 rounded-md focus:ring-2 focus:ring-brainfish-500 focus:border-transparent"
        />
        <p className="text-xs text-gray-500 mt-1">
          If set, the recipient will need both the link and this passphrase.
        </p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
          <label htmlFor="expiry" className="block text-sm font-medium text-gray-700 mb-2">
            Expiry
          </label>
          <select
            id="expiry"
            value={expiry}
            onChange={(e) => setExpiry(e.target.value as '1h' | '1d' | '1w')}
            className="w-full px-3 py-2 border border-gray-300 rounded-md focus:ring-2 focus:ring-brainfish-500 focus:border-transparent"
          >
            <option value="1h">1 Hour</option>
            <option value="1d">1 Day</option>
            <option value="1w">1 Week</option>
          </select>
        </div>

        <div>
          <label className="block text-sm font-medium text-gray-700 mb-2">Options</label>
          <label className="flex items-center space-x-2 cursor-pointer">
            <input
              type="checkbox"
              checked={oneTime}
              onChange={(e) => setOneTime(e.target.checked)}
              className="w-4 h-4 text-brainfish-600 border-gray-300 rounded focus:ring-brainfish-500"
            />
            <span className="text-sm text-gray-700">Burn after reading (one-time)</span>
          </label>
        </div>
      </div>

      {error && (
        <div className="bg-red-50 border border-red-200 rounded-lg p-4">
          <p className="text-sm text-red-800">{error}</p>
        </div>
      )}

      <button
        type="submit"
        disabled={loading || !secret}
        className="w-full px-4 py-3 bg-brainfish-600 text-white rounded-md hover:bg-brainfish-700 transition-colors disabled:bg-gray-400 disabled:cursor-not-allowed font-medium"
      >
        {loading ? 'Creating...' : 'Create Secret Link'}
      </button>
    </form>
  );
}
