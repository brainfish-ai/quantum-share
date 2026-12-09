import { useState } from 'react';
import { decryptString, base64UrlToBytes } from '@quantum-share/crypto';
import type { ClassicEncrypted } from '@quantum-share/crypto';

interface DecryptSecretProps {
  secretId: string;
  metadata: any;
  encryptionKey: string;
}

export default function DecryptSecret({
  secretId,
  metadata,
  encryptionKey,
}: DecryptSecretProps) {
  const [passphrase, setPassphrase] = useState('');
  const [loading, setLoading] = useState(false);
  const [decrypted, setDecrypted] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [revealed, setRevealed] = useState(false);

  async function handleDecrypt(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      // Fetch encrypted data from server
      const response = await fetch(`/api/secrets/${secretId}/decrypt`, {
        method: 'POST',
      });

      if (!response.ok) {
        if (response.status === 404) {
          throw new Error('Secret not found or has already been viewed');
        }
        throw new Error('Failed to decrypt secret');
      }

      const data = await response.json();
      const encrypted: ClassicEncrypted = data.encrypted;

      // Decrypt in browser
      const key = base64UrlToBytes(encryptionKey);
      const plaintext = await decryptString(
        encrypted,
        key,
        passphrase || undefined
      );

      setDecrypted(plaintext);
      setRevealed(true);
    } catch (err) {
      console.error('Decryption error:', err);
      if (err instanceof Error) {
        setError(err.message);
      } else {
        setError('Failed to decrypt secret. Check your passphrase and try again.');
      }
    } finally {
      setLoading(false);
    }
  }

  function copyToClipboard() {
    if (decrypted) {
      navigator.clipboard.writeText(decrypted);
      alert('Secret copied to clipboard!');
    }
  }

  if (revealed && decrypted) {
    return (
      <div className="space-y-4">
        <div className="bg-green-50 border border-green-200 rounded-lg p-4">
          <p className="text-sm text-green-800 font-medium">
            ✅ Secret decrypted successfully
          </p>
          {metadata.oneTime && (
            <p className="text-sm text-green-700 mt-1">
              This secret has been permanently deleted from the server.
            </p>
          )}
        </div>

        <div>
          <label className="block text-sm font-medium text-gray-700 mb-2">
            Decrypted Secret
          </label>
          <div className="relative">
            <textarea
              readOnly
              value={decrypted}
              rows={8}
              className="w-full px-3 py-2 border border-gray-300 rounded-md bg-gray-50 font-mono text-sm"
            />
            <button
              onClick={copyToClipboard}
              className="absolute top-2 right-2 px-3 py-1 bg-brainfish-600 text-white text-sm rounded hover:bg-brainfish-700 transition-colors"
            >
              Copy
            </button>
          </div>
        </div>

        <div className="bg-yellow-50 border border-yellow-200 rounded-lg p-4">
          <p className="text-sm text-yellow-800">
            ⚠️ <strong>Security notice:</strong> Make sure to copy this secret now. Close
            this tab when done to prevent unauthorized access.
          </p>
        </div>
      </div>
    );
  }

  return (
    <form onSubmit={handleDecrypt} className="space-y-4">
      {metadata.hasPassphrase && (
        <div>
          <label
            htmlFor="passphrase"
            className="block text-sm font-medium text-gray-700 mb-2"
          >
            Passphrase <span className="text-red-500">*</span>
          </label>
          <input
            type="password"
            id="passphrase"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            required
            placeholder="Enter the passphrase"
            className="w-full px-3 py-2 border border-gray-300 rounded-md focus:ring-2 focus:ring-brainfish-500 focus:border-transparent"
          />
          <p className="text-xs text-gray-500 mt-1">
            This secret requires a passphrase to decrypt.
          </p>
        </div>
      )}

      {error && (
        <div className="bg-red-50 border border-red-200 rounded-lg p-4">
          <p className="text-sm text-red-800">{error}</p>
        </div>
      )}

      <button
        type="submit"
        disabled={loading || (metadata.hasPassphrase && !passphrase)}
        className="w-full px-4 py-3 bg-brainfish-600 text-white rounded-md hover:bg-brainfish-700 transition-colors disabled:bg-gray-400 disabled:cursor-not-allowed font-medium"
      >
        {loading ? 'Decrypting...' : 'Reveal Secret'}
      </button>

      {!encryptionKey && (
        <div className="bg-red-50 border border-red-200 rounded-lg p-4">
          <p className="text-sm text-red-800">
            ⚠️ <strong>Error:</strong> Encryption key not found in URL. Make sure you
            copied the complete link including everything after the # symbol.
          </p>
        </div>
      )}
    </form>
  );
}
