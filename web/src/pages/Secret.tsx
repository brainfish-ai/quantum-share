import { useEffect, useState } from 'react';
import { useParams, useLocation } from 'react-router-dom';
import DecryptSecret from '../components/DecryptSecret';

export default function Secret() {
  const { id } = useParams<{ id: string }>();
  const location = useLocation();
  const [loading, setLoading] = useState(true);
  const [metadata, setMetadata] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!id) {
      setError('Invalid secret ID');
      setLoading(false);
      return;
    }

    fetchMetadata();
  }, [id]);

  async function fetchMetadata() {
    try {
      const response = await fetch(`/api/secrets/${id}`);
      if (!response.ok) {
        if (response.status === 404) {
          setError('Secret not found or has expired');
        } else {
          setError('Failed to load secret');
        }
        setLoading(false);
        return;
      }

      const data = await response.json();
      setMetadata(data.metadata);
      setLoading(false);
    } catch (err) {
      console.error('Failed to fetch metadata:', err);
      setError('Failed to load secret');
      setLoading(false);
    }
  }

  if (loading) {
    return (
      <div className="max-w-2xl mx-auto px-4 sm:px-6 lg:px-8 py-12">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-brainfish-600 mx-auto"></div>
          <p className="mt-4 text-gray-600">Loading secret...</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="max-w-2xl mx-auto px-4 sm:px-6 lg:px-8 py-12">
        <div className="bg-red-50 border border-red-200 rounded-lg p-6 text-center">
          <span className="text-4xl mb-4 block">⚠️</span>
          <h2 className="text-xl font-semibold text-red-900 mb-2">{error}</h2>
          <p className="text-sm text-red-700">
            This secret may have already been viewed or has expired.
          </p>
        </div>
      </div>
    );
  }

  if (!metadata) {
    return null;
  }

  // Extract key from URL fragment
  const fragment = location.hash.slice(1); // Remove '#'

  return (
    <div className="max-w-2xl mx-auto px-4 sm:px-6 lg:px-8 py-12">
      <div className="text-center mb-8">
        <h1 className="text-3xl font-bold text-gray-900 mb-2">Encrypted Secret</h1>
        <p className="text-gray-600">
          This secret is encrypted and will be deleted after viewing.
        </p>
      </div>

      <div className="bg-white rounded-lg shadow-md p-6 mb-6">
        <div className="grid grid-cols-2 gap-4 text-sm mb-6">
          <div>
            <span className="text-gray-600">Mode:</span>
            <span className="ml-2 font-medium">
              {metadata.mode === 'classic' ? 'Classic' : 'Post-Quantum'}
            </span>
          </div>
          <div>
            <span className="text-gray-600">Type:</span>
            <span className="ml-2 font-medium">
              {metadata.isFile ? `File (${metadata.fileName})` : 'Text'}
            </span>
          </div>
          <div>
            <span className="text-gray-600">One-time:</span>
            <span className="ml-2 font-medium">{metadata.oneTime ? 'Yes' : 'No'}</span>
          </div>
          <div>
            <span className="text-gray-600">Passphrase:</span>
            <span className="ml-2 font-medium">
              {metadata.hasPassphrase ? 'Required' : 'Not required'}
            </span>
          </div>
        </div>

        {metadata.oneTime && (
          <div className="bg-yellow-50 border border-yellow-200 rounded-lg p-4 mb-6">
            <p className="text-sm text-yellow-800 font-medium">
              ⚠️ Warning: This secret will be permanently deleted after you view it.
            </p>
          </div>
        )}

        <DecryptSecret secretId={id!} metadata={metadata} encryptionKey={fragment} />
      </div>
    </div>
  );
}
