import { useSearchParams } from 'react-router';
import { AlertCircle } from 'lucide-react';
import { Alert, Heading, PageHead } from '../components/ui';

export default function ExpiredLinkPage() {
  const [params] = useSearchParams();
  const reason = params.get('reason') || 'invalid';

  const title = reason === 'used' 
    ? 'Link already used'
    : reason === 'expired'
    ? 'Link expired'
    : 'Invalid link';

  const message = reason === 'used'
    ? 'This link has already been used and cannot be accessed again. Quantum Share links open once for security.'
    : reason === 'expired'
    ? 'This link has expired and is no longer available. Quantum Share links expire after a set time for security.'
    : 'This link is invalid or has been revoked. It may have been mistyped, already used, or expired.';

  return (
    <div className="max-w-2xl mx-auto space-y-6">
      <PageHead title={title} />

      <div className="text-center space-y-4">
        <div className="flex justify-center">
          <div className="rounded-full bg-red-50 dark:bg-red-900/20 p-4">
            <AlertCircle className="w-12 h-12 text-red-600 dark:text-red-400" />
          </div>
        </div>

        <Heading>{title}</Heading>

        <Alert tone="danger">
          {message}
        </Alert>

        <div className="text-sm text-gray-600 dark:text-gray-400 space-y-2">
          <p>
            For your security, Quantum Share links:
          </p>
          <ul className="list-disc list-inside space-y-1">
            <li>Open only once</li>
            <li>Expire after a set time</li>
            <li>Cannot be reopened or reused</li>
          </ul>
        </div>

        <div className="pt-4">
          <a href="/" className="inline-flex items-center text-sm font-medium text-blue-600 dark:text-blue-400 hover:underline">
            ← Create a new secret
          </a>
        </div>
      </div>
    </div>
  );
}
