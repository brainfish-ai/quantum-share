import { isRouteErrorResponse, Link, useRouteError } from 'react-router';
import { ApiError } from '../lib/api';
import { Card, Heading } from '../components/ui';

export default function ErrorPage() {
  const error = useRouteError();
  if (isRouteErrorResponse(error) && error.status === 404) return <NotFound />;
  const message =
    error instanceof ApiError
      ? error.message
      : 'Something went wrong loading this page. Reload to try again.';
  return (
    <Card>
      <Heading focus>Couldn't load this page</Heading>
      <p className="mt-2 text-ink-subtle">{message}</p>
      <div className="mt-6 flex flex-wrap gap-3">
        <button type="button" className="btn-primary" onClick={() => window.location.reload()}>
          Reload
        </button>
        <Link to="/" className="btn-secondary">
          Go to the start
        </Link>
      </div>
    </Card>
  );
}

export function NotFound() {
  return (
    <Card>
      <Heading focus>Page not found</Heading>
      <p className="mt-2 text-ink-subtle">
        Nothing lives at this address. If someone sent you a link, check you copied all of it.
      </p>
      <Link to="/" className="btn-secondary mt-6">
        Send a secret
      </Link>
    </Card>
  );
}
