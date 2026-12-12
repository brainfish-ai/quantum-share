import { useEffect, useState } from 'react';
import { NavLink, Outlet, ScrollRestoration, useLocation, useMatches, useNavigation, useRevalidator } from 'react-router';
import { REPO_URL, type PageMeta } from '../lib/site';
import { Faq } from './Faq';
import { GitHubIcon } from './GitHubIcon';
import { SlackButton } from './SlackButton';

const navLink = (isActive: boolean) =>
  `whitespace-nowrap rounded-md px-2.5 py-2 text-sm font-medium transition-colors duration-150 sm:px-3 ${
    isActive ? 'bg-muted text-ink' : 'text-ink-subtle hover:bg-muted hover:text-ink'
  }`;

function GitHubLink({ className = '' }: { className?: string }) {
  return (
    <a
      href={REPO_URL}
      target="_blank"
      rel="noopener noreferrer"
      aria-label="GitHub"
      className={`rounded-md p-2 text-ink-subtle transition-colors duration-150 hover:bg-muted hover:text-ink ${className}`}
    >
      <GitHubIcon className="size-5" />
    </a>
  );
}

export default function Layout() {
  const navigation = useNavigation();
  const { pathname, key } = useLocation();
  const revalidator = useRevalidator();
  const [visit, setVisit] = useState(0);

  // Opening the same link again in this tab is a fragment navigation: the browser fires popstate
  // with no history state and the router keeps its location key. Treat it as a fresh visit.
  useEffect(() => {
    const onPop = () => {
      if (window.history.state !== null) return;
      setVisit((v) => v + 1);
      revalidator.revalidate();
    };
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, [revalidator]);
  const sending = pathname === '/' || pathname === '/upload';
  // Every indexed page carries the FAQPage JSON-LD from index.html, so each one shows the FAQ.
  const indexed = useMatches().some((m) => (m.handle as PageMeta | undefined)?.canonical);
  return (
    <div className="flex min-h-dvh flex-col">
      <a
        href="#main"
        className="sr-only z-10 rounded-md bg-surface px-3 py-2 focus:not-sr-only focus:absolute focus:top-2 focus:left-2"
      >
        Skip to content
      </a>
      <header className="border-b border-line bg-surface">
        {/* On narrow screens the GitHub icon sits with the brand so the four nav labels stay on one row. */}
        <div className="mx-auto flex max-w-5xl flex-col gap-y-1 px-4 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-x-6 sm:px-6">
          <div className="flex items-center justify-between gap-3">
            <NavLink to="/" className="flex min-w-0 items-center gap-2.5 rounded-md">
              <img src="/quantum-mark.svg" alt="" width="28" height="28" className="size-7 shrink-0" />
              <span className="flex items-baseline gap-1.5">
                <span className="font-display text-lg leading-none font-bold">Quantum Share</span>
                <span className="text-sm text-ink-subtle">by Brainfish</span>
              </span>
            </NavLink>
            <GitHubLink className="shrink-0 sm:hidden" />
          </div>
          <nav aria-label="Main" className="-mx-2.5 flex items-center sm:mx-0">
            <NavLink to="/" aria-current={sending ? 'page' : undefined} className={navLink(sending)}>
              Send
            </NavLink>
            <NavLink to="/request" className={({ isActive }) => navLink(isActive)}>
              Request
            </NavLink>
            <NavLink to="/how-it-works" className={({ isActive }) => navLink(isActive)}>
              How it works
            </NavLink>
            <NavLink to="/security" className={({ isActive }) => navLink(isActive)}>
              Security
            </NavLink>
            <GitHubLink className="ml-1 hidden sm:inline-flex" />
          </nav>
        </div>
      </header>

      <main id="main" className="flex-1 px-4 pt-8 pb-16 sm:px-6 sm:pt-12" aria-busy={navigation.state === 'loading'}>
        <div key={`${key}-${visit}`}>
          <Outlet />
        </div>
        {indexed && (
          <div className="mt-10">
            <Faq />
          </div>
        )}
      </main>

      <footer className="border-t border-line bg-surface">
        <div className="mx-auto flex max-w-5xl flex-col gap-4 px-4 py-6 text-sm text-ink-subtle sm:px-6">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <p>
              Made by{' '}
              <a href="https://brainfish.ai" className="font-medium text-ink hover:underline" rel="noopener">
                Brainfish
              </a>
            </p>
            <ul className="flex flex-wrap items-center gap-x-5 gap-y-2">
              <li>
                <NavLink to="/how-it-works" className="hover:text-ink">
                  How it works
                </NavLink>
              </li>
              <li>
                <NavLink to="/security" className="hover:text-ink">
                  Security
                </NavLink>
              </li>
              <li>
                <a
                  href={REPO_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 hover:text-ink"
                >
                  <GitHubIcon className="size-3.5" />
                  Source code
                </a>
              </li>
              <li>
                <a href="https://brainfish.ai" className="hover:text-ink" rel="noopener">
                  brainfish.ai
                </a>
              </li>
              <li>
                <SlackButton />
              </li>
            </ul>
          </div>
        </div>
      </footer>
      <ScrollRestoration />
    </div>
  );
}
