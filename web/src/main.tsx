import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { createBrowserRouter, RouterProvider, type RouterState } from 'react-router';
import './styles.css';
import Layout from './components/Layout';
import CreatePage from './pages/Create';
import OpenPage, { openLoader } from './pages/Open';
import RequestPage, { RequestDetailPage, requestDetailLoader, requestsLoader } from './pages/Request';
import ReplyPage, { replyLoader } from './pages/Reply';
import HowItWorksPage from './pages/HowItWorks';
import SecurityPage from './pages/Security';
import McpSharePage from './pages/McpShare';
import McpCollectPage, { mcpCollectLoader } from './pages/McpCollect';
import ErrorPage, { NotFound } from './pages/ErrorPage';
import ExpiredLinkPage from './pages/ExpiredLink';
import { setHead } from './lib/head';
import { ARTICLE, type PageMeta } from './lib/site';

const page = (meta: PageMeta) => ({ handle: meta });

const router = createBrowserRouter([
  {
    element: <Layout />,
    HydrateFallback: () => null,
    children: [
      {
        errorElement: <ErrorPage />,
        children: [
          { path: '/', element: <CreatePage mode="text" />, ...page({ canonical: '/' }) },
          {
            path: '/upload',
            element: <CreatePage mode="file" />,
            ...page({
              title: 'Send a file',
              description: 'Send a file up to 10 MB as an encrypted link that opens once. Encrypted in your browser before upload.',
              canonical: '/upload',
            }),
          },
          { path: '/s/:id', loader: openLoader, element: <OpenPage />, ...page({ title: 'Open a secret' }) },
          {
            path: '/request',
            loader: requestsLoader,
            element: <RequestPage />,
            ...page({
              title: 'Request a secret',
              description: 'Ask someone to send you a password or file. Their browser encrypts it with ML-KEM-768 + X25519 so only your browser can read it.',
              canonical: '/request',
            }),
          },
          { path: '/requests/:id', loader: requestDetailLoader, element: <RequestDetailPage />, ...page({ title: 'Read a reply' }) },
          { path: '/r/:id', loader: replyLoader, element: <ReplyPage />, ...page({ title: 'Send a requested secret' }) },
          {
            path: '/mcp/share',
            element: <McpSharePage />,
            ...page({
              title: 'MCP share form',
              description: 'Zero-knowledge browser form for the hosted Quantum Share MCP connector.',
            }),
          },
          {
            path: '/mcp/collect/:id',
            loader: mcpCollectLoader,
            element: <McpCollectPage />,
            ...page({ title: 'MCP collect form (not zero-knowledge)' }),
          },
          { path: '/expired', element: <ExpiredLinkPage />, ...page({ title: 'Link expired or invalid' }) },
          {
            path: '/how-it-works',
            element: <HowItWorksPage />,
            ...page({
              title: 'How it works',
              description: 'How Quantum Share encrypts in your browser, what the server stores, and why it uses post-quantum cryptography.',
              canonical: '/how-it-works',
            }),
          },
          {
            path: ARTICLE.path,
            element: <SecurityPage />,
            ...page({ title: ARTICLE.headline, description: ARTICLE.description, canonical: ARTICLE.path }),
          },
          { path: '*', element: <NotFound />, ...page({ title: 'Page not found' }) },
        ],
      },
    ],
  },
]);

function updateHead(state: RouterState) {
  const match = state.matches.filter((m) => m.route.handle).pop();
  setHead((match?.route.handle as PageMeta | undefined) ?? {});
}
updateHead(router.state);
router.subscribe(updateHead);

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <RouterProvider router={router} />
  </StrictMode>,
);
