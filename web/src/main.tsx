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
import ErrorPage, { NotFound } from './pages/ErrorPage';

const titled = (title: string) => ({ handle: { title } });

const router = createBrowserRouter([
  {
    element: <Layout />,
    HydrateFallback: () => null,
    children: [
      {
        errorElement: <ErrorPage />,
        children: [
          { path: '/', element: <CreatePage mode="text" />, ...titled('Send a secret') },
          { path: '/upload', element: <CreatePage mode="file" />, ...titled('Send a file') },
          { path: '/s/:id', loader: openLoader, element: <OpenPage />, ...titled('Open a secret') },
          { path: '/request', loader: requestsLoader, element: <RequestPage />, ...titled('Request a secret') },
          { path: '/requests/:id', loader: requestDetailLoader, element: <RequestDetailPage />, ...titled('Read a reply') },
          { path: '/r/:id', loader: replyLoader, element: <ReplyPage />, ...titled('Send a requested secret') },
          { path: '/how-it-works', element: <HowItWorksPage />, ...titled('How it works') },
          { path: '*', element: <NotFound />, ...titled('Page not found') },
        ],
      },
    ],
  },
]);

function setTitle(state: RouterState) {
  const title = state.matches
    .map((m) => (m.route.handle as { title?: string } | undefined)?.title)
    .filter(Boolean)
    .pop();
  document.title = title ? `${title} · Quantum Share by Brainfish` : 'Quantum Share by Brainfish';
}
setTitle(router.state);
router.subscribe(setTitle);

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <RouterProvider router={router} />
  </StrictMode>,
);
