import { defineConfig, type Connect, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { jsonLd } from './src/lib/site.ts';

const api = process.env.QS_API_URL ?? 'http://localhost:3000';
const proxy = {
  '/api': { target: api, changeOrigin: true },
  '/health': { target: api, changeOrigin: true },
};

// Keep in step with nginx.conf, so the e2e suite runs under the production policy.
// 'wasm-unsafe-eval' lets the page compile the crypto WASM; it doesn't allow eval().
const securityHeaders = {
  'Content-Security-Policy': [
    "default-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "worker-src 'self'",
    "connect-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "manifest-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; '),
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

// Keep in step with is_private in crates/quantum-share-worker/src/lib.rs and with nginx.conf.
const PRIVATE = /^\/(s|r|requests|api)\/|^\/health$/;
const noindex: Connect.NextHandleFunction = (req, res, next) => {
  if (PRIVATE.test((req.url ?? '').split('?')[0])) res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  next();
};

/** Structured data for answer engines, from the same source as the visible FAQ. */
function site(): Plugin {
  return {
    name: 'quantum-share-site',
    transformIndexHtml: () =>
      jsonLd().map((data) => ({
        tag: 'script',
        attrs: { type: 'application/ld+json' },
        children: JSON.stringify(data).replace(/</g, '\\u003c'),
        injectTo: 'head' as const,
      })),
    configureServer: (server) => void server.middlewares.use(noindex),
    configurePreviewServer: (server) => void server.middlewares.use(noindex),
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), site()],
  worker: { format: 'es' },
  build: { target: 'es2022' },
  server: { port: 5173, proxy },
  preview: { port: 4173, proxy, headers: securityHeaders },
});
