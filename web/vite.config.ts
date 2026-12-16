import { createHash } from 'node:crypto';
import { defineConfig, type Connect, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { ARTICLE, SITE_NAME, SITE_URL, articleJsonLd, jsonLd } from './src/lib/site.ts';

const api = process.env.QS_API_URL ?? 'http://localhost:3000';
const proxy = {
  '/api': { target: api, changeOrigin: true },
  '/health': { target: api, changeOrigin: true },
  // The Slack app (install page, OAuth callback, slash commands, events and the request-flow
  // links) is served by the API, as nginx.conf and the Worker do. A regex, so /slack-install.css
  // stays a static file.
  '^/slack(/|$)': { target: api, changeOrigin: true },
  // Hosted MCP endpoint and OAuth AS. SPA routes under /mcp/share and /mcp/collect stay local.
  '^/mcp$': { target: api, changeOrigin: true },
  '^/oauth(/|$)': { target: api, changeOrigin: true },
  '^/\\.well-known/oauth': { target: api, changeOrigin: true },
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
const PRIVATE = /^\/(s|r|requests|api|slack|mcp|oauth)(\/|$)|^\/(health|slack|mcp)$|^\/\.well-known\/oauth/;
const noindex: Connect.NextHandleFunction = (req, res, next) => {
  if (PRIVATE.test((req.url ?? '').split('?')[0])) res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  next();
};

const ldScript = (data: object) => `<script type="application/ld+json">${JSON.stringify(data).replace(/</g, '\\u003c')}</script>`;
const attr = (s: string) => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');

/** Replaces one head tag of the built index.html, failing the build if it isn't there. */
function swap(html: string, pattern: RegExp, tag: string) {
  if (!pattern.test(html)) throw new Error(`index.html has no tag matching ${pattern}`);
  return html.replace(pattern, tag);
}

/**
 * The article's own HTML: index.html with its title, description, canonical, share card and
 * TechArticle JSON-LD, so link previews and crawlers that don't run JavaScript see the article.
 * Cloudflare and nginx serve security.html at /security.
 */
function articleHtml(index: string) {
  const url = SITE_URL + ARTICLE.path;
  const title = `${ARTICLE.headline} · ${SITE_NAME}`;
  const meta = (key: 'name' | 'property', name: string, content: string) => [
    new RegExp(`<meta\\s+${key}="${name}"\\s+content="[^"]*"\\s*/?>`),
    `<meta ${key}="${name}" content="${attr(content)}" />`,
  ] as const;
  const swaps = [
    [/<title>[^<]*<\/title>/, `<title>${attr(title)}</title>`],
    meta('name', 'description', ARTICLE.description),
    [/<link rel="canonical" href="[^"]*"\s*\/?>/, `<link rel="canonical" href="${url}" />`],
    meta('property', 'og:type', 'article'),
    meta('property', 'og:url', url),
    meta('property', 'og:title', ARTICLE.headline),
    meta('property', 'og:description', ARTICLE.description),
    meta('property', 'og:image', SITE_URL + ARTICLE.image),
    meta('property', 'og:image:alt', ARTICLE.imageAlt),
    meta('name', 'twitter:title', ARTICLE.headline),
    meta('name', 'twitter:description', ARTICLE.description),
    meta('name', 'twitter:image', SITE_URL + ARTICLE.image),
    meta('name', 'twitter:image:alt', ARTICLE.imageAlt),
    [/<\/head>/, `  ${ldScript(articleJsonLd())}\n  </head>`],
  ] as const;
  return swaps.reduce((html, [pattern, tag]) => swap(html, pattern, tag), index);
}

/** Structured data for answer engines, from the same source as the visible FAQ. */
function site(): Plugin {
  return {
    name: 'quantum-share-site',
    enforce: 'post',
    transformIndexHtml: () =>
      jsonLd().map((data) => ({
        tag: 'script',
        attrs: { type: 'application/ld+json' },
        children: JSON.stringify(data).replace(/</g, '\\u003c'),
        injectTo: 'head' as const,
      })),
    generateBundle: {
      order: 'post',
      handler(_, bundle) {
        const index = bundle['index.html'];
        if (index?.type !== 'asset') throw new Error('no index.html in the bundle');
        this.emitFile({ type: 'asset', fileName: 'security.html', source: articleHtml(String(index.source)) });
      },
    },
    configureServer: (server) => void server.middlewares.use(noindex),
    configurePreviewServer: (server) => void server.middlewares.use(noindex),
  };
}

/**
 * Subresource Integrity on the page's script and stylesheet, so the browser refuses either if
 * its bytes differ from the build. The hashes are taken from the final bundle; `npm run
 * check:integrity` re-reads them from dist to make sure.
 */
function integrity(): Plugin {
  return {
    name: 'quantum-share-integrity',
    apply: 'build',
    transformIndexHtml: {
      order: 'post',
      handler(html, ctx) {
        const bundle = ctx.bundle;
        if (!bundle) return html;
        return html.replace(/<(script|link)\b[^>]*>/g, (tag) => {
          if (tag.includes('integrity=')) return tag;
          if (tag.startsWith('<link') && !/\brel="(stylesheet|modulepreload)"/.test(tag)) return tag;
          const url = /\b(?:src|href)="\/([^"]+)"/.exec(tag)?.[1];
          const file = url ? bundle[url] : undefined;
          if (!file) return tag;
          const data = file.type === 'chunk' ? file.code : file.source;
          const sri = `sha384-${createHash('sha384').update(data).digest('base64')}`;
          const cors = tag.includes('crossorigin') ? '' : ' crossorigin';
          return tag.replace(/\s*\/?>$/, (end) => ` integrity="${sri}"${cors}${end}`);
        });
      },
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), site(), integrity()],
  worker: { format: 'es' },
  build: { target: 'es2022' },
  server: { port: 5173, proxy },
  preview: { port: 4173, proxy, headers: securityHeaders },
});
