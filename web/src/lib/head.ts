import { DESCRIPTION, HOME_TITLE, SITE_NAME, SITE_URL, type PageMeta } from './site';

function meta(name: string): HTMLMetaElement {
  let el = document.head.querySelector<HTMLMetaElement>(`meta[name="${name}"]`);
  if (!el) {
    el = document.createElement('meta');
    el.name = name;
    document.head.append(el);
  }
  return el;
}

/**
 * Title, description, canonical link and robots for the current page. Only fixed text from the
 * route goes in here, never anything from the URL, so secret ids and keys stay out of the head.
 * Pages without a canonical path (secrets, requests, replies, not found) are marked noindex; the
 * server also sends X-Robots-Tag for them.
 */
export function setHead(page: PageMeta) {
  document.title = page.title ? `${page.title} · ${SITE_NAME}` : HOME_TITLE;
  meta('description').content = page.description ?? DESCRIPTION;

  let canonical = document.head.querySelector<HTMLLinkElement>('link[rel="canonical"]');
  if (page.canonical) {
    if (!canonical) {
      canonical = document.createElement('link');
      canonical.rel = 'canonical';
      document.head.append(canonical);
    }
    canonical.href = SITE_URL + page.canonical;
    document.head.querySelector('meta[name="robots"]')?.remove();
  } else {
    canonical?.remove();
    meta('robots').content = 'noindex, nofollow';
  }
}
