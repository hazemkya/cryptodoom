import { createHash } from 'node:crypto';
import { appendFileSync, cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { Window } from 'happy-dom';
import { marked } from 'marked';
import { buildFixPrompt, DEFAULT_ORIGIN, guidePagePath } from '../public/js/site.js';

// Only render repository-owned Markdown at build time. No parser ships to readers.
const output = 'dist/site';
rmSync(output, { recursive: true, force: true });
cpSync('public', output, { recursive: true });
const window = new Window({
  url: DEFAULT_ORIGIN,
  settings: { fetch: { interceptor: { beforeAsyncRequest: async () => new window.Response() } } },
});
const load = path => new window.DOMParser().parseFromString(readFileSync(path, 'utf8'), 'text/html');
const index = load('public/guide/index.html');
const template = load('scripts/guide.html');
const checker = load('public/checker/index.html');
const copyHead = checker.querySelector('#details-verify .code-block-head');
// The prefetch rules are shared. Only the checker has a pre-paint script.
const hashes = [...checker.querySelectorAll('script:not([src])')]
  .map(script => "'sha256-" + createHash('sha256').update(script.textContent).digest('base64') + "'").join(' ');
// Cloudflare injects the analytics script at the edge, sometimes with a version suffix.
const beacon = 'https://static.cloudflareinsights.com/beacon.min.js';
appendFileSync(output + '/_headers', `
/*
  Content-Security-Policy: default-src 'self'; script-src 'self' ${hashes} ${beacon} ${beacon}/; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'
`);

for (const row of index.querySelectorAll('.guide-row')) {
  const guidePath = row.querySelector('[data-copy-guide]').dataset.copyGuide;
  const page = guidePagePath(guidePath);
  const doc = template.cloneNode(true);
  const title = row.querySelector('.guide-row-title').textContent;
  const description = row.querySelector('.guide-row-scope').textContent.trim();
  doc.title = title + ' | cryptodoom';
  doc.querySelector('meta[name=description]').content = description;
  doc.querySelector('link[rel=alternate]').href = guidePath;
  doc.body.dataset.guidePath = guidePath;
  doc.querySelector('#fix-it-trigger').dataset.copyText = buildFixPrompt({ guidePath });
  doc.querySelector('h1').textContent = title;
  doc.querySelector('.page-lead').textContent = description;
  doc.querySelector('.page-meta-row a').href = guidePath;

  const article = doc.querySelector('article');
  article.innerHTML = marked.parse(readFileSync('public' + guidePath, 'utf8'));
  article.querySelector('h1').remove();
  for (const link of article.querySelectorAll('a[href^="/guides/"]')) {
    link.href = guidePagePath(link.getAttribute('href'));
  }
  const contents = doc.querySelector('.guide-toc ol');
  for (const heading of article.querySelectorAll('h2')) {
    const section = doc.createElement('section');
    section.id = heading.textContent.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    if (!section.id || doc.getElementById(section.id)) throw new Error(`Ambiguous heading in ${guidePath}: ${heading.textContent}`);
    heading.before(section);
    do {
      section.append(section.nextSibling);
    } while (section.nextSibling && section.nextSibling.nodeName !== 'H2');
    const link = doc.createElement('a');
    link.href = '#' + section.id;
    link.textContent = heading.textContent;
    contents.appendChild(doc.createElement('li')).append(link);
  }
  let number = 0;
  for (const block of article.querySelectorAll('pre, table')) {
    const wrap = doc.createElement('div');
    wrap.className = block.matches('pre') ? 'code-block' : 'flat-table-wrap';
    block.replaceWith(wrap);
    wrap.append(block);
    if (block.matches('pre')) {
      const code = block.querySelector('code');
      code.id = 'example-' + ++number;
      block.tabIndex = 0;
      const head = copyHead.cloneNode(true);
      const label = head.querySelector('.code-head-label');
      label.removeAttribute('id');
      label.textContent = code.className.replace('language-', '') || 'Example';
      const button = head.querySelector('button');
      button.setAttribute('commandfor', code.id);
      button.setAttribute('aria-label', 'Copy example ' + number);
      wrap.prepend(head);
    } else {
      block.className = 'responsive-table';
      const headers = [...block.querySelectorAll('thead th')].map(th => th.textContent);
      for (const cell of block.querySelectorAll('td')) cell.dataset.label = headers[cell.cellIndex];
    }
  }
  mkdirSync(output + page, { recursive: true });
  writeFileSync(output + page + 'index.html', '<!doctype html>\n' + doc.documentElement.outerHTML);
}
await window.happyDOM.close();
