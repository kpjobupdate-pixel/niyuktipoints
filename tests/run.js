// Offline checks for the static site. Run with: node tests/run.js
// Covers: inline script syntax, the CSV question parser, the service worker
// routing rules, and the manifest with its icon files.
// Database security checks live in supabase/tests/regression-security.sql and
// need a database connection, so they are not run here.

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = path.join(__dirname, '..');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');

let pass = 0;
let fail = 0;
const check = (name, ok, detail) => {
  if (ok) {
    pass += 1;
    console.log('PASS', name);
  } else {
    fail += 1;
    console.log('FAIL', name, detail === undefined ? '' : JSON.stringify(detail));
  }
};

// 1. Inline scripts in index.html must parse (skip JSON-LD and external scripts).
{
  const html = read('index.html');
  const pattern = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let match;
  let count = 0;
  let allOk = true;
  while ((match = pattern.exec(html))) {
    const attrs = match[1];
    const body = match[2];
    if (/application\/ld\+json/i.test(attrs) || /\bsrc=/i.test(attrs) || !body.trim()) continue;
    count += 1;
    try {
      new vm.Script(body, { filename: `index.html inline script ${count}` });
    } catch (err) {
      allOk = false;
      console.log('  syntax error:', err.message);
    }
  }
  check(`inline scripts parse (${count} checked)`, allOk && count > 0);
}

// 2. CSV parser used by the mock test importer.
{
  const html = read('index.html');
  const start = html.indexOf('function parseCsvText(text) {');
  const end = html.indexOf('async function importMockQuestionsCsv(event) {');
  const parseCsvText = new Function(html.slice(start, end) + '\nreturn parseCsvText;')();

  const r1 = parseCsvText('﻿question,a,b,c,d,correct\r\n"Q, with comma","x ""q"" y",b,c,d,A\n');
  check('CSV header and quoted row parse', r1.length === 2);
  check('CSV quoted comma stays in one cell', r1[1][0] === 'Q, with comma', r1[1]);
  check('CSV doubled quotes unescape', r1[1][1] === 'x "q" y', r1[1][1]);
  check('CSV BOM is stripped', r1[0][0] === 'question', r1[0][0]);
  check('CSV correct column is read', r1[1][5] === 'A', r1[1][5]);

  const r2 = parseCsvText('Q1,a,b,c,d,2\n\n\nQ2,a,b,c,d,4\n');
  check('CSV blank lines are dropped', r2.length === 2, r2);

  const r3 = parseCsvText('Q1,a,b,c,d,2\r\nQ2,a,b,c,d,4');
  check('CSV handles CRLF and no trailing newline', r3.length === 2 && r3[1][5] === '4', r3);

  let threw = false;
  try { parseCsvText('"unclosed,a,b,c,d,A\n'); } catch (err) { threw = true; }
  check('CSV unclosed quote throws', threw);

  const r4 = parseCsvText('"multi\nline",a,b,c,d,1\n');
  check('CSV newline inside quotes is kept', r4.length === 1 && r4[0][0] === 'multi\nline', r4);
}

// 3. Service worker routing with stubbed caches and fetch.
{
  const src = read('sw.js');

  const makeEnv = (online) => {
    const listeners = {};
    const store = new Map();
    const cache = {
      addAll: async (urls) => urls.forEach((u) => store.set(u, new Response('shell:' + u))),
      put: async (key, res) => store.set(key, res),
    };
    const cachesStub = {
      open: async () => cache,
      keys: async () => ['old-cache'],
      delete: async () => true,
      match: async (req) => {
        const key = typeof req === 'string' ? req : new URL(req.url).pathname;
        return store.get(key) || undefined;
      },
    };
    const fetchLog = [];
    const fetchStub = async (req) => {
      fetchLog.push(req.url);
      if (!online) throw new TypeError('offline');
      return new Response('network:' + new URL(req.url).pathname, { status: 200 });
    };
    const self = {
      location: { origin: 'https://niyuktipoints.vercel.app' },
      addEventListener: (type, fn) => { listeners[type] = fn; },
      skipWaiting: async () => {},
      clients: { claim: async () => {} },
    };
    vm.runInNewContext(src, { self, caches: cachesStub, fetch: fetchStub, Response, URL, console, Promise });
    return { listeners, store, fetchLog };
  };

  const event = (method, url, mode) => {
    const ev = { request: { method, url, mode }, handled: false };
    ev.respondWith = (p) => { ev.handled = true; ev.result = p; };
    return ev;
  };

  (async () => {
    const online = makeEnv(true);
    let installP;
    online.listeners.install({ waitUntil: (p) => { installP = p; } });
    await installP;
    check('SW install caches the shell', online.store.has('/') && online.store.has('/manifest.json') && online.store.has('/icon-192.png'));

    let ev = event('GET', 'https://tcezxjtyihyuorslkqif.supabase.co/rest/v1/profiles', 'cors');
    online.listeners.fetch(ev);
    check('SW leaves cross-origin requests alone', ev.handled === false);

    ev = event('POST', 'https://niyuktipoints.vercel.app/some', 'same-origin');
    online.listeners.fetch(ev);
    check('SW leaves non-GET requests alone', ev.handled === false);

    ev = event('GET', 'https://niyuktipoints.vercel.app/', 'navigate');
    online.listeners.fetch(ev);
    let res = await ev.result;
    check('SW uses the network for navigation when online', ev.handled && (await res.text()) === 'network:/');

    const offline = makeEnv(false);
    let installP2;
    offline.listeners.install({ waitUntil: (p) => { installP2 = p; } });
    await installP2;
    ev = event('GET', 'https://niyuktipoints.vercel.app/#community', 'navigate');
    offline.listeners.fetch(ev);
    res = await ev.result;
    check('SW serves the cached shell for navigation when offline', (await res.text()) === 'shell:/');

    const before = offline.fetchLog.length;
    ev = event('GET', 'https://niyuktipoints.vercel.app/icon-192.png', 'no-cors');
    offline.listeners.fetch(ev);
    res = await ev.result;
    check('SW serves icons from cache without the network', (await res.text()) === 'shell:/icon-192.png' && offline.fetchLog.length === before);

    ev = event('GET', 'https://niyuktipoints.vercel.app/robots.txt', 'no-cors');
    offline.listeners.fetch(ev);
    check('SW leaves other same-origin files alone', ev.handled === false);

    finish();
  })().catch((err) => {
    check('SW tests ran without an exception', false, err.message);
    finish();
  });
}

// 5. Error reporter in index.html: sends each distinct error once, ignores noise,
//    stops after 20 reports, and never throws.
{
  const html = read('index.html');
  const from = html.indexOf('// Sends uncaught errors to log_client_error()');
  const to = html.indexOf('</script>', from);
  const body = html.slice(from, to);

  const runReporter = (withSb) => {
    const listeners = {};
    const calls = [];
    const ctx = {
      window: { addEventListener: (type, fn) => { listeners[type] = fn; } },
      location: { hash: '#cbt', pathname: '/' },
    };
    if (withSb) {
      ctx.sb = { rpc: (name, args) => { calls.push({ name, args }); return { then: (ok) => ok() }; } };
    }
    vm.runInNewContext(body, ctx);
    return { listeners, calls };
  };

  const { listeners, calls } = runReporter(true);
  listeners.unhandledrejection({ reason: new Error('nope') });
  check('reporter sends a rejected promise reason', calls.length === 1 && calls[0].args.p_message === 'nope' && calls[0].args.p_source === 'promise', calls);
  listeners.error({ message: 'boom', filename: 'https://niyuktipoints.vercel.app/index.html' });
  check('reporter sends an uncaught error with its file name', calls.length === 2 && calls[1].args.p_source === 'index.html' && calls[1].args.p_page === '#cbt', calls[1]);
  listeners.error({ message: 'boom', filename: 'https://niyuktipoints.vercel.app/index.html' });
  listeners.error({ message: 'Script error.' });
  listeners.error({ message: 'ResizeObserver loop limit exceeded' });
  check('reporter skips repeats and noise', calls.length === 2, calls.length);
  for (let i = 0; i < 25; i += 1) listeners.error({ message: 'distinct ' + i });
  check('reporter stops at 20 reports per page load', calls.length === 20, calls.length);

  let threw = false;
  try {
    const quiet = runReporter(false);
    quiet.listeners.error({ message: 'no client yet' });
  } catch (err) {
    threw = true;
  }
  check('reporter never throws when the database client is missing', !threw);
}

// 6. Hindi/English labels: each data-i18n element's English text must equal its key,
//    otherwise switching to English would change the text. Every Hindi key must be used.
{
  const html = read('index.html');
  const decode = (s) => s.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'");
  const re = /<(\w+)([^>]*?)data-i18n="([^"]*)"([^>]*)>([^<]*)<\/\1>/g;
  let match;
  let count = 0;
  const mismatches = [];
  const keys = new Set();
  while ((match = re.exec(html))) {
    count += 1;
    const key = decode(match[3]);
    keys.add(key);
    if (key !== match[5].trim()) mismatches.push({ key, text: match[5].trim() });
  }
  check(`every data-i18n element shows its key in English (${count} checked)`, count > 0 && mismatches.length === 0, mismatches);

  // Theme button labels are set by script, not by data-i18n.
  const scriptKeys = new Set(['Dark Theme', 'Light Theme']);
  const hiBlock = html.slice(html.indexOf('const HI = {'), html.indexOf('let currentLang'));
  const hiKeys = [...hiBlock.matchAll(/^\s*'([^']+)':/gm)].map((m) => m[1]);
  const unused = hiKeys.filter((k) => !keys.has(k) && !scriptKeys.has(k));
  check(`every Hindi key is used by an element (${hiKeys.length} keys)`, hiKeys.length > 0 && unused.length === 0, unused);
}

// 7. Language toggle logic against a stub document: switching, saved choice,
//    blocked storage, and theme label in Hindi.
{
  const html = read('index.html');
  const block = html.slice(html.indexOf('const HI = {'), html.indexOf('    // 3. THEME & MOBILE'));

  const makeApp = (storageBlocked, saved) => {
    const store = saved ? { np_lang: saved } : {};
    const themeBtn = { textContent: '' };
    const langBtn = { textContent: '' };
    const els = ['Overview', 'Refresh', 'Doubts & Q&A'].map((key) => ({ textContent: key, getAttribute: () => key }));
    const docEl = {
      lang: '',
      attrs: { 'data-theme': 'light' },
      getAttribute(name) { return this.attrs[name]; },
      setAttribute(name, value) { this.attrs[name] = value; },
    };
    const ctx = {
      document: {
        documentElement: docEl,
        querySelectorAll: () => els,
        getElementById: (id) => (id === 'theme-toggle-btn' ? themeBtn : langBtn),
      },
      localStorage: {
        getItem: (k) => {
          if (storageBlocked) throw new Error('blocked');
          return store[k] !== undefined ? store[k] : null;
        },
        setItem: (k, v) => {
          if (storageBlocked) throw new Error('blocked');
          store[k] = v;
        },
      },
    };
    const api = vm.runInNewContext(
      block + '\n;({ toggleLanguage, initLanguage, get currentLang() { return currentLang; } });', ctx);
    return { api, els, themeBtn, langBtn, store, docEl };
  };

  let app = makeApp(false, null);
  app.api.initLanguage();
  check('language starts in English', app.api.currentLang === 'en' && app.els[0].textContent === 'Overview' && app.langBtn.textContent === 'हिन्दी');

  app.api.toggleLanguage();
  check('toggle switches headings and nav to Hindi',
    app.api.currentLang === 'hi' && app.els[0].textContent === 'ओवरव्यू' && app.els[1].textContent === 'ताज़ा करें' && app.els[2].textContent === 'संदेह और प्रश्नोत्तर',
    app.els.map((e) => e.textContent));
  check('toggle button offers English, page lang is hi', app.langBtn.textContent === 'English' && app.docEl.lang === 'hi');
  check('choice is saved', app.store.np_lang === 'hi', app.store);

  app.api.toggleLanguage();
  check('toggling back restores English text exactly', app.els[0].textContent === 'Overview' && app.els[2].textContent === 'Doubts & Q&A');

  const saved = makeApp(false, 'hi');
  saved.api.initLanguage();
  check('saved Hindi choice is applied on load', saved.api.currentLang === 'hi' && saved.els[0].textContent === 'ओवरव्यू');

  const blocked = makeApp(true, null);
  let threw = false;
  try {
    blocked.api.initLanguage();
    blocked.api.toggleLanguage();
  } catch (err) {
    threw = true;
  }
  check('blocked storage does not stop the switch', !threw && blocked.api.currentLang === 'hi' && blocked.els[0].textContent === 'ओवरव्यू');

  const themed = makeApp(false, 'hi');
  themed.api.initLanguage();
  check('theme button label follows the language', themed.themeBtn.textContent === 'डार्क थीम', themed.themeBtn.textContent);
}

// 8. Admin panels are collapsible: each one is a <details> whose first child is a <summary>,
//    and every admin section opens and closes.
{
  const html = read('index.html');
  const start = html.indexOf('<section id="view-admin"');
  const end = html.indexOf('</section>', start);
  const admin = html.slice(start, end);
  const opens = (admin.match(/<details\b[^>]*class="[^"]*admin-section[^"]*"[^>]*>/g) || []).length;
  const closes = (admin.match(/<\/details>/g) || []).length;
  const withSummary = (admin.match(/<details\b[^>]*class="[^"]*admin-section[^"]*"[^>]*>\s*<summary>/g) || []).length;
  check(`admin panels are collapsible (${opens} sections)`, opens === 10 && closes === opens && withSummary === opens, { opens, closes, withSummary });
  check('admin sections start closed', !/<details\b[^>]*\sopen(?=[\s>])/.test(admin));
  check('Open all and Close all helpers exist', html.includes('function setAdminSections(open)') && html.includes('onclick="setAdminSections(true)"') && html.includes('onclick="setAdminSections(false)"'));
}

// 4. Manifest is valid JSON and every icon it lists exists with the right size.
{
  const manifest = JSON.parse(read('manifest.json'));
  check('manifest.json parses', Boolean(manifest.name && manifest.start_url));
  check('manifest start_url is "/"', manifest.start_url === '/', manifest.start_url);
  const iconsOk = (manifest.icons || []).every((icon) => fs.existsSync(path.join(root, icon.src)));
  check('every manifest icon file exists', iconsOk && manifest.icons.length >= 3);
}

// 9. Helpers, copy, SEO assets and security settings from the security and UI pass.
{
  const html = read('index.html');
  const extract = (name) => {
    const start = html.indexOf(`function ${name}(`);
    if (start < 0) return null;
    const open = html.indexOf('{', start);
    let depth = 0;
    for (let i = open; i < html.length; i += 1) {
      if (html[i] === '{') depth += 1;
      if (html[i] === '}') {
        depth -= 1;
        if (depth === 0) return html.slice(start, i + 1);
      }
    }
    return null;
  };
  const sandbox = { URLSearchParams };
  vm.runInNewContext([extract('parseUtm'), extract('matchesSiteSearch'), extract('csvCell')].join('\n'), sandbox);
  const u = sandbox.parseUtm('?utm_source=WhatsApp&utm_medium=Social&utm_campaign=  jan  ');
  check('parseUtm reads source, medium and a trimmed campaign', Boolean(u) && u.source === 'WhatsApp' && u.medium === 'Social' && u.campaign === 'jan', u);
  check('parseUtm returns null without a source', sandbox.parseUtm('?utm_medium=x') === null);
  check('parseUtm caps the source at 60 characters', sandbox.parseUtm('?utm_source=' + 'a'.repeat(100)).source.length === 60);
  check('site search needs every word to match', sandbox.matchesSiteSearch(['Electrical Machines', 'Semester 3'], 'machines electrical') === true && sandbox.matchesSiteSearch(['Electrical Machines'], 'machines civil') === false);
  check('site search ignores an empty query', sandbox.matchesSiteSearch(['anything'], '   ') === false);
  check('CSV prefixes a plain formula', sandbox.csvCell('=1+1').startsWith('"\'='));
  check('CSV prefixes a formula after a leading space', sandbox.csvCell(' =1').startsWith('"\'') , sandbox.csvCell(' =1'));
  check('CSV leaves a normal cell alone', sandbox.csvCell('plain text') === '"plain text"');
  check('search dialog Close button closes the dialog', /<button type="button"[^>]*onclick="document\.getElementById\('site-search-dialog'\)\.close\(\)"[^>]*>Close<\/button>/.test(html));
  check('search form cancels submit so Enter does not close the dialog', html.includes('<form method="dialog" class="site-dialog-inner" onsubmit="event.preventDefault()">'));
  check('avatar initials use a real whitespace regex', html.includes("split(/\\s+/).slice(0, 2)"));
  const png = fs.readFileSync(path.join(root, 'social-preview.png'));
  check('social preview is 1200 x 630', png.readUInt32BE(16) === 1200 && png.readUInt32BE(20) === 630);
  check('favicon-32.png and favicon.ico exist', fs.existsSync(path.join(root, 'favicon-32.png')) && fs.existsSync(path.join(root, 'favicon.ico')));
  const title = html.match(/<title>([^<]*)<\/title>/);
  check('page title has no em dash', Boolean(title) && !title[1].includes('—'), title && title[1]);
  const footer = html.slice(html.indexOf('<footer>'), html.indexOf('</footer>'));
  check('footer shows the copyright year', footer.includes('&copy; 2026 NiyuktiPoints'));
  check('footer has no em dash', !footer.includes('—'));
  const notFound = read('404.html');
  check('404 page has no em dash and uses the favicon', !notFound.includes('—') && notFound.includes('href="/favicon-32.png"'));
  const csp = JSON.parse(read('vercel.json')).headers[0].headers.find((h) => h.key === 'Content-Security-Policy').value;
  check('CSP blocks plugins, base-tag changes, form redirects and framing', ["object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'"].every((d) => csp.includes(d)));
  check('.vercelignore keeps supabase, tests and CI out of the deployment', /^supabase\/$/m.test(read('.vercelignore')) && /^tests\/$/m.test(read('.vercelignore')) && /^\.github\/$/m.test(read('.vercelignore')));
  check('no plain http:// requests in index.html', !/(src|href)="http:\/\//.test(html));
}

// The service worker block is async. If it never finishes, fail after 10 seconds
// instead of hanging CI.
let finished = false;
const guard = setTimeout(() => {
  check('offline tests finished within 10 seconds', false);
  finish();
}, 10000);

function finish() {
  if (finished) return;
  finished = true;
  clearTimeout(guard);
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}
