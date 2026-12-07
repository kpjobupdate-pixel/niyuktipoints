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

// 4. Manifest is valid JSON and every icon it lists exists with the right size.
{
  const manifest = JSON.parse(read('manifest.json'));
  check('manifest.json parses', Boolean(manifest.name && manifest.start_url));
  check('manifest start_url is "/"', manifest.start_url === '/', manifest.start_url);
  const iconsOk = (manifest.icons || []).every((icon) => fs.existsSync(path.join(root, icon.src)));
  check('every manifest icon file exists', iconsOk && manifest.icons.length >= 3);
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
