// Loads ExtAudit's engine from index.html into a Node VM, so the same code that runs in the
// browser can be tested from the command line. The page's DOM is replaced by a do-nothing stub.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(HERE, '..');
export const CACHE = path.join(HERE, '.cache');

// JSZip is the page's one network dependency. Fetch the exact file index.html pins and check
// it against the same integrity hash, then keep it in bench/.cache.
async function loadJSZipSource(html) {
  const tag = html.match(/<script\s+src="(https:\/\/cdnjs\.cloudflare\.com\/[^"]*jszip[^"]*)"\s+integrity="(sha384-[^"]+)"/);
  if (!tag) throw new Error('JSZip script tag not found in index.html');
  const [, url, integrity] = tag;
  const file = path.join(CACHE, path.basename(new URL(url).pathname));
  let src = fs.existsSync(file) ? fs.readFileSync(file) : null;
  const ok = (buf) => 'sha384-' + crypto.createHash('sha384').update(buf).digest('base64') === integrity;
  if (!src || !ok(src)) {
    const res = await fetch(url);
    if (!res.ok) throw new Error(`JSZip download failed: ${res.status}`);
    src = Buffer.from(await res.arrayBuffer());
    if (!ok(src)) throw new Error('JSZip does not match the integrity hash in index.html');
    fs.mkdirSync(CACHE, { recursive: true });
    fs.writeFileSync(file, src);
  }
  return src.toString('utf8');
}

// A Proxy that answers every property, call and construction with another stub
const handler = {
  get(t, k) {
    if (k === Symbol.iterator) return function* () {};
    if (k === Symbol.toPrimitive) return () => '';
    if (k === 'then') return undefined;
    if (k === 'length') return 0;
    if (k === 'querySelectorAll' || k === 'getElementsByTagName' || k === 'getElementsByClassName') return () => [stub(), stub()];
    if (['value', 'textContent', 'innerHTML', 'innerText', 'className', 'id'].includes(k)) return t[k] ?? '';
    if (!(k in t)) t[k] = stub();
    return t[k];
  },
  set(t, k, v) { t[k] = v; return true; },
  apply() { return stub(); },
  construct() { return stub(); }
};
function stub() { return new Proxy(function () {}, handler); }

export async function loadEngine(htmlPath = path.join(ROOT, 'index.html')) {
  const html = fs.readFileSync(htmlPath, 'utf8');
  const main = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]).sort((a, b) => b.length - a.length)[0];
  if (!main) throw new Error('No inline engine script found in ' + htmlPath);
  const jszipSrc = await loadJSZipSource(html);

  // Typed arrays and Blob/File come from this realm so JSZip's instanceof checks hold
  const ctx = {
    Uint8Array, Uint16Array, Uint32Array, Int32Array, Float64Array, ArrayBuffer, DataView,
    Promise, console, setTimeout, clearTimeout, queueMicrotask, TextEncoder, TextDecoder, atob, btoa,
    crypto: globalThis.crypto, URL, URLSearchParams, Blob, Response, File, CompressionStream, DecompressionStream,
    Intl, performance, structuredClone,
    fetch: () => Promise.reject(new Error('network is off in the bench')),
    document: stub(),
    navigator: { userAgent: 'Mozilla/5.0 Chrome/140', clipboard: stub(), language: 'en-US', languages: ['en-US'] },
    location: { hash: '', href: 'https://extaudit.vercel.app/', origin: 'https://extaudit.vercel.app', protocol: 'https:', host: 'extaudit.vercel.app', pathname: '/', search: '' },
    history: { replaceState() {}, pushState() {} },
    localStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
    matchMedia: () => ({ matches: false, addEventListener() {}, addListener() {} }),
    getComputedStyle: () => stub(),
    requestAnimationFrame: (f) => setTimeout(f, 0),
    HTMLElement: function () {}, HTMLDetailsElement: function () {}, Node: function () {},
    MutationObserver: function () { return { observe() {}, disconnect() {} }; },
    IntersectionObserver: function () { return { observe() {}, disconnect() {} }; },
    ResizeObserver: function () { return { observe() {}, disconnect() {} }; }
  };
  ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
  ctx.addEventListener = () => {}; ctx.removeEventListener = () => {};
  vm.createContext(ctx);
  vm.runInContext(jszipSrc, ctx, { filename: 'jszip.min.js' });
  vm.runInContext(main, ctx, { filename: 'index.html' });
  const JSZip = ctx.JSZip;

  const run = (code) => vm.runInContext(code, ctx);

  // Audit raw package bytes (.xpi / .crx / .zip) the same way a dropped file is audited
  async function auditPackage(bytes, fileName, { policy } = {}) {
    ctx.__file = new File([bytes], fileName);
    await run('handleUploadedFiles([__file])');
    if (policy) {
      ctx.__policy = policy;
      run('lastPolicyText = __policy; lastAuditReport.policyCheck = checkPolicy(lastPolicyText, lastAuditReport);');
    }
    return run('lastAuditReport');
  }

  // Audit an extension described as { manifest, files }: zipped first, so roles,
  // locales and ruleset files go through the normal upload path
  async function auditFixture({ manifest, files = {}, name = 'fixture.zip' }, opts) {
    const zip = new JSZip();
    zip.file('manifest.json', typeof manifest === 'string' ? manifest : JSON.stringify(manifest));
    for (const [p, body] of Object.entries(files)) zip.file(p, typeof body === 'string' ? body : JSON.stringify(body));
    const bytes = await zip.generateAsync({ type: 'uint8array' });
    return auditPackage(bytes, name, opts);
  }

  // Audit `newer` normally, then compare it with `older` through the page's version comparison
  async function compareFixtures(older, newer) {
    await auditFixture({ ...newer, name: 'newer.zip' });
    const zip = new JSZip();
    zip.file('manifest.json', JSON.stringify(older.manifest));
    for (const [p, body] of Object.entries(older.files || {})) zip.file(p, body);
    ctx.__older = new File([await zip.generateAsync({ type: 'uint8array' })], 'older.zip');
    await run('unpackPackage(__older).then(input => compareWith(input, "the older fixture"))');
    return run(`(() => { const r = lastAuditReport; return { report: r, diff: r.versionDiff, items: diffItems(r.versionDiff, '') }; })()`);
  }

  return { ctx, run, auditPackage, auditFixture, compareFixtures, JSZip };
}
