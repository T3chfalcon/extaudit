// Real-extension benchmark. Downloads the most-used Firefox add-ons, audits each one and
// compares the scores with the last saved baseline. Everything it downloads or writes stays
// in bench/.cache (gitignored), so no extension names end up in the repo.
//
//   node --max-old-space-size=6144 bench/real.mjs                      60 privacy & security add-ons
//   node --max-old-space-size=6144 bench/real.mjs --count 30 --category shopping
//   node --max-old-space-size=6144 bench/real.mjs --save-baseline      make this run the baseline
//   node --max-old-space-size=6144 bench/real.mjs --only "vpn|pass"    only slugs matching a regex
//   node --max-old-space-size=6144 bench/real.mjs --detail some-slug   full breakdown for one add-on
//   node --max-old-space-size=6144 bench/real.mjs --html old.html      audit with another copy of the page
//
// Categories: privacy-security, shopping, social-media, tabs, appearance, download-management,
// feeds-news-blogging, games-entertainment, language-support, other, photos-music-videos,
// search-tools, web-development, alerts-updates, bookmarks.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { loadEngine, CACHE } from './engine.mjs';

const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf('--' + name); return i < 0 ? dflt : (argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : true); };
const COUNT = Number(opt('count', 60));
const CATEGORY = String(opt('category', 'privacy-security'));
const ONLY = opt('only', null) ? new RegExp(opt('only')) : null;
const DETAIL = opt('detail', null);
const SAVE_BASELINE = !!opt('save-baseline', false);
const OFFLINE = !!opt('offline', false);

const AMO = 'https://addons.mozilla.org/api/v5';
const DIR = path.join(CACHE, 'amo', CATEGORY);
const LIST = path.join(DIR, 'list.json');
const BASELINE = path.join(CACHE, `baseline-${CATEGORY}.json`);
fs.mkdirSync(DIR, { recursive: true });

const UA = { headers: { 'User-Agent': 'extaudit-bench' } };
async function getJson(url) {
  const r = await fetch(url, UA);
  if (!r.ok) throw new Error(`${r.status} ${url}`);
  return r.json();
}

// 1. The list: top add-ons by users in the category, with file URL, hash and policy
async function fetchList() {
  const out = [];
  for (let page = 1; out.length < COUNT && page <= 10; page++) {
    const data = await getJson(`${AMO}/addons/search/?type=extension&app=firefox&category=${encodeURIComponent(CATEGORY)}&sort=users&page_size=50&page=${page}`);
    for (const a of data.results) {
      const f = a.current_version && a.current_version.file;
      if (!f || !f.url) continue;
      out.push({ slug: a.slug, users: a.average_daily_users, version: a.current_version.version, url: f.url, hash: f.hash, size: f.size });
      if (out.length >= COUNT) break;
    }
    if (!data.next) break;
  }
  return out;
}

async function fetchPolicy(slug) {
  try {
    const d = await getJson(`${AMO}/addons/addon/${encodeURIComponent(slug)}/eula_policy/`);
    const p = d.privacy_policy;
    if (!p) return null;
    const text = typeof p === 'string' ? p : (p['en-US'] || p['en-GB'] || p[Object.keys(p)[0]] || '');
    return text.replace(/<\s*br\s*\/?>/gi, '\n').replace(/<\/(p|div|li|h\d)>/gi, '\n').replace(/<[^>]+>/g, ' ')
      .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&#39;|&rsquo;/g, "'").replace(/&quot;/g, '"').slice(0, 200000);
  } catch { return null; }
}

// 2. Download each file once, checked against the store's SHA-256
async function ensureFile(item) {
  const file = path.join(DIR, `${item.slug}-${item.version}.xpi`.replace(/[^\w.@-]/g, '_'));
  const want = String(item.hash || '').replace(/^sha256:/, '');
  const okHash = (buf) => !want || crypto.createHash('sha256').update(buf).digest('hex') === want;
  if (fs.existsSync(file) && okHash(fs.readFileSync(file))) return file;
  if (OFFLINE) throw new Error('not cached');
  const r = await fetch(item.url, UA);
  if (!r.ok) throw new Error(`download ${r.status}`);
  const buf = Buffer.from(await r.arrayBuffer());
  if (!okHash(buf)) throw new Error('hash mismatch');
  fs.writeFileSync(file, buf);
  return file;
}

let list;
if (OFFLINE || (fs.existsSync(LIST) && !opt('refresh', false) && JSON.parse(fs.readFileSync(LIST, 'utf8')).length >= COUNT)) {
  list = JSON.parse(fs.readFileSync(LIST, 'utf8')).slice(0, COUNT);
} else {
  process.stdout.write(`Listing top ${COUNT} in ${CATEGORY}… `);
  list = await fetchList();
  for (const item of list) item.policy = await fetchPolicy(item.slug);
  fs.writeFileSync(LIST, JSON.stringify(list));
  console.log(list.length);
}
if (ONLY) list = list.filter(x => ONLY.test(x.slug));
if (DETAIL) list = list.filter(x => x.slug === DETAIL);

// 3. Audit
const engine = await loadEngine(opt('html', undefined));
const results = [];
const t0 = Date.now();
for (const [i, item] of list.entries()) {
  if (process.stdout.isTTY) process.stdout.write(`\r${i + 1}/${list.length} ${item.slug.slice(0, 40).padEnd(40)}`);
  const t = Date.now();
  try {
    const file = await ensureFile(item);
    const r = await engine.auditPackage(fs.readFileSync(file), path.basename(file), { policy: item.policy });
    const strong = r.capabilities.filter(c => !c.weak && !c.crossFile && !c.distantInFile && !c.spansFiles);
    results.push({
      slug: item.slug, users: item.users, ms: Date.now() - t,
      purpose: r.purpose && r.purpose.id, score: r.riskScore, raw: r.rawScore, level: r.riskLevel,
      floor: r.scoreFloor ? r.scoreFloor.reason : null,
      beyond: r.beyondPurpose,
      caps: strong.map(c => `${c.expected ? 'exp:' : ''}${c.id}:${c.severity}`),
      parts: (r.scoreParts || []).map(p => [p[0], p[1], p[2]]),
      top: r.codeFindings.filter(f => ['CRITICAL', 'HIGH'].includes(f.severity) && !f.expected)
        .map(f => ({ ind: f.indicator, file: f.file, role: f.role, snip: String(f.snippet || '').slice(0, 160) })),
      policy: r.policyCheck ? r.policyCheck.claims.filter(c => c.verdict === 'can').length : null
    });
  } catch (err) {
    results.push({ slug: item.slug, error: String(err && err.message || err).slice(0, 200) });
  }
}
process.stdout.write('\r' + ' '.repeat(80) + '\r');

// 4. Report
const stamp = new Date().toISOString().replace(/[:.]/g, '-');
const outFile = path.join(CACHE, `real-${CATEGORY}-${stamp}.json`);
fs.writeFileSync(outFile, JSON.stringify(results, null, 1));
const ok = results.filter(r => !r.error);
const levels = (rs) => ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(l => `${l[0]}${l.slice(1).toLowerCase()} ${rs.filter(r => r.level === l).length}`).join(', ');
const mean = (rs) => rs.length ? (rs.reduce((s, r) => s + r.score, 0) / rs.length).toFixed(1) : '-';

if (DETAIL && ok[0]) {
  const r = ok[0];
  console.log(`${r.slug}: ${r.score} ${r.level} (raw ${r.raw}), purpose ${r.purpose || 'none'}${r.floor ? `, floor from "${r.floor}"` : ''}`);
  console.log('Not explained by purpose:', r.beyond.join(' | ') || 'nothing');
  console.log('Capabilities:', r.caps.join(', ') || 'none');
  console.log('Score parts:'); for (const p of [...r.parts].sort((a, b) => b[2] - a[2])) console.log(`  ${String(p[2]).padStart(3)}  ${p[0]}: ${p[1]}`);
  console.log('High and critical findings not expected:'); for (const f of r.top.slice(0, 40)) console.log(`  ${f.ind} | ${f.file} (${f.role}) | ${f.snip}`);
  process.exit(0);
}

console.log(`\n${ok.length} audited, ${results.length - ok.length} failed, ${Math.round((Date.now() - t0) / 1000)}s`);
for (const r of results.filter(r => r.error)) console.log(`  failed: ${r.slug}: ${r.error}`);
console.log(`Levels: ${levels(ok)}. Mean score ${mean(ok)}. Floors applied: ${ok.filter(r => r.floor).length}.`);

let base = null;
if (fs.existsSync(BASELINE)) base = new Map(JSON.parse(fs.readFileSync(BASELINE, 'utf8')).filter(r => !r.error).map(r => [r.slug, r]));
if (base) {
  const both = ok.filter(r => base.has(r.slug));
  console.log(`Baseline: ${levels(both.map(r => base.get(r.slug)))}. Mean ${mean(both.map(r => base.get(r.slug)))}.`);
  const moved = both.map(r => ({ r, b: base.get(r.slug), d: r.score - base.get(r.slug).score }))
    .filter(x => x.d || x.r.purpose !== x.b.purpose).sort((a, b) => Math.abs(b.d) - Math.abs(a.d));
  console.log(`\nChanged since baseline (${moved.length}):`);
  for (const { r, b, d } of moved.slice(0, 40)) {
    console.log(`  ${(d > 0 ? '+' : '') + d}`.padEnd(7) + `${b.score}→${r.score}`.padEnd(9) + r.slug.slice(0, 38).padEnd(40) + (r.purpose !== b.purpose ? `purpose ${b.purpose}→${r.purpose}` : ''));
  }
}

console.log('\nHighest scores (top unexpected parts):');
for (const r of [...ok].sort((a, b) => b.score - a.score).slice(0, 15)) {
  const parts = r.parts.filter(p => !/expected/.test(p[0])).sort((a, b) => b[2] - a[2]).slice(0, 5).map(p => `${p[1]} ${p[2]}`).join(', ');
  console.log(`  ${String(r.score).padStart(3)} ${String(r.purpose || '-').padEnd(11)} ${r.slug.slice(0, 34).padEnd(36)} ${r.floor ? '[floor] ' : ''}${parts}`);
}

// Most common unexplained score parts across the set: where false positives cluster
const tally = new Map();
for (const r of ok) for (const p of r.parts) if (!/expected/.test(p[0])) tally.set(p[1], (tally.get(p[1]) || 0) + p[2]);
console.log('\nBiggest unexplained totals across the set:');
console.log('  ' + [...tally].sort((a, b) => b[1] - a[1]).slice(0, 15).map(([k, v]) => `${k} ${v}`).join(', '));

if (SAVE_BASELINE) { fs.writeFileSync(BASELINE, JSON.stringify(results)); console.log(`\nSaved as baseline: ${BASELINE}`); }
console.log(`\nFull results: ${outFile}`);
