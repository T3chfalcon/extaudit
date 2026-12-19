// node bench/test.mjs            run every fixture, exit 1 on any failure
// node bench/test.mjs --verbose  also print each report's score breakdown
// node bench/test.mjs mal-       only fixtures whose id contains "mal-"
import { loadEngine } from './engine.mjs';
import { FIXTURES } from './fixtures.mjs';

const args = process.argv.slice(2);
const verbose = args.includes('--verbose');
const filter = args.find(a => !a.startsWith('--'));

const engine = await loadEngine();
const strong = (r) => r.capabilities.filter(c => !c.crossFile);
const LEVEL_OK = (want, got) => (Array.isArray(want) ? want : [want]).includes(got);

function judge(r, e) {
  const errs = [];
  const inds = r.codeFindings.map(f => f.indicator);
  const above = r.codeFindings.filter(f => !['LOW', 'INFO'].includes(f.severity)).map(f => f.indicator);
  if (e.purpose && (r.purpose && r.purpose.id) !== e.purpose) errs.push(`purpose ${r.purpose && r.purpose.id} (want ${e.purpose})`);
  if (e.minScore != null && r.riskScore < e.minScore) errs.push(`score ${r.riskScore} < ${e.minScore}`);
  if (e.maxScore != null && r.riskScore > e.maxScore) errs.push(`score ${r.riskScore} > ${e.maxScore}`);
  if (e.level && !LEVEL_OK(e.level, r.riskLevel)) errs.push(`level ${r.riskLevel} (want ${e.level})`);
  for (const h of e.has || []) if (!inds.some(i => new RegExp(h, 'i').test(i))) errs.push(`missing finding /${h}/`);
  for (const l of e.lacks || []) { const hit = above.find(i => new RegExp(l, 'i').test(i)); if (hit) errs.push(`unwanted finding "${hit}"`); }
  for (const c of e.caps || []) if (!strong(r).some(x => x.id === c)) errs.push(`missing capability ${c}`);
  for (const c of e.noCaps || []) if (strong(r).some(x => x.id === c)) errs.push(`unwanted capability ${c}`);
  for (const b of e.beyond || []) if (!r.beyondPurpose.some(t => new RegExp(b, 'i').test(t))) errs.push(`not listed as unexplained: /${b}/`);
  if (e.check) { const out = e.check(r); if (out !== true) errs.push(out || 'check failed'); }
  return errs;
}

let failed = 0;
const rows = [];
for (const fx of FIXTURES) {
  if (filter && !fx.id.includes(filter)) continue;
  let r, errs;
  try {
    r = await engine.auditFixture({ manifest: fx.manifest, files: fx.files, name: fx.id + '.zip' });
    errs = judge(r, fx.expect || {});
  } catch (err) { errs = ['crashed: ' + (err && err.stack || err)]; }
  if (errs.length) failed++;
  rows.push({ id: fx.id, ok: !errs.length, score: r ? r.riskScore : '-', level: r ? r.riskLevel : '-', purpose: r && r.purpose ? r.purpose.id : '-', errs });
  if (verbose && r) {
    console.log(`\n${fx.id}: ${fx.about}`);
    console.log('  parts:', (r.scoreParts || []).map(p => `${p[1]}=${p[2]}`).join(', '));
    console.log('  findings:', r.codeFindings.map(f => `[${f.severity}] ${f.indicator}`).join(' | '));
    console.log('  caps:', strong(r).map(c => `${c.expected ? 'exp:' : ''}${c.id}`).join(', '), ' beyond:', r.beyondPurpose.join(' | '));
  }
}

// Share link round trip on the last report
let shareErr = null;
try {
  const payload = await engine.run('encodeShare(lastAuditReport)');
  const back = await engine.run(`(async () => sanitizeShared(expandShareV2(await decodeShare(${JSON.stringify(payload)}))))()`);
  const orig = engine.run('lastAuditReport');
  if (back.riskScore !== orig.riskScore || back.extensionName !== orig.extensionName) shareErr = 'share link round trip changed the report';
} catch (err) { shareErr = 'share link round trip crashed: ' + err; }
if (shareErr) failed++;

const pad = (s, n) => String(s).padEnd(n);
console.log('\n' + pad('fixture', 32) + pad('score', 7) + pad('level', 10) + pad('purpose', 13) + 'result');
for (const x of rows) console.log(pad(x.id, 32) + pad(x.score, 7) + pad(x.level, 10) + pad(x.purpose, 13) + (x.ok ? 'pass' : 'FAIL  ' + x.errs.join('; ')));
console.log(pad('share-link-round-trip', 62) + (shareErr ? 'FAIL  ' + shareErr : 'pass'));
console.log(`\n${rows.length + 1 - failed}/${rows.length + 1} passed`);
process.exit(failed ? 1 : 0);
