// Pulls your open Polymarket US and Kalshi positions into data/positions.json for the site.
// Runs in GitHub Actions every 15 minutes. Each book runs only if its secrets are set:
//   Polymarket US: PM_KEY_ID, PM_SECRET_KEY
//   Kalshi:        KALSHI_KEY_ID, KALSHI_PRIVATE_KEY (paste the whole key file, BEGIN/END lines included)
import crypto from 'node:crypto';
import fs from 'node:fs';

const OUT = 'data/positions.json';
const SHOW_BALANCES = process.env.SHOW_BALANCES === '1'; // off by default: this file is public

const num = v => {
  if (v == null) return 0;
  if (typeof v === 'object') v = v.value ?? v.amount ?? v.units ?? Object.values(v)[0];
  const n = parseFloat(v); return Number.isFinite(n) ? n : 0;
};
const first = (o, keys) => { for (const k of keys) if (o?.[k] != null) return o[k]; };
async function call(url, headers) {
  const res = await fetch(url, { headers });
  const text = await res.text();
  if (!res.ok) throw new Error(`${new URL(url).pathname} returned ${res.status}: ${text.slice(0, 300)}`);
  return JSON.parse(text);
}

async function polymarket() {
  const KEY = process.env.PM_KEY_ID?.trim(), SECRET = process.env.PM_SECRET_KEY?.trim();
  if (!KEY || !SECRET) return null;
  const raw = Buffer.from(SECRET, 'base64');
  if (raw.length !== 32 && raw.length !== 64) throw new Error(`PM_SECRET_KEY decodes to ${raw.length} bytes; expected 32 or 64. Paste it exactly as Polymarket showed it.`);
  const key = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), raw.subarray(0, 32)]), format: 'der', type: 'pkcs8' });
  const get = (path, query = '') => {
    const ts = String(Date.now());
    const sig = crypto.sign(null, Buffer.from(ts + 'GET' + path), key).toString('base64');
    return call('https://api.polymarket.us' + path + (query ? '?' + query : ''), { 'X-PM-Access-Key': KEY, 'X-PM-Timestamp': ts, 'X-PM-Signature': sig, 'Content-Type': 'application/json' });
  };
  const entries = []; let cursor = '';
  for (let i = 0; i < 25; i++) {
    const page = await get('/v1/portfolio/positions', cursor ? 'cursor=' + encodeURIComponent(cursor) : '');
    const box = page.positions ?? page.data ?? page.items ?? page;
    if (Array.isArray(box)) box.forEach(p => entries.push([p.marketSlug ?? p.slug ?? p.market ?? '', p]));
    else if (box && typeof box === 'object') Object.entries(box).forEach(([slug, p]) => { if (p && typeof p === 'object') entries.push([slug, p]); });
    cursor = page.nextCursor ?? page.next_cursor ?? '';
    if (!cursor || page.eof) break;
  }
  const positions = entries.map(([slug, p]) => {
    const net = num(first(p, ['netPosition', 'net_position', 'net', 'quantity', 'size']));
    const cost = Math.abs(num(first(p, ['cost', 'costBasis', 'cost_basis', 'totalCost'])));
    const contracts = Math.abs(net), meta = p.marketMetadata ?? p.market_metadata ?? {};
    return {
      book: 'Polymarket', market: slug,
      title: first(meta, ['title', 'question']) ?? first(p, ['marketTitle', 'title', 'question']) ?? String(slug).replace(/-/g, ' '),
      side: net >= 0 ? 'Yes' : 'No', contracts,
      avgPrice: contracts ? +(cost / contracts).toFixed(4) : 0, cost: +cost.toFixed(2),
      realized: +num(first(p, ['realized', 'realizedPnl', 'realized_pnl'])).toFixed(2),
      expired: !!first(p, ['expired', 'settled'])
    };
  }).filter(p => p.contracts > 0);
  if (!positions.length && entries.length) console.log('Polymarket raw sample (send to Claude if positions look wrong):', JSON.stringify(entries[0]).slice(0, 500));
  let balance = null;
  if (SHOW_BALANCES) {
    const b = await get('/v1/account/balances');
    const list = b.balances ?? b.data ?? (Array.isArray(b) ? b : [b]);
    const usd = list.find(x => /usd/i.test(x.currency ?? 'USD')) ?? list[0];
    balance = num(first(usd, ['currentBalance', 'current_balance', 'balance']));
  }
  return { positions, balance };
}

async function kalshi() {
  const KEY = process.env.KALSHI_KEY_ID?.trim(), PEM = process.env.KALSHI_PRIVATE_KEY;
  if (!KEY || !PEM) return null;
  const key = crypto.createPrivateKey(PEM.replace(/\\n/g, '\n').trim());
  const sign = msg => key.asymmetricKeyType === 'ed25519'
    ? crypto.sign(null, Buffer.from(msg), key)
    : crypto.sign('sha256', Buffer.from(msg), { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST });
  const hosts = ['https://api.elections.kalshi.com', 'https://external-api.kalshi.com'];
  let host = null;
  const get = async (path, query = '') => {
    const full = '/trade-api/v2' + path;
    const tryHosts = host ? [host] : hosts;
    for (const h of tryHosts) {
      const ts = String(Date.now());
      try {
        const j = await call(h + full + (query ? '?' + query : ''), { 'KALSHI-ACCESS-KEY': KEY, 'KALSHI-ACCESS-TIMESTAMP': ts, 'KALSHI-ACCESS-SIGNATURE': sign(ts + 'GET' + full).toString('base64') });
        host = h; return j;
      } catch (e) { if (h === tryHosts[tryHosts.length - 1]) throw e; console.log(`Kalshi: ${h} failed (${e.message}), trying next host`); }
    }
  };
  const mps = []; let cursor = '';
  for (let i = 0; i < 25; i++) {
    const page = await get('/portfolio/positions', 'count_filter=position&limit=200' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''));
    mps.push(...(page.market_positions || []));
    cursor = page.cursor || '';
    if (!cursor) break;
  }
  const positions = [];
  for (const mp of mps) {
    const net = num(mp.position_fp ?? mp.position), contracts = Math.abs(net);
    if (!contracts) continue;
    const cost = Math.abs(num(mp.market_exposure_dollars ?? (mp.market_exposure != null ? mp.market_exposure / 100 : 0)));
    let title = mp.ticker;
    try {
      const m = (await get('/markets/' + encodeURIComponent(mp.ticker))).market || {};
      const sub = net >= 0 ? m.yes_sub_title : m.no_sub_title;
      title = m.title ? m.title + (sub && !m.title.includes(sub) ? ': ' + sub : '') : mp.ticker;
    } catch {}
    positions.push({ book: 'Kalshi', market: mp.ticker, title, side: net >= 0 ? 'Yes' : 'No', contracts,
      avgPrice: +(cost / contracts).toFixed(4), cost: +cost.toFixed(2), realized: +num(mp.realized_pnl_dollars).toFixed(2), expired: false });
  }
  let balance = null;
  if (SHOW_BALANCES) { const b = await get('/portfolio/balance'); balance = b.balance_dollars != null ? num(b.balance_dollars) : num(b.balance) / 100; }
  return { positions, balance };
}

let prev = { positions: [], balances: {} };
try { prev = JSON.parse(fs.readFileSync(OUT, 'utf8')); } catch {}
const next = { positions: [], balances: {} };
let ran = 0, failed = 0;
for (const [book, fn] of [['Polymarket', polymarket], ['Kalshi', kalshi]]) {
  try {
    const r = await fn();
    if (!r) { console.log(`${book}: no secrets set, skipped.`); continue; }
    ran++; next.positions.push(...r.positions); if (r.balance != null) next.balances[book] = r.balance;
    console.log(`${book}: ${r.positions.length} open positions.`);
  } catch (e) {
    ran++; failed++; console.error(`${book} failed: ${e.message}`);
    next.positions.push(...(prev.positions || []).filter(p => p.book === book)); // keep last known
  }
}
if (!ran) { console.error('No secrets set for either book. Add them in Settings → Secrets and variables → Actions.'); process.exit(1); }
if (JSON.stringify({ p: prev.positions, b: prev.balances }) !== JSON.stringify({ p: next.positions, b: next.balances })) {
  fs.mkdirSync('data', { recursive: true });
  fs.writeFileSync(OUT, JSON.stringify({ updated: new Date().toISOString(), ...next }, null, 2) + '\n');
  console.log('Wrote', OUT);
} else console.log('No change.');
if (failed) process.exit(1);
