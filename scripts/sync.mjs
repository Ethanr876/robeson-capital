// Builds the pool's whole bet history from Kalshi and Polymarket US, no manual logging.
// Writes data/bets.json: every position since START_DATE, settled ones as W/L/P with real P/L,
// open ones as live bets. Runs in GitHub Actions every 15 minutes.
// Secrets: PM_KEY_ID, PM_SECRET_KEY (Polymarket US) and KALSHI_KEY_ID, KALSHI_PRIVATE_KEY (Kalshi).
import crypto from 'node:crypto';
import fs from 'node:fs';

const OUT = 'data/bets.json';
const START = process.env.START_DATE || '2026-11-01';
const START_TS = Math.floor(new Date(START + 'T00:00:00-05:00').getTime() / 1000);
const SHOW_BALANCES = process.env.SHOW_BALANCES === '1'; // off by default: this file is public
const TODAY = new Date().toLocaleDateString('en-CA', { timeZone: 'America/New_York' });

const num = v => {
  if (v == null) return 0;
  if (typeof v === 'object') v = v.value ?? v.amount ?? v.units ?? Object.values(v)[0];
  const n = parseFloat(v); return Number.isFinite(n) ? n : 0;
};
const first = (o, keys) => { for (const k of keys) if (o?.[k] != null && o[k] !== '') return o[k]; };
const nyDate = t => {
  if (t == null || t === '') return null;
  const ms = typeof t === 'number' ? (t < 1e12 ? t * 1000 : t) : Date.parse(t);
  return Number.isFinite(ms) ? new Date(ms).toLocaleDateString('en-CA', { timeZone: 'America/New_York' }) : null;
};
const american = p => !(p > 0 && p < 1) ? 0 : p >= 0.5 ? -Math.round(p / (1 - p) * 100) : Math.round((1 - p) / p * 100);
const kindOf = t => /1st half|first half|1h\b/i.test(t) ? '1st half' : /spread|wins? by|margin/i.test(t) ? 'Spread' : /total|points|over|under/i.test(t) ? 'Total' : 'Winner';
// Kalshi combos come through as "yes Zay Flowers: 60+,yes Jahmyr Gibbs: 1+". Make them readable.
const legsOf = raw => String(raw || '').split(',').map(l => l.trim()).filter(Boolean);
const cleanLeg = l => l.replace(/^yes\s+/i, '').replace(/^no\s+(.*)$/i, 'Not $1').replace(/:\s*/, ' ');
function describe(rawTitle, rawTeam) {
  const legs = legsOf(rawTeam && /,/.test(rawTeam) ? rawTeam : rawTitle);
  if (legs.length > 1 && /^(yes|no)\s/i.test(legs[0])) {
    const clean = legs.map(cleanLeg);
    return { title: `${legs.length}-leg parlay`, team: clean.join(' & '), kind: 'Parlay', legs: clean };
  }
  const team = cleanLeg(rawTeam || rawTitle), title = cleanLeg(rawTitle);
  const prop = /^[^:?]+: ?\S/.test(rawTitle) || /^[^:?]+: ?\S/.test(rawTeam || '');
  return { title, team, kind: prop ? 'Player prop' : kindOf(title + ' ' + team), legs: [team] };
}
const resultOf = pl => pl > 0.005 ? 'W' : pl < -0.005 ? 'L' : 'P';
// Retries hiccups (rate limits, bot-protection pages, server errors, dropped connections) a few
// times before giving up. Signed requests are rebuilt by the caller, so this only retries the fetch.
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function call(url, headers) {
  const path = new URL(url).pathname;
  for (let attempt = 1; ; attempt++) {
    let res, text;
    try { res = await fetch(url, { headers: typeof headers === 'function' ? headers() : headers }); text = await res.text(); }
    catch (e) { if (attempt < 4) { await sleep(attempt * 3000); continue; } const err = new Error(`${path}: ${e.message}`); err.transient = true; throw err; }
    if (res.ok) return JSON.parse(text);
    const transient = [403, 408, 425, 429, 500, 502, 503, 504].includes(res.status) && (res.status !== 403 || /<!doctype|<html/i.test(text));
    if (transient && attempt < 4) { console.log(`${path} returned ${res.status}, retrying (${attempt}/3)…`); await sleep(attempt * 4000); continue; }
    const err = new Error(`${path} returned ${res.status}: ${text.replace(/\s+/g, ' ').slice(0, 200)}`); err.transient = transient; throw err;
  }
}

let prev = { bets: [], balances: {} };
try { prev = JSON.parse(fs.readFileSync(OUT, 'utf8')); } catch {}
const prevByKey = new Map((prev.bets || []).map(b => [b.key, b]));

/* ---------- Kalshi ---------- */
// Accepts the key however it got pasted: a normal PEM file, a PEM squashed onto one line,
// one with literal \n, or a bare base64 key (Ed25519 seed or DER).
function kalshiKey(input) {
  const txt = String(input).replace(/\\n/g, '\n').replace(/\r/g, '').trim();
  const m = txt.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/);
  if (m) {
    const body = m[2].replace(/[^A-Za-z0-9+/=]/g, '');
    const pem = `-----BEGIN ${m[1]}-----\n${body.match(/.{1,64}/g).join('\n')}\n-----END ${m[1]}-----\n`;
    return crypto.createPrivateKey(pem);
  }
  const der = Buffer.from(txt.replace(/[^A-Za-z0-9+/=_-]/g, '').replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  if (der.length === 32 || der.length === 64)
    return crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), der.subarray(0, 32)]), format: 'der', type: 'pkcs8' });
  for (const type of ['pkcs8', 'pkcs1', 'sec1']) { try { return crypto.createPrivateKey({ key: der, format: 'der', type }); } catch {} }
  throw new Error(`KALSHI_PRIVATE_KEY couldn't be read (${txt.length} characters, ${m ? 'has' : 'no'} BEGIN line). Paste the whole key file Kalshi downloaded, BEGIN and END lines included.`);
}
async function kalshi() {
  const KEY = process.env.KALSHI_KEY_ID?.trim(), PEM = process.env.KALSHI_PRIVATE_KEY;
  if (!KEY || !PEM) return null;
  const key = kalshiKey(PEM);
  const sign = msg => key.asymmetricKeyType === 'ed25519'
    ? crypto.sign(null, Buffer.from(msg), key)
    : crypto.sign('sha256', Buffer.from(msg), { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST });
  const hosts = ['https://api.elections.kalshi.com', 'https://external-api.kalshi.com'];
  let host = null;
  const get = async (path, query = '') => {
    const full = '/trade-api/v2' + path, tryHosts = host ? [host] : hosts;
    for (const h of tryHosts) {
      try {
        const j = await call(h + full + (query ? '?' + query : ''), () => { const ts = String(Date.now()); return { 'KALSHI-ACCESS-KEY': KEY, 'KALSHI-ACCESS-TIMESTAMP': ts, 'KALSHI-ACCESS-SIGNATURE': sign(ts + 'GET' + full).toString('base64') }; });
        host = h; return j;
      } catch (e) { if (h === tryHosts[tryHosts.length - 1]) throw e; console.log(`Kalshi: ${h} failed (${e.message}), trying next host`); }
    }
  };
  const pages = async (path, query, field) => {
    const out = []; let cursor = '';
    for (let i = 0; i < 50; i++) {
      const p = await get(path, query + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''));
      out.push(...(p[field] || [])); cursor = p.cursor || ''; if (!cursor) break;
    }
    return out;
  };
  const settlements = await pages('/portfolio/settlements', `limit=200&min_ts=${START_TS}`, 'settlements');
  const settled = new Map(settlements.map(s => [s.ticker, s]));
  const open = await pages('/portfolio/positions', 'limit=200&count_filter=position', 'market_positions');
  const closed = await pages('/portfolio/positions', 'limit=200&settlement_status=settled&count_filter=total_traded', 'market_positions');

  const info = async (ticker, side) => {
    const old = prevByKey.get('Kalshi:' + ticker);
    if (old?.rawTitle) return { title: old.rawTitle, team: old.rawTeam };
    try {
      const m = (await get('/markets/' + encodeURIComponent(ticker))).market || {};
      const sub = side === 'No' ? (m.no_sub_title || m.yes_sub_title) : m.yes_sub_title;
      return { title: m.title || ticker, team: sub || m.title || ticker };
    } catch { return { title: ticker, team: ticker }; }
  };

  const bets = [], positions = [];
  for (const mp of open) {
    const net = num(mp.position_fp ?? mp.position), contracts = Math.abs(net);
    if (!contracts) continue;
    const side = net > 0 ? 'Yes' : 'No', cost = Math.abs(num(mp.market_exposure_dollars)), price = cost / contracts;
    const placed = prevByKey.get('Kalshi:' + mp.ticker)?.date || nyDate(mp.last_updated_ts) || TODAY;
    if (placed < START) continue;
    const { title, team } = await info(mp.ticker, side);
    const old = prevByKey.get('Kalshi:' + mp.ticker);
    bets.push({ key: 'Kalshi:' + mp.ticker, book: 'Kalshi', date: old?.date || nyDate(mp.last_updated_ts) || TODAY, rawTitle: title, rawTeam: team, ...describe(title, team), side,
      contracts, price: +price.toFixed(4), odds: american(price), stakeUsd: +cost.toFixed(2), plUsd: null, result: '' });
  }
  for (const mp of closed) {
    if (num(mp.position_fp ?? mp.position)) continue;
    const s = settled.get(mp.ticker);
    const date = nyDate(s?.settled_time) || nyDate(mp.last_updated_ts);
    if (!date || date < START) continue;
    const yc = num(s?.yes_count_fp), nc = num(s?.no_count_fp), side = nc > yc ? 'No' : 'Yes';
    const held = num(s?.yes_total_cost_dollars) + num(s?.no_total_cost_dollars);
    // realized P/L covers sales before the buzzer as well as settlement; fees taken out
    const pl = num(mp.realized_pnl_dollars) - num(mp.fees_paid_dollars);
    const stake = held > 0 ? held : num(mp.total_traded_dollars) / 2;
    const contracts = yc + nc || null, price = contracts && held ? held / contracts : null;
    const { title, team } = await info(mp.ticker, side);
    bets.push({ key: 'Kalshi:' + mp.ticker, book: 'Kalshi', date, rawTitle: title, rawTeam: team, ...describe(title, team), side,
      contracts, price: price ? +price.toFixed(4) : null, odds: pl > 0.005 ? american(stake / (stake + pl)) : price ? american(price) : 0, // wins show the odds actually earned
      stakeUsd: +stake.toFixed(2), plUsd: +pl.toFixed(2), result: resultOf(pl), soldEarly: !s || !(yc + nc) });
  }
  let balance = null;
  if (SHOW_BALANCES) { const b = await get('/portfolio/balance'); balance = b.balance_dollars != null ? num(b.balance_dollars) : num(b.balance) / 100; }
  if (!bets.length && (closed.length || open.length)) console.log('Kalshi raw sample:', JSON.stringify(closed[0] || open[0]).slice(0, 500));
  return { bets, balance };
}

/* ---------- Polymarket US ---------- */
async function polymarket() {
  const KEY = process.env.PM_KEY_ID?.trim(), SECRET = process.env.PM_SECRET_KEY?.trim();
  if (!KEY || !SECRET) return null;
  const raw = Buffer.from(SECRET, 'base64');
  if (raw.length !== 32 && raw.length !== 64) throw new Error(`PM_SECRET_KEY decodes to ${raw.length} bytes; expected 32 or 64. Paste it exactly as Polymarket showed it.`);
  const key = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), raw.subarray(0, 32)]), format: 'der', type: 'pkcs8' });
  const get = (path, query = '') => {
    return call('https://api.polymarket.us' + path + (query ? '?' + query : ''), () => {
      const ts = String(Date.now()), sig = crypto.sign(null, Buffer.from(ts + 'GET' + path), key).toString('base64');
      return { 'X-PM-Access-Key': KEY, 'X-PM-Timestamp': ts, 'X-PM-Signature': sig, 'Content-Type': 'application/json' };
    });
  };
  const entries = []; let cursor = '', firstPage = null;
  for (let i = 0; i < 50; i++) {
    const page = await get('/v1/portfolio/positions', cursor ? 'cursor=' + encodeURIComponent(cursor) : '');
    firstPage ??= page;
    const box = page.positions ?? page.data ?? page.items ?? page;
    if (Array.isArray(box)) box.forEach(p => entries.push([p.marketSlug ?? p.slug ?? p.market ?? '', p]));
    else if (box && typeof box === 'object') Object.entries(box).forEach(([slug, p]) => { if (p && typeof p === 'object') entries.push([slug, p]); });
    cursor = page.nextCursor ?? page.next_cursor ?? '';
    if (!cursor || page.eof) break;
  }
  const bets = [];
  // Settled and sold bets come from the activity feed (positions only lists what's open).
  const acts = []; let cur = '';
  for (let i = 0; i < 100; i++) {
    const page = await get('/v1/portfolio/activities', 'limit=100' + (cur ? '&cursor=' + encodeURIComponent(cur) : ''));
    acts.push(...(page.activities || []));
    cur = page.nextCursor ?? page.next_cursor ?? ''; if (!cur || page.eof) break;
  }
  // Leg names: Polymarket legs don't always carry a player name, so read it from the leg's
  // market ID (e.g. astatc-nba-sa-bos-2026-12-11-ast-jaytat-gte6 = Jayson Tatum 6+ assists).
  const stat = { ast: 'ast', pts: 'pts', reb: 'reb', pra: 'pts+reb+ast', thr: '3s', '3pm': '3s', stl: 'stl', blk: 'blk',
    pyd: 'pass yds', ptd: 'pass TDs', recyd: 'rec yds', rushyd: 'rush yds', ryd: 'rush yds', rec: 'receptions', td: 'TD', sog: 'shots on goal', gls: 'goals' };
  const PLAYERS = { jaytat: 'Jayson Tatum', lukdon: 'Luka Dončić', walkes: 'Walker Kessler', trayou: 'Trae Young', patmah: 'Patrick Mahomes',
    tyrmax: 'Tyrese Maxey', vicwem: 'Victor Wembanyama', bropur: 'Brock Purdy', jaxnji: 'Jaxon Smith-Njigba', giaant: 'Giannis Antetokounmpo',
    kartow: 'Karl-Anthony Towns', jusjef: 'Justin Jefferson', stecur: 'Stephen Curry', ausrea: 'Austin Reaves', lebjam: 'LeBron James',
    shagil: 'Shai Gilgeous-Alexander', nikjok: 'Nikola Jokić', antedw: 'Anthony Edwards', jalbru: 'Jalen Brunson', donmit: 'Donovan Mitchell',
    devboo: 'Devin Booker', kevdur: 'Kevin Durant', joeemb: 'Joel Embiid', jaebro: 'Jaylen Brown', cadcun: 'Cade Cunningham', jamgib: 'Jahmyr Gibbs',
    joshal: 'Josh Allen', lamjac: 'Lamar Jackson', jaland: "Ja'Marr Chase", zayflo: 'Zay Flowers', ceelam: 'CeeDee Lamb', tyrhil: 'Tyreek Hill',
    sauba: 'Saquon Barkley', saqbar: 'Saquon Barkley', chrmcc: 'Christian McCaffrey', jacha: "Ja'Marr Chase", kircou: 'Kirk Cousins', chuhub: 'Chuba Hubbard', amosta: 'Amon-Ra St. Brown', jamcha: "Ja'Marr Chase" };
  const seenNames = new Map((prev.bets || []).flatMap(b => (b.legSlugs || []).map((sl, i) => [sl, b.legs?.[i]])).filter(x => x[1] && !/\(/.test(x[1])));
  const titleCase = w => w.split('-').map(x => x ? x[0].toUpperCase() + x.slice(1) : x).join(' ');
  const legText = l => {
    const not = l.outcome === 'No' ? 'Not ' : '';
    const direct = first(l, ['description', 'question', 'marketTitle', 'name']);
    if (direct) return not + direct;
    const slug = String(l.slug || '');
    const m = slug.match(/-([a-z0-9]+)-([a-z]+)-gte(\d+)(?:pt(\d))?$/);
    if (m) {
      const face = String(l.icon || '').match(/headshots\/([a-z0-9-]+?)-[0-9a-f]{8,}/)?.[1];
      const who = PLAYERS[m[2]] || (face && titleCase(face)) || seenNames.get(slug)?.replace(/ \d.*$/, '') || titleCase(m[2]);
      return `${not}${who} ${m[3]}${m[4] ? '.' + m[4] : ''}+ ${stat[m[1]] || m[1]}`;
    }
    const team = l.team?.safeName || l.team?.name || '';
    const q = slug.match(/-(q[1-4]|h[12])-[a-z]+$/);
    if (team && q) return `${not}${team} win ${q[1].toUpperCase()}`;
    if (team && /^aec-/.test(slug)) return `${not}${team} win`;
    return not + (team ? `${team} (${l.title})` : `${l.outcome || ''} ${l.title || slug}`.trim());
  };
  const meta = (slug, legsRaw, metaObj) => {
    const legs = (legsRaw || []).map(legText);
    if (!legs.length && /^crossd/.test(slug)) return { title: 'Parlay', team: 'Parlay', kind: 'Parlay', legs: [] };
    if (legs.length > 1) return { title: `${legs.length}-leg parlay`, team: legs.join(' & '), kind: 'Parlay', legs, legSlugs: legsRaw.map(l => l.slug || '') };
    const t = legs[0] || first(metaObj, ['title']) || slug.replace(/-/g, ' ');
    return { title: (legsRaw?.[0]?.title) || t, team: t, kind: /\d\+ /.test(t) ? 'Player prop' : kindOf(t), legs: [t] };
  };
  const resolved = new Set();
  for (const a of acts) {
    if (a.type !== 'ACTIVITY_TYPE_POSITION_RESOLUTION') continue;
    const r = a.positionResolution || {}, b = r.beforePosition || {}, af = r.afterPosition || {}, slug = r.marketSlug || b.marketMetadata?.slug;
    const date = nyDate(r.updateTime || af.updateTime); if (!slug || !date || date < START) continue;
    resolved.add(slug);
    const fees = num(b.fees), stake = num(b.cost) || num(b.baseCost) + fees, pl = num(af.realized) - fees;
    const contracts = num(b.netPositionDecimal ?? b.netPosition), price = num(b.avgPx) || (contracts ? stake / contracts : 0);
    bets.push({ key: 'Polymarket:' + slug, book: 'Polymarket', date, side: /^crossd/.test(slug) || !/SHORT/.test(r.side) ? 'Yes' : 'No', ...meta(slug, r.comboLegDetails || b.comboLegDetails, b.marketMetadata),
      contracts, price: +price.toFixed(4), odds: pl > 0.005 ? american(stake / (stake + pl)) : american(price), stakeUsd: +stake.toFixed(2), plUsd: +pl.toFixed(2), result: resultOf(pl) });
  }
  // Positions sold before the market resolved: add up our own fills per market.
  const sold = new Map();
  for (const a of acts) {
    if (a.type !== 'ACTIVITY_TYPE_TRADE') continue;
    const t = a.trade || {};
    const mine = [t.aggressorExecution, t.passiveExecution].find(e => e?.order?.manualOrderIndicator === 'MANUAL_ORDER_INDICATOR_MANUAL') || t.aggressorExecution;
    const o = mine?.order; if (!o?.marketSlug || resolved.has(o.marketSlug)) continue;
    const g = sold.get(o.marketSlug) || { cost: 0, back: 0, bought: 0, sold: 0, last: null, legs: t.comboLegDetails || mine.comboLegDetails, side: o.outcomeSide };
    const qty = num(mine.lastShares), px = num(mine.lastPx), fee = num(mine.commissionNotionalCollected);
    if (/BUY/.test(o.side)) { g.cost += qty * px + fee; g.bought += qty; } else { g.back += qty * px - fee; g.sold += qty; }
    const ts = mine.transactTime || o.lastTransactTime; if (!g.last || ts > g.last) g.last = ts;
    sold.set(o.marketSlug, g);
  }
  for (const [slug, g] of sold) {
    const date = nyDate(g.last); if (!date || date < START || g.bought < 0.01 || Math.abs(g.bought - g.sold) > 0.01) continue;
    if (bets.some(x => x.key === 'Polymarket:' + slug)) continue;
    const pl = g.back - g.cost, price = g.cost / g.bought;
    bets.push({ key: 'Polymarket:' + slug, book: 'Polymarket', date, side: /^crossd/.test(slug) || !/NO/.test(g.side || '') ? 'Yes' : 'No', ...meta(slug, g.legs, null),
      contracts: +g.bought.toFixed(2), price: +price.toFixed(4), odds: pl > 0.005 ? american(g.cost / (g.cost + pl)) : american(price), stakeUsd: +g.cost.toFixed(2), plUsd: +pl.toFixed(2), result: resultOf(pl), soldEarly: true });
  }

  for (const [slug, p] of entries) {
    const meta = p.marketMetadata ?? p.market_metadata ?? {};
    const title = first(meta, ['title', 'question']) ?? first(p, ['marketTitle', 'title', 'question']) ?? String(slug).replace(/-/g, ' ');
    const team = first(meta, ['outcome', 'subtitle', 'teamName']) ?? first(p, ['outcome']) ?? title;
    const net = num(first(p, ['netPosition', 'net_position', 'net', 'quantity', 'size']));
    const cost = Math.abs(num(first(p, ['cost', 'costBasis', 'cost_basis', 'totalCost'])));
    const bought = Math.abs(num(first(p, ['totalBought', 'total_bought', 'boughtCost'])));
    const realized = num(first(p, ['realized', 'realizedPnl', 'realized_pnl']));
    const expired = !!first(p, ['expired', 'settled', 'resolved']);
    const k = 'Polymarket:' + slug, old = prevByKey.get(k);
    const stamp = nyDate(first(p, ['updateTime', 'updatedAt', 'lastUpdated', 'settledAt', 'expirationTime']));
    const contracts = Math.abs(net), side = net < 0 ? 'No' : (old?.side || 'Yes');
    if (contracts > 0 && !expired) {
      const price = cost / contracts;
      bets.push({ key: k, book: 'Polymarket', date: old?.date || stamp || TODAY, title, team, side, kind: kindOf(title + ' ' + team),
        contracts, price: +price.toFixed(4), odds: american(price), stakeUsd: +cost.toFixed(2), plUsd: null, result: '' });
    } else if (expired || Math.abs(realized) > 0.005) {
      if (bets.some(x => x.key === k)) continue;
      const date = (old?.result ? old.date : null) || stamp || TODAY;
      if (date < START) continue;
      const stake = cost || bought || old?.stakeUsd || Math.abs(realized);
      const price = old?.price || null;
      bets.push({ key: k, book: 'Polymarket', date, title, team, side, kind: kindOf(title + ' ' + team),
        contracts: old?.contracts || null, price, odds: price ? american(price) : (old?.odds || 0),
        stakeUsd: +stake.toFixed(2), plUsd: +realized.toFixed(2), result: resultOf(realized) });
    }
  }
  let balance = null;
  if (SHOW_BALANCES) {
    const b = await get('/v1/account/balances');
    const list = b.balances ?? b.data ?? (Array.isArray(b) ? b : [b]);
    const usd = list.find(x => /usd/i.test(x.currency ?? 'USD')) ?? list[0];
    balance = num(first(usd, ['currentBalance', 'current_balance', 'balance']));
  }
  return { bets, balance };
}

/* ---------- merge + write ---------- */
const fresh = new Map(), balances = {};
let ran = 0, failed = 0, hardFail = false;
const lastOk = { ...(prev.synced || {}) }, NOW = Date.now(), GRACE = 6 * 3600e3;
for (const [book, fn] of [['Kalshi', kalshi], ['Polymarket', polymarket]]) {
  try {
    const r = await fn();
    if (!r) { console.log(`${book}: no secrets set, skipped.`); continue; }
    ran++; r.bets.forEach(b => fresh.set(b.key, b)); if (r.balance != null) balances[book] = r.balance; lastOk[book] = new Date(NOW).toISOString();
    console.log(`${book}: ${r.bets.filter(b => b.result).length} settled, ${r.bets.filter(b => !b.result).length} open.`);
  } catch (e) {
    ran++; failed++;
    const since = lastOk[book] ? NOW - Date.parse(lastOk[book]) : Infinity;
    if (e.transient && since < GRACE) console.log(`${book} is having a hiccup (${e.message.slice(0, 120)}). Keeping its last data; will try again next run.`);
    else { hardFail = true; console.error(`${book} failed: ${e.message}`); }
    (prev.bets || []).filter(b => b.book === book).forEach(b => fresh.set(b.key, b)); // keep last known
  }
}
if (!ran) { console.log('No secrets set yet. Add them in Settings → Secrets and variables → Actions.'); process.exit(0); }
// settled bets never disappear, even if a book stops listing them
for (const b of prev.bets || []) if (b.result && !fresh.has(b.key)) fresh.set(b.key, b);

// Personal bets listed under "exclude" in data/adjustments.json never reach the site.
let EXCLUDE = new Set();
try { EXCLUDE = new Set(JSON.parse(fs.readFileSync('data/adjustments.json', 'utf8')).exclude || []); } catch {}
for (const k of EXCLUDE) fresh.delete(k);
let maxId = Math.max(0, ...(prev.bets || []).filter(b => !EXCLUDE.has(b.key)).map(b => b.id || 0));
const all = [...fresh.values()].sort((a, b) => (a.result ? 0 : 1) - (b.result ? 0 : 1) || a.date.localeCompare(b.date) || a.key.localeCompare(b.key));
for (const b of all) b.id = prevByKey.get(b.key)?.id || ++maxId;
all.sort((a, b) => a.id - b.id);

const strip = x => JSON.stringify({ bets: x.bets, balances: x.balances });
const next = { bets: all, balances, synced: lastOk };
// rewrite when bets change, or every few hours so the "last good sync" times stay current
const stale = Object.values(prev.synced || {}).some(t => NOW - Date.parse(t) > 3 * 3600e3) || !prev.synced;
if (strip(prev) !== strip(next) || stale) {
  fs.mkdirSync('data', { recursive: true });
  fs.writeFileSync(OUT, JSON.stringify({ updated: new Date().toISOString(), start: START, ...next }, null, 1) + '\n');
  console.log(`Wrote ${all.length} bets to ${OUT}.`);
} else console.log('No change.');
if (hardFail) process.exit(1);
