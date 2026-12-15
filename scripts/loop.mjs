// Keeps the site fresh without relying on GitHub's unreliable schedule.
// Each Actions run works one "shift": it syncs every 15 minutes for about 5.5 hours, saving
// changes as it goes, then queues the next shift itself. GitHub's schedule only has to start
// the chain once; manual "Run workflow" also starts one. Needs `actions: write` in the workflow.
import { spawnSync, execSync } from 'node:child_process';

const BUDGET = Number(process.env.LOOP_MINUTES || 335) * 60e3;
const EVERY = Number(process.env.LOOP_EVERY_MINUTES || 15) * 60e3;
const start = Date.now();
const sh = c => { try { return execSync(c, { stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim(); } catch (e) { const m = (e.stderr || '').toString().trim(); if (m) console.log('git:', m.slice(0, 300)); return null; } };

sh('git config user.name "pool-bot"');
sh('git config user.email "41898282+github-actions[bot]@users.noreply.github.com"');

let rounds = 0, lastOk = true;
while (true) {
  const t0 = Date.now(); rounds++;
  console.log(`\n--- Sync ${rounds} at ${new Date().toLocaleTimeString('en-US', { timeZone: 'America/New_York' })} ET ---`);
  const r = spawnSync(process.execPath, ['scripts/sync.mjs'], { stdio: 'inherit', env: { ...process.env, LOOP_CHILD: '1' } });
  lastOk = r.status === 0;
  sh('git add data/');
  if (sh('git diff --cached --quiet && echo same') !== 'same') {
    sh('git commit -q -m "Sync bets"');
    sh('git pull -q --rebase origin main');
    console.log(sh('git push -q origin HEAD:main && echo pushed') ? 'Saved to the site.' : 'Push failed; will retry next round.');
  } else sh('git pull -q --rebase origin main'); // pick up any site or script changes
  const wait = EVERY - (Date.now() - t0);
  if (Date.now() - start + wait >= BUDGET) break;
  await new Promise(res => setTimeout(res, Math.max(0, wait)));
}

// Hand off to the next shift.
if (process.env.GITHUB_REPOSITORY && !process.env.NO_HANDOFF) {
  const hdr = sh('git config --get http.https://github.com/.extraheader') || '';
  const token = Buffer.from(hdr.split(' ').pop() || '', 'base64').toString().split(':').pop();
  try {
    const res = await fetch(`https://api.github.com/repos/${process.env.GITHUB_REPOSITORY}/actions/workflows/sync.yml/dispatches`, {
      method: 'POST', body: JSON.stringify({ ref: 'main' }),
      headers: { Authorization: 'Bearer ' + token, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'robeson-capital-sync', 'Content-Type': 'application/json' }
    });
    console.log(res.status === 204 ? 'Next shift queued.' : `Couldn't queue the next shift (${res.status}). Add "actions: write" under permissions in sync.yml.`);
  } catch (e) { console.log('Handoff failed:', e.message); }
}
process.exit(lastOk ? 0 : 1);
