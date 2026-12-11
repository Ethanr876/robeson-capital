# Robeson Capital

A betting-pool dashboard that builds itself from Kalshi and Polymarket. Nothing is logged by hand.

- `index.html` is the whole site. The CONFIG block near the bottom holds the name, unit size, start date and email.
- `scripts/sync.mjs` runs every 15 minutes (`.github/workflows/sync.yml`). It pulls every settled and open position since the start date from Kalshi and Polymarket US and writes `data/bets.json`.
- `data/investors.csv` — one row per investor: `name,committed,paid,joined` (joined is a date like 2026-11-01). Names never show on the site.
- `data/ledger.csv` — money moved in or out later: `date,who,amount,note` (negative amount = withdrawal).

Secrets needed (Settings → Secrets and variables → Actions): `KALSHI_KEY_ID`, `KALSHI_PRIVATE_KEY`, `PM_KEY_ID`, `PM_SECRET_KEY`.
