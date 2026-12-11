# Robeson Capital

- `index.html` is the whole site. Edit the CONFIG block near the bottom (name, unit, start date, email, sheet links).
- `sheet-templates/` has the four tabs for the Google Sheet.
- `scripts/sync.mjs` + `.github/workflows/sync.yml` pull open Polymarket US and Kalshi positions every 15 minutes into `data/positions.json`.
