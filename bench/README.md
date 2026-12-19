# Bench

Checks that rule changes don't break ExtAudit. It runs the engine from `index.html` in Node, the same code the browser runs. It needs Node 20 or newer, with nothing to install.

## Fixtures

```bash
node bench/test.mjs
```

These are made-up extensions with known answers: keyloggers, cookie thieves, wallet drainers and hidden addresses that must stay caught, plus ordinary extensions that must not be flagged. Run it before every commit. It exits with an error if anything fails. Pairs of versions check the version comparison: an update after a sale must be flagged, and a clean-up or an unchanged release must not.

- `--verbose` prints each fixture's score breakdown.
- A word after the command runs only matching fixtures, for example `node bench/test.mjs mal-`.

To add a case, add an entry to `fixtures.mjs`. Use invented names and domains only.

## Real extensions

```bash
node --max-old-space-size=6144 bench/real.mjs
```

This downloads the 60 most-used Firefox privacy and security add-ons, checks each file against the store's hash, audits them and prints:

- how many land in each risk level,
- what changed since the saved baseline,
- the highest scores and what drives them,
- the unexplained findings that add up most across the set. This is where false positives cluster.

Options:

- `--save-baseline` makes this run the one to compare against.
- `--category shopping` and `--count 30` pick another category or size.
- `--only "vpn|pass"` limits the run to matching slugs.
- `--detail <slug>` gives the full breakdown for one add-on.
- `--html <file>` audits with another copy of the page.
- `--refresh` fetches a new list from the store.
- `--offline` uses only what is cached.

Downloads, results and baselines stay in `bench/.cache`, which git ignores. Keep extension names out of commits, comments and fixtures, because this repo is public.

The first run also saves JSZip to `bench/.cache`, checked against the same integrity hash `index.html` uses.
