---
name: monoprix-cli
description: Do the grocery shopping on courses.monoprix.fr (Monoprix online delivery) from the terminal with the `monoprix` command — search products (several terms in one call, the account's favourites ranked first), product details (price, unit price, promotions, ingredients, allergens), the account's favourites and "produits habituels", the active cart, and filling it - add, set quantities, remove, clear (dry run unless --yes). Borrows the signed-in browser's session (Chrome, Arc, Brave, Edge, Dia). Never books a slot, checks out or pays. Use when the user wants to do their Monoprix shopping, fill the Monoprix cart from a shopping list, find a product or its price at Monoprix, or see what is in the cart. Triggers - "monoprix", "fais les courses", "remplis le panier monoprix", "ajoute du lait au panier", "liste de courses", "mon panier monoprix", "courses.monoprix.fr", "mes produits habituels".
---

# monoprix-cli

Shopping on courses.monoprix.fr through the JSON API its website uses (an Ocado
platform). Reads the catalogue and the account, writes the cart. Checkout and
payment stay in the browser.

## How to invoke

`monoprix` is on `$PATH` via `uv run claudine/scripts/link_clis.py`, which links
`bin/monoprix` into `~/.local/bin`. If it is missing, run
`<skill-dir>/bin/monoprix` directly: it is a PEP 723 script and `uv` resolves
its pinned dependencies.

## Authentication

Every command reuses the cookies of a Chromium browser (Chrome, Arc, Brave,
Edge, Dia) signed in at https://courses.monoprix.fr, decrypted with the
browser's "Safe Storage" key from the macOS keychain. Nothing is stored; the
jar is re-read on every run.

- Start with `monoprix whoami --json`: it names the account and the browser
  profile the session came from.
- `signed out or expired` → ask the user to sign in at courses.monoprix.fr in
  their browser, then retry once. Do not loop.
- `anti-bot shield wants a fresh token` → the AWS WAF token the browser keeps
  refreshing has gone stale; ask the user to open (or reload) courses.monoprix.fr
  in the browser, then retry.
- `MONOPRIX_COOKIE` (a full Cookie header with `global_sid` and
  `aws-waf-token`) overrides the browser lookup.

## Output conventions

- Default: one line per record, tab-separated:
  `price  unit-price  name  flags  promotions  ref  id`. The `ref` (`MPX_…`) is
  what `add`, `set`, `remove` and `product` take.
- `--json`: normalized records on stdout, nothing else; amounts are decimal
  strings in euros (`"6.49"`). `--raw` prints the API's answer untouched.
- `--pretty`: rich tables for a human; never for agents.
- Logs (dry run notice, "cart updated") go to stderr.

## Commands

```bash
# Read
monoprix whoami --json
monoprix search 'lait demi écrémé'                 # 10 results, favourites first
monoprix search oeufs beurre 'pain de mie' --limit 5   # several terms, one call
monoprix search café --limit 20 --json
monoprix product MPX_875909 [MPX_… …]              # details, ingredients, allergens
monoprix favorites --limit 50 [--match lait]
monoprix regulars --limit 30                       # "mes produits habituels" (300 max)
monoprix cart [--json|--pretty]

# Write (cart only; dry run without --yes)
monoprix add MPX_875909:2 MPX_2008202 --yes        # adds to the existing quantity
monoprix set MPX_875909:3 MPX_2008202:0 --yes      # new totals; 0 removes
monoprix remove MPX_875909 --yes
monoprix clear --yes
```

`add`, `set`, `remove` also take a product id (UUID), a bare ref number, or a
product URL (`https://courses.monoprix.fr/products/…/MPX_875909`).

## Recipes

- **Fill the cart from a shopping list:** `monoprix search item1 item2 … --limit 5`
  in one call, pick per line (prefer the user's favourites: they come first
  and are what the user usually buys; mind pack size and unit price), then one
  `monoprix add REF:QTY REF:QTY …` dry run, show it, and re-run with `--yes`.
- **Re-buy the usual:** `monoprix regulars --limit 40`, then `add`.
- **What is in the cart and is it enough:** `monoprix cart` — the last line
  shows the total, the €60 minimum and what blocks checkout
  (`NOT_REACHED_THRESHOLD`, `MISSING_SLOT`, …).
- **Then:** tell the user to pick a delivery slot and pay on
  https://courses.monoprix.fr; the CLI does neither.

## Gotchas

- The cart API's `quantity` is a **delta**: `add` sends +n; `set` and `remove`
  read the cart first and send the difference. Two concurrent edits (browser +
  CLI) can therefore race.
- A dead session still gets 200s with an empty anonymous cart; the CLI checks
  `isLoggedIn` on the home page before touching the cart, so trust its error.
- The catalogue sits behind an AWS WAF that fingerprints TLS; plain `requests`
  gets 403, hence curl_cffi impersonating Chrome. The WAF token rotates in the
  browser; a stale one gets a 202 challenge.
- Writes and the product decoration call (`PUT /v6/products`) need the CSRF
  token of the home page (~800 KB, ~0.5 s), fetched once per run.
- Search queries are cut at 50 characters (the website does the same).
- `regulars` returns at most 300 products in one page (measured 2026-11-26).
- `--match` on `favorites` and `regulars` filters client-side on the name.
- Unavailable products are refused by `add`/`set` with their name; search again
  for a substitute.
