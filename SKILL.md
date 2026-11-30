---
name: monoprix-cli
description: Do the grocery shopping on courses.monoprix.fr (Monoprix online delivery) from the terminal with the `monoprix` command — the account's usual products (usual quantity, frequency, last purchase, due date), order history, current promotions by category with what each offer really costs (till price and M+ cashback, per unit), price comparison of a usual product against promoted competitors ("you usually buy 2 Monoprix pain de mie, Harrys is on offer and cheaper per kg"), product search and details, and the cart - add, set, remove, clear (dry run unless --yes). Borrows the signed-in browser's session (Chrome, Arc, Brave, Edge, Dia). Never books a slot, checks out or pays. Use when the user wants to do their Monoprix shopping, fill the Monoprix cart from a shopping list, find a product or its price at Monoprix, or see what is in the cart. Triggers - "monoprix", "fais les courses", "promos monoprix", "qu'est-ce qui est en promo", "fais mon panier habituel", "moins cher en promo", "remplis le panier monoprix", "ajoute du lait au panier", "liste de courses", "mon panier monoprix", "courses.monoprix.fr", "mes produits habituels".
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
# Read — habits
monoprix usual                                     # usual qty, frequency, last bought, due date, offer
monoprix usual --due --horizon 3                   # what to re-buy now (or within 3 days)
monoprix usual --due --refs                        # "MPX_…:QTY …" for `monoprix add`
monoprix orders                                    # past orders, newest first
monoprix order <order-id> [--refs]                 # its lines; --refs to re-order
monoprix history                                   # every product ordered: orders, total, avg qty

# Read — promotions and prices
monoprix deals                                     # usual products: own offer + cheaper promoted rivals
monoprix deals --due --horizon 3                   # same, only what is due
monoprix deals MPX_875909 MPX_2008202              # any products
monoprix compare MPX_875909 [--qty 2] [--query 'lait demi écrémé']
monoprix promotions --categories                   # departments with promotion counts
monoprix promotions --category 'Pain et Viennoiserie' --categories
monoprix promotions --category 'Pain et Viennoiserie' --category 'Pain de mie'
monoprix promotions --favorites                    # offers on this account's favourites
monoprix promotions --category 'Epicerie Sucrée' --kind lot --best --limit 20
monoprix promotions --best --min-saving 40         # every offer, from the cache
monoprix promotions --kind lot --match chocolat --best
monoprix promotions --refresh                      # re-pull instead of the cache

# Read — catalogue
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

- **Before composing any basket, read `~/.config/monoprix-cli/preferences.md`**
  when it exists: the household's brand rules, products never to buy, fixed
  items and quantities. They override the defaults below. When the user
  corrects a preference or a quantity, update that file.
- **Do the weekly basket:** `monoprix deals --due --horizon 3` and
  `monoprix usual --due --horizon 3`. For each due product, tell the user
  what to buy, e.g. "you usually take 2 Monoprix pain de mie (3.60 €/kg);
  Harrys is at -50% on the 2nd, 2 for 3.00 € = 3.00 €/kg, 0.60 € less". Mention
  when the usual product's own offer needs a second pack. Build one `add` with
  the chosen refs and quantities, dry run, show, then `--yes`. Then
  `monoprix promotions --favorites` for offers on other favourites.
- **Explore the good deals:** just run `monoprix promotions` with any filters
  (`--kind`, `--match`, `--min-saving`, `--best`, `--all`), as many times as
  needed: the first run pulls every offer (~1 min), the next ones read the
  cache. Prefer filtering the whole list over `--category` for cross-department
  questions: each category is its own pull.
- **What is on offer in a department:** `monoprix promotions --categories`, then
  `--category <name>` (repeat to go deeper), `--best` to rank by saving.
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

## Reading the prices

- `net` = what you pay at the till minus the M+ cashback ("cagnotté"), which
  lands in the Monoprix wallet for a later order. `cost` is the till price
  alone and `cashback` the wallet part: say which one you quote.
- A product with several offers gets **one**: they do not stack at the till
  (checked on a cart, 2026-11-30), and the site sometimes lists one offer
  twice. `deal.offer` names the offer kept: the cheapest at that quantity
  (`promotions` and `--best`: the best once triggered).
- `unit_net` is the net price per kg, litre or item (`unit`); compare products
  on it, never on pack price.
- `deal_qty` is the quantity that triggers the offer once (2 for "-50% sur le
  2ème", 3 for "2 +1 offert"); `with_promo` prices that quantity when it is
  more than what you need. Buying more only pays off for what keeps.
- "Cliquez ici pour composer votre lot" offers let several products of the same
  offer (`promotions[].id`) count together; `deal` prices one product alone.
- Every order also gets the account's order-level discounts (e.g. 10% M+),
  which change no comparison and are not included.
- `deals` and `compare` keep competitors with the same unit sharing two name
  words with the usual product (one-word searches as fallback). The match is
  lexical: check that a "cheaper" product really is a substitute (size,
  organic, flavour) before proposing it.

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
- **The WAF answers a burst of catalogue calls with a captcha for the whole IP**
  (405; measured 2026-11-26: ~70 calls in 4 minutes → blocked ~6 minutes). Only
  the catalogue (search, products, promotions, regulars) is behind it; cart and
  orders are not. The CLI spaces catalogue calls 2.5 s apart
  (`MONOPRIX_MIN_INTERVAL`), so `deals` on ~30 usual products takes ~1.5–2 min:
  run it once per basket, prefer `deals --due` or `deals REF …`, and reuse its
  `--json` instead of re-running. On a 405, wait ~6 minutes (or have the user
  solve the captcha in their browser), then retry once.
- `add`/`set`/`remove` with a ref cost one catalogue call per ref the CLI has
  never seen; every ref seen by any command is cached in
  `~/.cache/monoprix-cli/refs.json` (ref → id never changes; `--no-cache` to
  skip). So `search` first, then one `add` with all lines: it costs one
  catalogue call. Product ids (UUIDs) never cost a lookup.
- `promotions` always pulls a category whole, in pages of 200 (measured
  2026-11-27: 4982 offers, 25 requests, 63 s, no block), and caches it with the
  category tree in `~/.cache/monoprix-cli/promotions/` for 6 h
  (`MONOPRIX_PROMO_TTL_HOURS`). stderr says `from cache (N min old)`; quote
  that age when it matters, `--refresh` to re-pull, global `--no-cache` to
  bypass. Each category (and `--favorites`) is cached apart.
- **Anti-gaspi offers** (« Promo anti-gaspi: -30% de remise immédiate », a
  `FLASH-SALE-…` promotion on stock near its use-by date) appear on **no**
  promotions page, category or filter (checked 2026-11-30, site and API):
  `promotions` cannot list them. They show wherever the product does
  (`search`, `product`, `usual`, `deals`, `cart`) with
  `promotions[].anti_gaspi: true` and the cut price in `promo_price`. Mention
  the short shelf life (`product --raw`: `guaranteedProductLife`) when you
  propose one.
- « Offre du moment » gives no amount: such products show 0% and sink in
  `--best` (10 of 4982 measured).
- Search queries are cut at 50 characters (the website does the same).
- `regulars` returns at most 300 products in one page and decorates only 10;
  the CLI decorates the rest (measured 2026-11-26). Only the ~30 flagged with a
  frequency are "usual"; the others are favourites and past purchases.
- The order history (REST and GraphQL alike) keeps three years.
- `--match` on `favorites` and `regulars` filters client-side on the name.
- Unavailable products are refused by `add`/`set` with their name; search again
  for a substitute.
