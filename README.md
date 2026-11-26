# monoprix-cli

**Visibility: public.**

Do your [Monoprix](https://courses.monoprix.fr) online grocery shopping from the
terminal: search products, read product details, your favourites and usual
products, and fill the cart. Checkout, delivery slot and payment stay on the
website.

courses.monoprix.fr has no public API. This tool uses the JSON API behind the
website (an Ocado platform) with the session of your signed-in browser and
never stores it.

## Install

Requires macOS, Python 3.11+, `uv`, and a Chromium browser (Chrome, Arc, Brave,
Edge or Dia) signed in to https://courses.monoprix.fr.

```console
uv run claudine/scripts/link_clis.py   # links bin/monoprix into ~/.local/bin
monoprix whoami
```

`bin/monoprix` is a symlink to `monoprix_cli.py`, a PEP 723 script with pinned
dependencies.

## Usage

```console
monoprix search 'lait demi écrémé' oeufs --limit 5
monoprix add MPX_875909:2 --yes
monoprix cart
```

Cart changes are a dry run unless `--yes` is given. See `SKILL.md` for every
command, recipe and known trap.

## Tests

```console
uv run --script tests/test_monoprix_cli.py
```

The tests are offline and use synthetic data.

## Privacy Policy

See https://clementwalter.github.io/claude-extensions/privacy/. The tool talks
only to courses.monoprix.fr, reads the site's cookies from your browser, and
writes nothing to disk.
