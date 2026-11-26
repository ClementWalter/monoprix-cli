#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "click==8.3.3",
#     "curl_cffi==0.13.0",
#     "pycryptodome==3.23.0",
#     "rich==14.2.0",
# ]
#
# [tool.uv]
# exclude-newer = "2026-10-27T00:00:00Z"
# ///
"""monoprix-cli — shop on courses.monoprix.fr from the terminal: search, favourites, cart.

courses.monoprix.fr runs on Ocado's e-commerce platform and has no public API.
This CLI talks to the JSON API the website itself calls (`/api/...`), as the
signed-in customer:

- the session is the cookie jar of a signed-in Chromium browser (Chrome, Arc,
  Brave, Edge, Dia), decrypted with the macOS keychain key: `global_sid` is the
  login, `aws-waf-token` the anti-bot pass the browser keeps refreshing;
- the AWS WAF in front of the catalogue fingerprints TLS, so requests go
  through curl_cffi impersonating Chrome;
- writes (cart changes) also need the CSRF token embedded in the home page.

It fills the cart; it never books a slot, checks out or pays.
"""

from __future__ import annotations

import hashlib
import json as jsonlib
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import click
from curl_cffi import requests

log = logging.getLogger("monoprix")

BASE = "https://courses.monoprix.fr"
HOST = "courses.monoprix.fr"
TIMEOUT = 30
MAX_RETRIES = 3
MAX_PAGES = 40
# The website asks 50 products per page; the API accepts the same.
PAGE_SIZE = 50
SESSION_COOKIE = "global_sid"
PRODUCT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
RETAILER_ID = re.compile(r"^(?:MPX_)?(\d+)$", re.I)
PRODUCT_URL = re.compile(r"/products/(?:[^/?#]+/)?(MPX_\d+)", re.I)

# (label, browser root under $HOME, keychain service holding the cookie key)
BROWSERS = [
    ("chrome", "Library/Application Support/Google/Chrome", "Chrome Safe Storage"),
    ("arc", "Library/Application Support/Arc/User Data", "Arc Safe Storage"),
    ("brave", "Library/Application Support/BraveSoftware/Brave-Browser", "Brave Safe Storage"),
    ("edge", "Library/Application Support/Microsoft Edge", "Microsoft Edge Safe Storage"),
    ("dia", "Library/Application Support/Dia/User Data", "Dia Safe Storage"),
]

LOGIN_HINT = (f"Sign in at {BASE} in Chrome (or Arc, Brave, Edge, Dia), then retry. "
              "If macOS asks to let `security` use the browser's \"Safe Storage\" key, click Always Allow.")


def env_value(name: str) -> str:
    """An env var, treating an unfilled extension setting (`${user_config.x}`) as unset."""
    value = os.environ.get(name, "").strip()
    return "" if value.startswith("${") else value


# --------------------------------------------------------------------------- #
# Browser session (Chromium cookie store, macOS keychain)
# --------------------------------------------------------------------------- #
def keychain_key(service: str) -> bytes | None:
    """AES key Chromium derives on macOS: PBKDF2-SHA1(keychain secret, 'saltysalt', 1003)."""
    try:
        proc = subprocess.run(["security", "find-generic-password", "-w", "-s", service],
                              capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return hashlib.pbkdf2_hmac("sha1", proc.stdout.strip().encode(), b"saltysalt", 1003, 16)


def decrypt_cookie(encrypted: bytes, key: bytes, domain_hashed: bool) -> str | None:
    """Decrypt a Chromium `v10` AES-128-CBC cookie; DB version >= 24 prefixes sha256(host)."""
    from Crypto.Cipher import AES

    if encrypted[:3] not in (b"v10", b"v11") or len(encrypted) < 19:
        return None
    try:
        plain = AES.new(key, AES.MODE_CBC, iv=b" " * 16).decrypt(encrypted[3:])
        plain = plain[: -plain[-1]]
        return (plain[32:] if domain_hashed else plain).decode()
    except (ValueError, IndexError, UnicodeDecodeError):
        return None


def read_jar(store: Path) -> tuple[list[tuple[str, bytes, str]], int, bool]:
    """(rows of (name, encrypted, plain), session last access, domain_hashed) for the site.

    Reads a copy: the live database is locked while the browser runs.
    """
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / "Cookies"
        try:
            shutil.copy2(store, tmp)
            con = sqlite3.connect(f"file:{tmp}?immutable=1", uri=True)
            rows = con.execute("SELECT name, encrypted_value, value, last_access_utc FROM cookies "
                               "WHERE host_key IN (?, ?, ?)", (HOST, "." + HOST, ".monoprix.fr")).fetchall()
            meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
            con.close()
        except (OSError, sqlite3.Error):
            return [], 0, False
    last = max((r[3] for r in rows if r[0] == SESSION_COOKIE), default=0)
    return [(n, bytes(e), v) for n, e, v, _ in rows], last, int(meta.get("version", 0) or 0) >= 24


def browser_sessions(home: Path | None = None):
    """Yield (source, cookie dict) per browser profile holding a session, most recent first."""
    home = home or Path.home()
    found = []
    for label, root, service in BROWSERS:
        base = home / root
        if not base.is_dir():
            continue
        for store in sorted(base.glob("*/Cookies")):
            rows, last, hashed = read_jar(store)
            if last:
                found.append((last, f"{label}:{store.parent.name}", rows, service, hashed))
    keys: dict[str, bytes | None] = {}
    for _, source, rows, service, hashed in sorted(found, key=lambda f: -f[0]):
        # Only stores holding the session reach this point, so a browser that
        # never visited the site never triggers a keychain prompt.
        if service not in keys:
            keys[service] = keychain_key(service)
        if not keys[service]:
            log.warning("%s: no access to the %r keychain item", source, service)
            continue
        jar = {}
        for name, enc, plain in rows:
            value = plain or decrypt_cookie(enc, keys[service], hashed)
            if value:
                jar[name] = value
        if SESSION_COOKIE in jar:
            yield source, jar


def parse_cookie_header(header: str) -> dict[str, str]:
    return dict(part.strip().split("=", 1) for part in header.split(";") if "=" in part)


# --------------------------------------------------------------------------- #
# HTTP client
# --------------------------------------------------------------------------- #
class Monoprix:
    """Client over the website's JSON API with the browser's cookies."""

    def __init__(self, session: requests.Session | None = None):
        self.s = session or requests.Session(impersonate="chrome")
        self.s.headers.update({"Accept": "application/json", "Accept-Language": "fr-FR,fr;q=0.9",
                               "ecom-request-source": "web"})
        self.source = ""
        self._loaded = False
        self._state: dict | None = None

    def load_cookies(self) -> None:
        """$MONOPRIX_COOKIE (a Cookie header), else the freshest browser session's jar.

        Read on every run: the browser rotates `aws-waf-token` and a stale one
        is challenged by the WAF.
        """
        if self._loaded:
            return
        env = env_value("MONOPRIX_COOKIE")
        if env:
            self.source, jar = "env", parse_cookie_header(env)
        else:
            found = next(browser_sessions(), None)
            if not found:
                raise click.ClickException(f"No courses.monoprix.fr session in any local browser. {LOGIN_HINT}")
            self.source, jar = found
        for k, v in jar.items():
            self.s.cookies.set(k, v, domain=HOST)
        self._loaded = True

    def _send(self, method: str, url: str, **kw):
        """One request with bounded retries on 429/5xx, honoring Retry-After."""
        self.load_cookies()
        for attempt in range(MAX_RETRIES + 1):
            r = self.s.request(method, url, timeout=TIMEOUT, allow_redirects=False, **kw)
            if (r.status_code != 429 and r.status_code < 500) or attempt == MAX_RETRIES:
                break
            wait = r.headers.get("Retry-After", "")
            delay = float(wait) if wait.isdigit() else 2 ** attempt
            log.warning("%s %s → %s, retrying in %.0fs", method, url, r.status_code, delay)
            time.sleep(delay)
        if r.headers.get("x-amzn-waf-action") in ("challenge", "captcha"):
            # The WAF answers 202 (challenge) or 405 (captcha) with an HTML page.
            raise click.ClickException(
                f"{r.status_code} — the anti-bot shield wants a fresh token. Open {BASE} in the browser "
                f"({self.source}), let the page load, then retry.")
        return r

    def session_state(self) -> dict:
        """`session` of the home page's __INITIAL_STATE__: isLoggedIn, csrf token, customer ids.

        The API answers 200 with an anonymous cart for a dead session, so this
        is the only reliable proof of being signed in.
        """
        if self._state is None:
            r = self._send("GET", BASE + "/", headers={"Accept": "text/html"})
            m = re.search(r"window\.__INITIAL_STATE__\s*=\s*(\{.*?\})\s*;?\s*</script>", r.text, re.S)
            if r.status_code != 200 or not m:
                raise click.ClickException(f"{r.status_code} — the courses.monoprix.fr home page did not load "
                                           "its session state; open the site once in the browser, then retry.")
            self._state = jsonlib.loads(m.group(1)).get("session") or {}
            if not self._state.get("isLoggedIn"):
                raise click.ClickException(f"The session from {self.source} is signed out or expired. {LOGIN_HINT}")
        return self._state

    def request(self, method: str, path: str, write: bool = False, not_found: str | None = None, **kw):
        headers = kw.pop("headers", {})
        if write:
            headers["x-csrf-token"] = self.session_state()["csrf"]["token"]
        r = self._send(method, BASE + path, headers=headers, **kw)
        if r.status_code in (301, 302, 401):
            raise click.ClickException(f"{r.status_code} — the session from {self.source} is signed out. {LOGIN_HINT}")
        if r.status_code == 403:
            raise click.ClickException("403 — courses.monoprix.fr refused the request (CSRF or bot shield); "
                                       "open the site once in the browser, then retry.")
        if r.status_code == 404 and not_found:
            raise click.ClickException(f"404 — {not_found}")
        if r.status_code not in (200, 204):
            raise click.ClickException(f"{r.status_code} — {method} {path} failed: {r.text[:200]}")
        return r.json() if r.content else {}

    def get(self, path: str, params: dict | None = None, not_found: str | None = None):
        return self.request("GET", path, params=params, not_found=not_found)


# --------------------------------------------------------------------------- #
# Normalization
# --------------------------------------------------------------------------- #
def amount(money: dict | None) -> str | None:
    """'6.49' from {'amount': '6.49', 'currency': 'EUR'}; amounts stay decimal strings."""
    return (money or {}).get("amount")


def euros(value: str | None) -> str:
    return f"{value} €" if value is not None else "-"


def normalize_product(p: dict) -> dict:
    unit = p.get("unitPrice") or {}
    promos = [x.get("description") for x in p.get("promotions") or [] if x.get("description")]
    return {
        "id": p.get("productId"),
        "ref": p.get("retailerProductId"),
        "name": p.get("name"),
        "brand": p.get("brand"),
        "pack": p.get("packSizeDescription"),
        "price": amount(p.get("price")),
        "unit_price": amount(unit.get("price")),
        "unit": (unit.get("unitName") or "").removeprefix("PER_").lower() or None,
        "available": bool(p.get("available")),
        "in_cart": p.get("quantityInBasket") or 0,
        "promotions": promos,
        "url": f"{BASE}/products/{p.get('retailerProductId')}" if p.get("retailerProductId") else None,
    }


def product_line(r: dict) -> str:
    unit = f"{r['unit_price']} €/{r['unit']}" if r["unit_price"] else ""
    flags = ("" if r["available"] else "UNAVAILABLE ") + (f"in-cart:{r['in_cart']} " if r["in_cart"] else "")
    promo = " | ".join(r["promotions"])
    return f"{euros(r['price'])}\t{unit}\t{r['name']}\t{flags.strip()}\t{promo}\t{r['ref']}\t{r['id']}"


def page_products(body: dict) -> list[dict]:
    """Products of a product-page answer, deduplicated across its groups, in page order."""
    out, seen = [], set()
    for g in body.get("productGroups") or []:
        items = g.get("decoratedProducts") or [x.get("product") or x for x in g.get("products") or []]
        for p in items:
            if p.get("productId") and p["productId"] not in seen:
                seen.add(p["productId"])
                out.append(normalize_product(p) | {"group": g.get("type")})
    return out


def fetch_pages(client: Monoprix, path: str, params: dict, limit: int | None) -> list[dict]:
    """Follow `metadata.nextPageToken` until the page set ends or `limit` products are in hand."""
    out, seen, token = [], set(), None
    for _ in range(MAX_PAGES):
        q = params | {"tag": "web", "maxPageSize": PAGE_SIZE, "maxProductsToDecorate": PAGE_SIZE}
        if token:
            q["pageToken"] = token
        body = client.get(path, q)
        for p in page_products(body):
            if p["id"] not in seen:
                seen.add(p["id"])
                out.append(p)
        token = (body.get("metadata") or {}).get("nextPageToken")
        if not token or (limit and len(out) >= limit):
            return out[:limit]
    raise click.ClickException(f"More than {MAX_PAGES} pages; narrow the query or pass --limit.")


def search(client: Monoprix, term: str, limit: int) -> list[dict]:
    """Search results in the site's order: the customer's favourites first, then relevance."""
    # The website truncates queries to 50 characters; longer ones 400.
    return fetch_pages(client, "/api/webproductpagews/v6/product-pages/search", {"q": term[:50]}, limit)


def resolve_ref(value: str) -> str | None:
    """'MPX_875909' from 'MPX_875909', '875909' or a product URL; None for anything else."""
    m = PRODUCT_URL.search(value)
    if m:
        return m.group(1).upper()
    m = RETAILER_ID.match(value.strip())
    return f"MPX_{m.group(1)}" if m else None


def bop(client: Monoprix, ref: str) -> dict:
    """The product page payload ("bop") for an MPX ref."""
    return client.get("/api/webproductpagews/v5/products/bop", {"retailerProductId": ref},
                      not_found=f"no product {ref}; find refs with `monoprix search <term>`.")


def product_detail(client: Monoprix, ref: str) -> dict:
    body = bop(client, ref)
    p = normalize_product(body.get("product") or {})
    fields = {f.get("title"): f.get("content") for f in (body.get("bopData") or {}).get("fields") or []}
    return p | {"description": (body.get("bopData") or {}).get("detailedDescription"),
                "ingredients": fields.get("ingredients"), "allergens": fields.get("allergens"),
                "fields": fields}


def decorate(client: Monoprix, ids: list[str]) -> dict[str, dict]:
    """Product records by product id (the cart answer carries ids and prices only)."""
    if not ids:
        return {}
    # A PUT, so the CSRF token is required even though it only reads.
    body = client.request("PUT", "/api/webproductpagews/v6/products", write=True, json=ids)
    return {p["productId"]: normalize_product(p) for p in body.get("products") or []}


def resolve_product_id(client: Monoprix, value: str) -> str:
    """Product id (UUID) from a UUID, an MPX ref, a bare ref number or a product URL."""
    if PRODUCT_ID.match(value.lower()):
        return value.lower()
    ref = resolve_ref(value)
    if not ref:
        raise click.BadParameter(f"{value!r} is not a product; pass a ref (MPX_875909), an id or a product URL. "
                                 "Find them with `monoprix search <term>`.")
    pid = (bop(client, ref).get("product") or {}).get("productId")
    if not pid:
        raise click.BadParameter(f"No product {ref}; find refs with `monoprix search <term>`.")
    return pid


def normalize_cart(body: dict, products: dict[str, dict]) -> dict:
    items = []
    for it in body.get("items") or []:
        p = products.get(it.get("productId"), {})
        items.append({
            "id": it.get("productId"), "ref": p.get("ref"), "name": p.get("name"), "pack": p.get("pack"),
            "quantity": it.get("quantity"), "price": amount(it.get("price")),
            "total": amount((it.get("totalPrices") or {}).get("finalPrice")) or amount(it.get("finalPrice")),
            "available": p.get("available", True),
        })
    totals = body.get("totals") or {}
    group = body.get("activeCheckoutGroup") or {}
    return {
        "items": sorted(items, key=lambda i: ((i["name"] or "").lower(), i["id"] or "")),
        "count": sum(i["quantity"] or 0 for i in items),
        "total": amount(totals.get("itemPriceAfterPromos")),
        "savings": amount(totals.get("savingsPrice")),
        "minimum": amount(group.get("minimumCheckoutThreshold")),
        "can_checkout": bool(group.get("canCheckout")),
        "restrictions": group.get("checkoutRestrictions") or [],
        "delivery": group.get("shippingGroupTypeDisplayName"),
    }


def fetch_cart(client: Monoprix) -> dict:
    body = client.get("/api/cart/v1/carts/active")
    return normalize_cart(body, decorate(client, [i["productId"] for i in body.get("items") or []]))


def apply_deltas(client: Monoprix, deltas: dict[str, int]) -> dict:
    """POST quantity changes. The API's `quantity` is a delta, not the new total."""
    body = [{"productId": pid, "quantity": d} for pid, d in deltas.items() if d]
    if not body:
        return {}
    return client.request("POST", "/api/cart/v1/carts/active/apply-quantity", write=True, json=body)


def parse_item(spec: str) -> tuple[str, int]:
    """'MPX_875909:2' → ('MPX_875909', 2); a bare product means 1."""
    # rpartition: a URL's `https:` colon never precedes digits only.
    product, sep, qty = spec.rpartition(":")
    return (product, int(qty)) if sep and qty.isdigit() else (spec, 1)


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
def emit(data, as_json: bool, render) -> None:
    if as_json:
        click.echo(jsonlib.dumps(data, indent=2, ensure_ascii=False))
    else:
        render(data)


def pretty_products(rows: list[dict], title: str) -> None:
    from rich.console import Console
    from rich.table import Table

    t = Table(title=title, show_lines=False)
    cols = [("Prix", "price"), ("€/unité", "unit"), ("Produit", "name"), ("Promo", "promo"), ("Réf", "ref")]
    cells = [{"price": euros(r["price"]), "unit": f"{r['unit_price']}/{r['unit']}" if r["unit_price"] else "",
              "name": (r["name"] or "") + ("" if r["available"] else " [red](indispo)[/]")
              + (f" [green]×{r['in_cart']}[/]" if r["in_cart"] else ""),
              "promo": " | ".join(r["promotions"]), "ref": f"[link={r['url']}]{r['ref']}[/link]"} for r in rows]
    for label, key in cols:
        t.add_column(label, min_width=max([len(label)] + [len(re.sub(r"\[[^\]]*\]", "", c[key])) for c in cells]),
                     justify="right" if key == "price" else "left")
    for c in cells:
        t.add_row(*(c[k] for _, k in cols))
    Console().print(t, crop=False)


def pretty_cart(cart: dict) -> None:
    from rich.console import Console
    from rich.table import Table

    t = Table(title=f"Panier — {cart['count']} articles, {euros(cart['total'])}")
    rows = [(str(i["quantity"]), i["name"] or i["id"], euros(i["price"]), euros(i["total"]), i["ref"] or "") for i in cart["items"]]
    for n, label in enumerate(["Qté", "Produit", "Prix", "Total", "Réf"]):
        t.add_column(label, min_width=max([len(label)] + [len(r[n]) for r in rows]),
                     justify="right" if n in (0, 2, 3) else "left")
    for r in rows:
        t.add_row(*r)
    Console().print(t, crop=False)
    Console().print(f"minimum {euros(cart['minimum'])} · " + (", ".join(cart["restrictions"]) or "ready to check out"))


def render_cart(cart: dict) -> None:
    for i in cart["items"]:
        click.echo(f"{i['quantity']}\t{euros(i['total'])}\t{i['name']}\t{i['ref']}\t{i['id']}")
    click.echo(f"total\t{euros(cart['total'])}\t{cart['count']} items\tminimum {euros(cart['minimum'])}"
               f"\t{','.join(cart['restrictions']) or 'ready'}")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
JSON_OPT = click.option("--json", "as_json", is_flag=True, help="Output normalized JSON.")
RAW_OPT = click.option("--raw", is_flag=True, help="Output the API's answer untouched (debugging).")
PRETTY_OPT = click.option("--pretty", is_flag=True, help="Rich table for a human at a terminal.")


@click.group(context_settings={"help_option_names": ["-h", "--help"]},
             epilog="\b\nExamples:\n  monoprix search 'lait demi écrémé'\n  monoprix add MPX_875909:2 --yes\n  monoprix cart")
@click.option("--debug", is_flag=True, help="Log HTTP details to stderr.")
@click.pass_context
def cli(ctx, debug):
    """Shop on courses.monoprix.fr: search products, read favourites, fill the cart."""
    logging.basicConfig(level=logging.DEBUG if debug else logging.INFO, format="%(message)s", stream=sys.stderr)
    ctx.obj = Monoprix()


@cli.command(epilog="\b\nExamples:\n  monoprix whoami\n  monoprix whoami --json")
@JSON_OPT
@click.pass_obj
def whoami(client: Monoprix, as_json):
    """Check that a signed-in browser holds a live courses.monoprix.fr session."""
    meta = client.session_state().get("metadata") or {}
    cust = client.get("/api/customer/v3/customers/current")
    details = cust.get("details") or {}
    data = {"connected": True, "source": client.source, "customer_id": cust.get("customerId") or meta.get("customerId"),
            "name": details.get("fullName") or details.get("moniker")}
    emit(data, as_json, lambda d: click.echo(f"connected\t{d['name'] or ''}\t{d['source']}\t{d['customer_id']}"))


@cli.command("search", epilog="\b\nExamples:\n  monoprix search 'lait demi écrémé'\n  monoprix search oeufs beurre 'pain de mie' --limit 5\n  monoprix search café --limit 20 --json")
@click.argument("terms", nargs=-1, required=True)
@click.option("--limit", type=click.IntRange(1, 500), default=10, show_default=True, help="Results per term.")
@JSON_OPT
@RAW_OPT
@PRETTY_OPT
@click.pass_obj
def search_cmd(client: Monoprix, terms, limit, as_json, raw, pretty):
    """Search products, one or several terms at once (favourites ranked first)."""
    if raw:
        return emit(client.get("/api/webproductpagews/v6/product-pages/search",
                               {"q": terms[0][:50], "tag": "web", "maxPageSize": limit, "maxProductsToDecorate": limit}), True, None)
    res = {t: search(client, t, limit) for t in terms}
    if pretty:
        for t, rows in res.items():
            pretty_products(rows, f"« {t} »")
        return
    if as_json:
        return emit(res if len(terms) > 1 else res[terms[0]], True, None)
    for t, rows in res.items():
        if len(terms) > 1:
            click.echo(f"# {t}")
        if not rows:
            click.echo("(no result)")
        for r in rows:
            click.echo(product_line(r))


@cli.command(epilog="\b\nExamples:\n  monoprix product MPX_875909\n  monoprix product https://courses.monoprix.fr/products/MPX_875909 --json")
@click.argument("products", nargs=-1, required=True)
@JSON_OPT
@RAW_OPT
@click.pass_obj
def product(client: Monoprix, products, as_json, raw):
    """Product details: price, pack, promotions, description, ingredients, allergens."""
    refs = []
    for v in products:
        ref = resolve_ref(v)
        if not ref:
            raise click.BadParameter(f"{v!r} is not a product ref; pass e.g. MPX_875909 or a product URL.")
        refs.append(ref)
    if raw:
        return emit([bop(client, r) for r in refs], True, None)
    rows = [product_detail(client, r) for r in refs]

    def render(rs):
        for d in rs:
            click.echo(product_line(d))
            for k in ("description", "ingredients", "allergens"):
                if d[k]:
                    click.echo(f"  {k}: {' '.join(re.sub(r'<[^>]+>', ' ', d[k]).split())[:500]}")
    if as_json:
        return emit(rows if len(rows) > 1 else rows[0], True, None)
    render(rows)


def product_list_command(name: str, path: str, doc: str, example: str):
    @cli.command(name, help=doc, epilog=f"\b\nExamples:\n  monoprix {name}\n  {example}")
    @click.option("--limit", type=click.IntRange(1, 2000), default=50, show_default=True, help="Show at most N products.")
    @click.option("--match", help="Keep products whose name contains this text (client-side, accents matter).")
    @JSON_OPT
    @PRETTY_OPT
    @click.pass_obj
    def cmd(client: Monoprix, limit, match, as_json, pretty):
        rows = fetch_pages(client, path, {}, None if match else limit)
        if match:
            rows = [r for r in rows if match.lower() in (r["name"] or "").lower()][:limit]
        if pretty:
            return pretty_products(rows, name)
        emit(rows, as_json, lambda rs: [click.echo(product_line(r)) for r in rs])
    return cmd


product_list_command("favorites", "/api/webproductpagews/v6/product-pages/favorites",
                     "Products marked or bought as favourites, most relevant first.",
                     "monoprix favorites --match lait --json")
product_list_command("regulars", "/api/webproductpagews/v5/product-pages/regulars",
                     "\"Mes produits habituels\": what this account buys regularly, then favourites, then others.",
                     "monoprix regulars --limit 30 --pretty")


@cli.command(epilog="\b\nExamples:\n  monoprix cart\n  monoprix cart --json\n  monoprix cart --pretty")
@JSON_OPT
@RAW_OPT
@PRETTY_OPT
@click.pass_obj
def cart(client: Monoprix, as_json, raw, pretty):
    """The active cart: lines, total, minimum order and what blocks checkout."""
    client.session_state()
    if raw:
        return emit(client.get("/api/cart/v1/carts/active"), True, None)
    c = fetch_cart(client)
    if pretty:
        return pretty_cart(c)
    emit(c, as_json, render_cart)


def change_cart(client: Monoprix, wanted: dict[str, int], mode: str, yes: bool, as_json: bool) -> None:
    """Apply `wanted` ({product id: n}) as additions (mode=add) or new totals (mode=set)."""
    client.session_state()
    current = {i["productId"]: i.get("quantity") or 0 for i in client.get("/api/cart/v1/carts/active").get("items") or []}
    deltas = {pid: (n if mode == "add" else n - current.get(pid, 0)) for pid, n in wanted.items()}
    products = decorate(client, list(wanted))
    plan = [{"id": pid, "ref": products.get(pid, {}).get("ref"), "name": products.get(pid, {}).get("name"),
             "before": current.get(pid, 0), "after": current.get(pid, 0) + d, "delta": d,
             "available": products.get(pid, {}).get("available", False)} for pid, d in deltas.items()]
    unavailable = [p for p in plan if p["delta"] > 0 and not p["available"]]
    if unavailable:
        raise click.ClickException("Unavailable: " + ", ".join(f"{p['name']} ({p['ref']})" for p in unavailable)
                                   + "; pick another with `monoprix search`.")
    if yes:
        apply_deltas(client, deltas)
        log.info("cart updated")
    else:
        log.info("dry run — nothing sent; re-run with --yes to apply")
    out = {"applied": yes, "changes": plan}
    if yes:
        out["cart"] = fetch_cart(client)
    emit(out, as_json, lambda o: [click.echo(
        f"{'done' if yes else 'would'}\t{p['before']} → {p['after']}\t{p['name']}\t{p['ref']}") for p in o["changes"]]
        + ([click.echo(f"total\t{euros(o['cart']['total'])}\t{o['cart']['count']} items")] if yes else []))


@cli.command(epilog="\b\nExamples:\n  monoprix add MPX_875909 --yes\n  monoprix add MPX_875909:2 MPX_2008202:3 --yes\n  monoprix add https://courses.monoprix.fr/products/MPX_875909:2 --json")
@click.argument("items", nargs=-1, required=True)
@click.option("--yes", is_flag=True, help="Apply; without it, print what would change (dry run).")
@JSON_OPT
@click.pass_obj
def add(client: Monoprix, items, yes, as_json):
    """Add products to the cart: REF[:QTY] … (adds to what is already there)."""
    wanted: dict[str, int] = {}
    for spec in items:
        prod, qty = parse_item(spec)
        if qty < 1:
            raise click.BadParameter(f"{spec!r}: quantity must be ≥ 1; use `monoprix remove` to take out.")
        pid = resolve_product_id(client, prod)
        wanted[pid] = wanted.get(pid, 0) + qty
    change_cart(client, wanted, "add", yes, as_json)


@cli.command("set", epilog="\b\nExamples:\n  monoprix set MPX_875909:3 --yes\n  monoprix set MPX_875909:0 MPX_2008202:1 --yes")
@click.argument("items", nargs=-1, required=True)
@click.option("--yes", is_flag=True, help="Apply; without it, print what would change (dry run).")
@JSON_OPT
@click.pass_obj
def set_cmd(client: Monoprix, items, yes, as_json):
    """Set the cart quantity of products: REF:QTY … (0 removes the line)."""
    wanted = {}
    for spec in items:
        prod, sep, qty = spec.rpartition(":")
        if not sep or not qty.isdigit():
            raise click.BadParameter(f"{spec!r} needs a quantity, e.g. `monoprix set MPX_875909:3`.")
        wanted[resolve_product_id(client, prod)] = int(qty)
    change_cart(client, wanted, "set", yes, as_json)


@cli.command(epilog="\b\nExamples:\n  monoprix remove MPX_875909 --yes\n  monoprix remove MPX_875909 MPX_2008202 --yes")
@click.argument("products", nargs=-1, required=True)
@click.option("--yes", is_flag=True, help="Apply; without it, print what would change (dry run).")
@JSON_OPT
@click.pass_obj
def remove(client: Monoprix, products, yes, as_json):
    """Remove products from the cart entirely."""
    change_cart(client, {resolve_product_id(client, p): 0 for p in products}, "set", yes, as_json)


@cli.command(epilog="\b\nExamples:\n  monoprix clear\n  monoprix clear --yes")
@click.option("--yes", is_flag=True, help="Apply; without it, print what would be removed (dry run).")
@JSON_OPT
@click.pass_obj
def clear(client: Monoprix, yes, as_json):
    """Empty the cart."""
    client.session_state()
    current = {i["productId"]: 0 for i in client.get("/api/cart/v1/carts/active").get("items") or []}
    if not current:
        return emit({"applied": False, "changes": []}, as_json, lambda _: click.echo("cart already empty"))
    change_cart(client, current, "set", yes, as_json)


if __name__ == "__main__":
    cli()
