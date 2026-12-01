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
import unicodedata
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

import click
from curl_cffi import requests

log = logging.getLogger("monoprix")

BASE = "https://courses.monoprix.fr"
HOST = "courses.monoprix.fr"
TIMEOUT = 30
MAX_RETRIES = 3
# Only the catalogue (/api/webproductpagews) sits behind the AWS WAF; cart and
# orders do not. ~70 catalogue calls in 4 minutes got the IP a captcha for ~6
# minutes (2026-11-26), so catalogue calls are spaced out.
MIN_INTERVAL = float(os.environ.get("MONOPRIX_MIN_INTERVAL", "2.5"))
CACHE_DIR = Path(os.environ.get("MONOPRIX_CACHE_DIR") or Path.home() / ".cache" / "monoprix-cli")
# Offers run for days; a few hours old is fresh enough to compare prices, and spares the WAF.
PROMO_TTL = timedelta(hours=float(os.environ.get("MONOPRIX_PROMO_TTL_HOURS") or 6))
WAF_PREFIX = "/api/webproductpagews"
MAX_PAGES = 40
# The website asks 50 products per page; the API accepts the same.
PAGE_SIZE = 50
# Largest page measured to come back fully decorated (2026-11-27); full pulls use it to spare the WAF.
BIG_PAGE = 200
FULL_MAX_PAGES = 100
# PUT /v6/products answered 300 ids at once (measured); 100 keeps requests small.
DECORATE_BATCH = 100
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
        self._last = 0.0
        self.searches: dict[tuple[str, int], list[dict]] = {}
        self._state: dict | None = None
        # MPX ref → product id; neither is ever reassigned, so the disk copy cannot go stale.
        self.ref_ids: dict[str, str] = {}
        self.ref_cache: Path | None = None
        self._ref_dirty = False
        self.cache_dir: Path | None = None
        self.refresh = False
        self.cache_age: timedelta | None = None

    def use_cache(self, directory: Path) -> None:
        """Load the ref → id cache and enable the promotions cache; an unreadable one is ignored."""
        self.cache_dir = directory
        self.ref_cache = path = directory / "refs.json"
        try:
            self.ref_ids = dict(jsonlib.loads(path.read_text()))
        except (OSError, ValueError, TypeError) as e:
            log.debug("ref cache not loaded: %s", e)

    def remember(self, products: list[dict]) -> None:
        for p in products:
            if p.get("ref") and p.get("id") and self.ref_ids.get(p["ref"]) != p["id"]:
                self.ref_ids[p["ref"]] = p["id"]
                self._ref_dirty = True

    def save_ref_cache(self) -> None:
        if not (self.ref_cache and self._ref_dirty):
            return
        try:
            self.ref_cache.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.ref_cache.with_suffix(".tmp")
            tmp.write_text(jsonlib.dumps(self.ref_ids, sort_keys=True))
            tmp.replace(self.ref_cache)
        except OSError as e:
            log.debug("ref cache not saved: %s", e)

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

    def _pace(self, url: str) -> None:
        """Space catalogue requests MIN_INTERVAL apart: bursts make the WAF demand a captcha."""
        if WAF_PREFIX not in url:
            return
        wait = self._last + MIN_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()

    def _send(self, method: str, url: str, **kw):
        """One request with bounded retries on 429/5xx, honoring Retry-After."""
        self.load_cookies()
        for attempt in range(MAX_RETRIES + 1):
            self._pace(url)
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
                f"{r.status_code} — Monoprix's anti-bot shield blocked the catalogue (too many requests, or a "
                f"stale token). Wait ~6 minutes, or open {BASE} in the browser ({self.source}) and solve the "
                "captcha if one shows, then retry once. Cart and order commands still work meanwhile.")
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


# --------------------------------------------------------------------------- #
# Promotions: parsing and what a quantity really costs
# --------------------------------------------------------------------------- #
# The API gives promotions as French marketing text only; these are the forms
# seen on every promoted product (3000 scanned 2026-11-26). Loyalty ("cagnotté")
# money goes to the Monoprix M+ wallet, so it is kept apart from the till price.
PROMO_PATTERNS = [
    ("nth_off", re.compile(r"-(?P<pct>\d+)\s*% sur le (?P<n>\d+)\D")),
    ("free", re.compile(r"(?P<a>\d+)\s*\+\s*(?P<b>\d+)\s*offert")),
    ("cashback_nth", re.compile(r"(?P<pct>\d+)\s*% cagnott\w* sur le (?P<n>\d+)\D")),
    ("cashback_pct", re.compile(r"(?P<pct>\d+)\s*%\s*cagnott")),
    ("cashback_fixed", re.compile(r"(?P<eur>\d+(?:[.,]\d+)?)\s*€\s*(?:cagnott|sur votre cagnotte)\D*?(?:dès|achat d\W*)\s*(?P<n>\d+)?")),
    ("immediate_pct", re.compile(r"-(?P<pct>\d+)\s*%\s*(?:de\s+)?remise imm")),
    ("immediate_eur", re.compile(r"^-(?P<eur>\d+(?:[.,]\d+)?)\s*€$")),
]
CENT = Decimal("0.01")


def parse_promotion(x: dict) -> dict:
    """{'id', 'text', 'type', 'kind', ...numbers} from one API promotion."""
    text = (x.get("description") or "").split(" - ")[0].strip()
    out = {"id": x.get("promoId"), "text": text, "type": (x.get("type") or "").lower(), "kind": "other",
           # Anti-gaspi: a flash sale on stock near its use-by date, listed on no promotions page.
           "anti_gaspi": (x.get("retailerPromotionId") or "").startswith("FLASH-SALE") or "gaspi" in text.lower()}
    for kind, rx in PROMO_PATTERNS:
        m = rx.search(text)
        if m:
            out["kind"] = kind
            out |= {k: v.replace(",", ".") for k, v in m.groupdict().items() if v}
            break
    if out["kind"] == "cashback_fixed":
        out.setdefault("n", "1")
    if x.get("requiredProductQuantity"):
        out["required"] = x["requiredProductQuantity"]
    return out


def promo_trigger(promo: dict) -> int:
    """Quantity of one product that triggers the promotion once."""
    kind = promo["kind"]
    if kind in ("nth_off", "cashback_nth", "cashback_fixed"):
        return int(promo.get("n", 1))
    if kind == "free":
        return int(promo["a"]) + int(promo["b"])
    return 1


def offer_deal(p: dict, qty: int, pr: dict | None) -> dict:
    """What `qty` packs of product `p` cost under the single offer `pr` (None: no offer).

    Lots that mix several products of one promotion are not modelled: the
    figure is for `qty` packs of this product alone.
    """
    kind = pr["kind"] if pr else None
    price = Decimal(p["price"] or 0)
    base = price * qty
    # promoPrice is the immediate cut already applied; a different offer replaces it.
    own_price = p.get("promo_price") and (kind is None or kind.startswith("immediate"))
    cost = Decimal(p["promo_price"]) * qty if own_price else base
    cashback = Decimal(0)
    pct = Decimal(pr.get("pct", 0)) / 100 if pr else Decimal(0)
    if kind == "nth_off":
        cost -= (qty // int(pr["n"])) * price * pct
    elif kind == "free":
        cost -= (qty // promo_trigger(pr)) * int(pr["b"]) * price
    elif kind == "immediate_pct" and not own_price:
        cost -= base * pct
    elif kind == "immediate_eur" and not own_price:
        cost -= Decimal(pr["eur"]) * qty
    elif kind == "cashback_pct":
        cashback += cost * pct
    elif kind == "cashback_nth":
        cashback += (qty // int(pr["n"])) * price * pct
    elif kind == "cashback_fixed" and qty >= int(pr["n"]):
        cashback += Decimal(pr["eur"])
    net = cost - cashback
    unit_amount = Decimal(p["unit_amount"]) if p.get("unit_amount") else None
    return {
        "qty": qty,
        "regular_cost": str(base.quantize(CENT, ROUND_HALF_UP)),
        "cost": str(cost.quantize(CENT, ROUND_HALF_UP)),
        "cashback": str(cashback.quantize(CENT, ROUND_HALF_UP)),
        "net": str(net.quantize(CENT, ROUND_HALF_UP)),
        "saving_pct": int(((1 - net / base) * 100).quantize(Decimal(1), ROUND_HALF_UP)) if base else 0,
        "unit_net": str((net / (unit_amount * qty)).quantize(CENT, ROUND_HALF_UP)) if unit_amount else None,
        "unit": p.get("unit"),
        "deal_qty": promo_trigger(pr) if pr else 1,
        "offer": pr["text"] if pr else None,
    }


def priced_offers(p: dict) -> list[dict | None]:
    return [pr for pr in p.get("promotions") or [] if pr["kind"] != "other"] or [None]


def best_offer(p: dict) -> dict | None:
    """The offer saving most once triggered. Offers never stack at the till (checked on a
    cart 2026-11-30), and the site may list one offer twice under two ids."""
    return max(priced_offers(p), key=lambda pr: offer_deal(p, promo_trigger(pr) if pr else 1, pr)["saving_pct"])


def best_deal(p: dict) -> dict:
    """The best single offer, priced at the quantity that triggers it."""
    pr = best_offer(p)
    return offer_deal(p, promo_trigger(pr) if pr else 1, pr)


def deal(p: dict, qty: int) -> dict:
    """What `qty` packs cost under the one offer cheapest at that quantity; on a tie the best
    offer overall, so `deal_qty` says how many to buy to trigger it."""
    best = best_offer(p)
    return min((offer_deal(p, qty, pr) for pr in priced_offers(p)),
               key=lambda d: (Decimal(d["net"]), d["offer"] != (best or {}).get("text")))


def deal_text(d: dict) -> str:
    """'2× 3.86 € net (-25%), 0.97 € cagnottés, 3.51 €/kg'."""
    parts = [f"{d['qty']}× {d['net']} € net" + (f" (-{d['saving_pct']}%)" if d["saving_pct"] else "")]
    if d["cashback"] != "0.00":
        parts.append(f"dont {d['cashback']} € cagnottés")
    if d["unit_net"]:
        parts.append(f"{d['unit_net']} €/{d['unit']}")
    return ", ".join(parts)


def normalize_product(p: dict) -> dict:
    unit = p.get("unitPrice") or {}
    price, unit_price = amount(p.get("price")), amount(unit.get("price"))
    regular = p.get("regular") or {}
    return {
        "id": p.get("productId"),
        "ref": p.get("retailerProductId"),
        "name": p.get("name"),
        "brand": p.get("brand"),
        "pack": p.get("packSizeDescription"),
        "price": price,
        "promo_price": amount(p.get("promoPrice")),
        "unit_price": unit_price,
        "unit": (unit.get("unitName") or "").removeprefix("PER_").lower() or None,
        # Units (kg, litre, each) in one pack, derived because the API gives no number.
        "unit_amount": str((Decimal(price) / Decimal(unit_price)).quantize(Decimal("0.001")))
        if price and unit_price and Decimal(unit_price) else None,
        "available": bool(p.get("available")),
        "in_cart": p.get("quantityInBasket") or 0,
        "promotions": [parse_promotion(x) for x in p.get("promotions") or [] if x.get("description")],
        "usual_quantity": regular.get("quantity"),
        "frequency": regular.get("frequency"),
        "last_bought": (p.get("favorite") or {}).get("lastBought"),
        "category_path": p.get("categoryPath") or [],
        "url": f"{BASE}/products/{p.get('retailerProductId')}" if p.get("retailerProductId") else None,
    }


def promo_text(r: dict) -> str:
    return " | ".join(x["text"] for x in r["promotions"])


def product_line(r: dict) -> str:
    unit = f"{r['unit_price']} €/{r['unit']}" if r["unit_price"] else ""
    price = euros(r["price"]) + (f" → {r['promo_price']} €" if r.get("promo_price") else "")
    flags = ("" if r["available"] else "UNAVAILABLE ") + (f"in-cart:{r['in_cart']} " if r["in_cart"] else "")
    return f"{price}\t{unit}\t{r['name']}\t{flags.strip()}\t{promo_text(r)}\t{r['ref']}\t{r['id']}"


def page_products(body: dict) -> list[dict]:
    """Products of a product-page answer, deduplicated across its groups, in page order.

    Undecorated entries (the API decorates a few per page) come back as
    `{"id": …, "name": None}` for `fetch_pages` to decorate.
    """
    out, seen = [], set()
    for g in body.get("productGroups") or []:
        items = g.get("decoratedProducts") or [x.get("product") or x for x in g.get("products") or []]
        for p in items:
            if p.get("productId") and p["productId"] not in seen:
                seen.add(p["productId"])
                out.append(normalize_product(p) | {"group": g.get("type")})
    return out


def fetch_pages(client: Monoprix, path: str, params: dict, limit: int | None,
                page_size: int = PAGE_SIZE, max_pages: int | None = None) -> list[dict]:
    """Follow `metadata.nextPageToken` until the page set ends or `limit` products are in hand."""
    max_pages = max_pages or MAX_PAGES
    out, seen, token = [], set(), None
    size = min(limit or page_size, page_size)
    for n in range(max_pages):
        if n:
            log.debug("page %d, %d products so far", n + 1, len(out))
        q = params | {"tag": "web", "maxPageSize": size, "maxProductsToDecorate": size}
        if token:
            q["pageToken"] = token
        body = client.get(path, q)
        for p in page_products(body):
            if p["id"] not in seen:
                seen.add(p["id"])
                out.append(p)
        token = (body.get("metadata") or {}).get("nextPageToken")
        if not token or (limit and len(out) >= limit):
            rows = fill_undecorated(client, out[:limit])
            client.remember(rows)
            return rows
    raise click.ClickException(f"More than {max_pages} pages; narrow the query or pass --limit.")


def fill_undecorated(client: Monoprix, rows: list[dict]) -> list[dict]:
    """Decorate the rows a page left bare (regulars decorates only 10 of 300)."""
    bare = [r["id"] for r in rows if r["name"] is None]
    found: dict[str, dict] = {}
    for i in range(0, len(bare), DECORATE_BATCH):
        found |= decorate(client, bare[i:i + DECORATE_BATCH])
    return [found[r["id"]] | {"group": r.get("group")} if r["id"] in found else r for r in rows]


def search(client: Monoprix, term: str, limit: int) -> list[dict]:
    """Search results in the site's order: the customer's favourites first, then relevance.

    Memoized per run: `deals` asks the same query for products of one kind.
    """
    key = (term[:50].lower(), limit)
    if key not in client.searches:
        # The website truncates queries to 50 characters; longer ones 400.
        client.searches[key] = fetch_pages(client, "/api/webproductpagews/v6/product-pages/search",
                                           {"q": term[:50]}, limit)
    return client.searches[key]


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
    client.remember([p])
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
    found = {p["productId"]: normalize_product(p) for p in body.get("products") or []}
    client.remember(list(found.values()))
    return found


def resolve_product_id(client: Monoprix, value: str) -> str:
    """Product id (UUID) from a UUID, an MPX ref, a bare ref number or a product URL."""
    if PRODUCT_ID.match(value.lower()):
        return value.lower()
    ref = resolve_ref(value)
    if not ref:
        raise click.BadParameter(f"{value!r} is not a product; pass a ref (MPX_875909), an id or a product URL. "
                                 "Find them with `monoprix search <term>`.")
    if ref in client.ref_ids:
        return client.ref_ids[ref]
    pid = (bop(client, ref).get("product") or {}).get("productId")
    if not pid:
        raise click.BadParameter(f"No product {ref}; find refs with `monoprix search <term>`.")
    client.remember([{"ref": ref, "id": pid}])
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
@click.option("--no-cache", is_flag=True, help="Ignore the on-disk caches (ref → product id, promotions).")
@click.pass_context
def cli(ctx, debug, no_cache):
    """Shop on courses.monoprix.fr: search products, read favourites, fill the cart."""
    logging.basicConfig(level=logging.DEBUG if debug else logging.INFO, format="%(message)s", stream=sys.stderr)
    ctx.obj = Monoprix()
    if not no_cache:
        # Every ref seen spares `add REF…` a catalogue call; promotions are reused for PROMO_TTL.
        ctx.obj.use_cache(CACHE_DIR)
        ctx.call_on_close(ctx.obj.save_ref_cache)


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


# --------------------------------------------------------------------------- #
# Habits: usual products, order history
# --------------------------------------------------------------------------- #
# Frequencies seen on `regular` products; an unknown one is reported, never guessed.
FREQUENCY_DAYS = {"WEEKLY": 7, "FORTNIGHTLY": 14, "MONTHLY": 30}
REGULARS_PATH = "/api/webproductpagews/v5/product-pages/regulars"


def due_date(r: dict) -> str | None:
    """Last purchase + usual frequency (YYYY-MM-DD), or None when either is unknown."""
    days = FREQUENCY_DAYS.get(r.get("frequency") or "")
    if not (days and r.get("last_bought")):
        return None
    bought = datetime.fromisoformat(r["last_bought"].replace("Z", "+00:00"))
    return (bought + timedelta(days=days)).date().isoformat()


def usual_products(client: Monoprix) -> list[dict]:
    """Products the site flags as bought regularly, with quantity, frequency and due date."""
    rows = [r for r in fetch_pages(client, REGULARS_PATH, {}, None) if r["frequency"]]
    for r in rows:
        r["due"] = due_date(r)
        r["deal"] = deal(r, r["usual_quantity"] or 1)
    return rows


def fetch_orders(client: Monoprix) -> list[dict]:
    """Every past and pending order, newest first (the site keeps three years)."""
    out, token = [], None
    for _ in range(MAX_PAGES):
        body = client.get("/api/order/v6/orders", {"pageToken": token} if token else None)
        orders = (body.get("entities") or {}).get("order") or {}
        for oid in body.get("result") or []:
            o = orders.get(oid) or {}
            totals, dates = o.get("orderTotals") or {}, o.get("dates") or {}
            out.append({"id": oid, "status": o.get("status"), "delivery": dates.get("deliveryStartDate"),
                        "items": o.get("totalItems"), "total": amount(totals.get("totalPrice")),
                        "savings": amount(totals.get("totalSavings"))})
        token = body.get("nextPageToken")
        if not token:
            return sorted(out, key=lambda o: (o["delivery"] or "", o["id"]), reverse=True)
    raise click.ClickException(f"Orders exceed {MAX_PAGES} pages; refusing a partial list.")


def order_lines(client: Monoprix, order_id: str) -> list[dict]:
    """The products and quantities of one order, decorated with today's catalogue data."""
    if not re.fullmatch(r"\d+", order_id):
        raise click.BadParameter(f"{order_id!r} is not an order id; list them with `monoprix orders`.")
    body = client.get(f"/api/order/v6/orders/{order_id}/decorated",
                      not_found=f"no order {order_id}; list them with `monoprix orders`.")
    order = ((body.get("entities") or {}).get("order") or {}).get(order_id) or {}
    items = order.get("items") or []
    products = decorate(client, [i["product"] for i in items])
    return [products.get(i["product"], {"id": i["product"], "name": None, "ref": None})
            | {"quantity": i.get("quantity")} for i in items]


# --------------------------------------------------------------------------- #
# Promotions and alternatives
# --------------------------------------------------------------------------- #
PROMOTIONS_PATH = "/api/webproductpagews/v6/product-pages/promotions"
# Folded forms (see `fold`): "sans" → "san".
STOPWORDS = {"a", "au", "aux", "de", "des", "du", "d", "en", "et", "la", "le", "les", "l", "pour", "san", "avec", "un",
             "une", "par"}
SUB_BRANDS = {"gourmet", "bio", "monoprix"}
# Extra one-word searches when the two-word query finds too few competitors.
FALLBACK_SEARCHES = 2
# Folded qualifiers never searched alone: "petit" finds petits pains for "champignon petit prix".
QUALIFIERS = {"petit", "grand", "pri", "nature", "blanc", "noir", "rouge", "vert", "extra", "fin", "doux", "frai",
              "classique", "original", "mini", "maxi", "format", "familial", "gro", "moyen", "nouveau", "recette",
              "saveur", "gout", "moment", "mon", "ma", "me", "notre", "special", "qualite", "superieure", "entier"}


def fold(word: str) -> str:
    """Comparable form of a word: lowercase, no accent, no elision, no plural mark."""
    # NFKD does not split the œ/æ ligatures.
    w = word.lower().replace("œ", "oe").replace("æ", "ae")
    w = unicodedata.normalize("NFKD", w).encode("ascii", "ignore").decode()
    w = re.sub(r"^[dl]'|[^a-z]", "", w.replace("’", "'"))
    return w[:-1] if len(w) > 3 and w[-1] in "sx" else w


def name_words(r: dict) -> list[str]:
    """Meaningful words of a product name, in order: no brand, sub-brand, size or stopword."""
    brand = {fold(w) for w in (r.get("brand") or "").split()}
    out = []
    for w in (r.get("name") or "").split(",")[0].split():
        f = fold(w)
        if f and not re.search(r"\d", w) and f not in brand and f not in SUB_BRANDS and f not in STOPWORDS and f not in out:
            out.append(f)
    return out


def search_query(r: dict) -> str:
    """A short generic query for a product's kind: 'Monoprix Pain de mie complet 550g' → 'Pain de mie'.

    The search engine matches every word, so a full product name finds only
    itself; two meaningful words find its competitors.
    """
    brand = {fold(w) for w in (r.get("brand") or "").split()}
    words = [w for w in (r.get("name") or "").split(",")[0].split() if not re.search(r"\d", w)]
    while words and (fold(words[0]) in brand or fold(words[0]) in SUB_BRANDS):
        words = words[1:]
    out, meaningful = [], 0
    for w in words:
        out.append(w)
        if fold(w) not in STOPWORDS:
            meaningful += 1
        if meaningful == 2:
            break
    return " ".join(out)


def alternatives(client: Monoprix, usual: dict, qty: int, query: str | None, limit: int) -> dict:
    """The usual product and same-unit competitors, each priced for the same amount of goods.

    Without `query`, a competitor must share two meaningful name words with
    the usual product (one for a one-word name); when that leaves fewer than
    three, each remaining word is searched alone and must appear in the name.
    Each competitor's quantity is the pack count closest to `qty` packs of the
    usual product; `with_promo` prices the quantity that triggers its offer
    when that is more.
    """
    ref_deal = deal(usual, qty)
    amount_needed = Decimal(usual["unit_amount"] or 0) * qty
    words = name_words(usual)
    first = query or search_query(usual)
    plans = [(first, None if query else min(2, len(words)), None)]
    found: dict[str, dict] = {}
    for q, need, word in plans:
        for c in search(client, q, limit):
            cw = set(name_words(c))
            if c["id"] == usual["id"] or c["id"] in found or c["unit"] != usual["unit"] or not c["available"] \
                    or not c["unit_amount"] or (need and len(cw & set(words)) < need) or (word and word not in cw):
                continue
            n = max(1, int((amount_needed / Decimal(c["unit_amount"])).to_integral_value(ROUND_HALF_UP))) \
                if amount_needed else qty
            d = deal(c, n)
            found[c["id"]] = c | {"deal": d, "with_promo": deal(c, d["deal_qty"]) if d["deal_qty"] > n else None,
                                  "shared_words": len(cw & set(words))}
        if q == first and not query and len(found) < 3:
            used = {fold(w) for w in first.split()}
            plans += [(w, None, w) for w in words if w not in used and w not in QUALIFIERS][:FALLBACK_SEARCHES]
    key = lambda r: Decimal((r["with_promo"] or r["deal"])["unit_net"] or "1e9")  # noqa: E731
    return {"usual": usual | {"deal": ref_deal}, "query": " | ".join(q for q, _, _ in plans),
            "alternatives": sorted(found.values(), key=key)}


def cheaper_on_promo(result: dict, top: int) -> list[dict]:
    """Promoted alternatives whose net unit price beats the usual product's."""
    usual_unit = Decimal(result["usual"]["deal"]["unit_net"] or "0")
    out = []
    for r in result["alternatives"]:
        d = r["with_promo"] or r["deal"]
        if r["promotions"] and d["unit_net"] and usual_unit and Decimal(d["unit_net"]) < usual_unit:
            saving = (usual_unit - Decimal(d["unit_net"])) * Decimal(r["unit_amount"]) * d["qty"]
            out.append(r | {"saving_vs_usual": str(saving.quantize(CENT, ROUND_HALF_UP))})
    return out[:top]


def promo_categories(body: dict) -> list[dict]:
    return [{"id": c.get("categoryId"), "name": c.get("name"), "count": c.get("productCount")}
            for c in (body.get("additionalPageInfo") or {}).get("categories") or []]


def cached(client: Monoprix, key: str, fetch):
    """`fetch()`, through `<cache>/promotions/<key>.json` while younger than PROMO_TTL."""
    slug = re.sub(r"[^\w-]", "_", key)  # Outside the f-string: a backslash there needs Python 3.12.
    path = client.cache_dir / "promotions" / f"{slug}.json" if client.cache_dir else None
    if path and not client.refresh:
        try:
            entry = jsonlib.loads(path.read_text())
            age = datetime.now(UTC) - datetime.fromisoformat(entry["fetched_at"])
            if age < PROMO_TTL:
                log.debug("%s from cache, %d min old", key, age.total_seconds() // 60)
                client.cache_age = max(client.cache_age or age, age)
                return entry["data"]
        except (OSError, ValueError, KeyError, TypeError) as e:
            log.debug("cache miss %s: %s", key, e)
    data = fetch()
    if path:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(jsonlib.dumps({"fetched_at": datetime.now(UTC).isoformat(), "data": data}))
            tmp.replace(path)
        except OSError as e:
            log.debug("cache not saved %s: %s", key, e)
    return data


def resolve_category(client: Monoprix, path: list[str]) -> tuple[str | None, list[dict]]:
    """Category id for a path of names or ids ('Pain et Viennoiserie' 'Pain de mie'), and its subcategories."""
    cat_id = None
    params = {"tag": "web", "maxPageSize": 1, "maxProductsToDecorate": 1, "includeAdditionalPageInfo": "true"}
    cats = cached(client, "tree-root", lambda: promo_categories(client.get(PROMOTIONS_PATH, params)))
    for part in path:
        exact = [c for c in cats if part in (c["id"], c["name"]) or part.lower() == (c["name"] or "").lower()]
        hits = exact or [c for c in cats if part.lower() in (c["name"] or "").lower()]
        if len(hits) != 1:
            names = ", ".join(f"{c['name']!r}" for c in (hits or cats))
            raise click.BadParameter(f"category {part!r} matches {len(hits)}; pick one of: {names}")
        cat_id = hits[0]["id"]
        cats = cached(client, f"tree-{cat_id}",
                      lambda cid=cat_id: promo_categories(client.get(PROMOTIONS_PATH, params | {"categoryId": cid})))
    return cat_id, cats


def promotions(client: Monoprix, category: str | None, favorites: bool) -> list[dict]:
    """Every product on offer in `category` (all when None), pulled whole so the cache can answer any filter."""
    params = {"categoryId": category} if category else {}
    if favorites:
        params["filters"] = "boolean=favoritesOnly"

    def pull() -> list[dict]:
        log.info("fetching every promotion%s (pages of %d, ~%.1f s apart)…",
                 " in this category" if category else "", BIG_PAGE, MIN_INTERVAL)
        rows = fetch_pages(client, PROMOTIONS_PATH, params, None, BIG_PAGE, FULL_MAX_PAGES)
        log.info("%d promotions", len(rows))
        return rows

    rows = cached(client, f"rows-{category or 'all'}{'-favorites' if favorites else ''}", pull)
    for r in rows:
        r["deal"] = best_deal(r)
    return rows


def deal_line(r: dict) -> str:
    return (f"{deal_text(r['deal'])}\t{r['name']}\t{euros(r['price'])}\t{promo_text(r)}"
            f"\t{r['ref']}")


# --------------------------------------------------------------------------- #
# Commands: habits, promotions, comparison
# --------------------------------------------------------------------------- #
@cli.command(epilog="\b\nExamples:\n  monoprix usual\n  monoprix usual --due\n  monoprix usual --due --horizon 3 --refs\n  monoprix add $(monoprix usual --due --refs) --yes")
@click.option("--due", is_flag=True, help="Only products whose usual interval since the last purchase has elapsed.")
@click.option("--horizon", type=int, default=0, show_default=True, help="With --due: also those due within N days.")
@click.option("--refs", is_flag=True, help="Print `REF:QTY` words for `monoprix add`.")
@JSON_OPT
@PRETTY_OPT
@click.pass_obj
def usual(client: Monoprix, due, horizon, refs, as_json, pretty):
    """What this account buys regularly: usual quantity, frequency, last purchase, due date, current offer."""
    rows = usual_products(client)
    if due:
        limit_day = (datetime.now(UTC) + timedelta(days=horizon)).date().isoformat()
        rows = [r for r in rows if r["due"] and r["due"] <= limit_day]
    rows.sort(key=lambda r: (r["due"] or "9999", (r["name"] or "").lower()))
    if refs:
        return click.echo(" ".join(f"{r['ref']}:{r['usual_quantity'] or 1}" for r in rows))
    if pretty:
        from rich.console import Console
        from rich.table import Table

        t = Table(title="Produits habituels")
        cells = [(str(r["usual_quantity"]), (r["frequency"] or "").lower(), (r["last_bought"] or "")[:10],
                  r["due"] or "", r["name"] or "", euros(r["price"]), promo_text(r), r["ref"]) for r in rows]
        for n, label in enumerate(["Qté", "Fréquence", "Dernier achat", "À racheter", "Produit", "Prix", "Promo", "Réf"]):
            t.add_column(label, min_width=max([len(label)] + [len(c[n]) for c in cells]))
        for c in cells:
            t.add_row(*c)
        return Console().print(t, crop=False)
    emit(rows, as_json, lambda rs: [click.echo(
        f"{r['usual_quantity']}×\t{(r['frequency'] or '').lower()}\tlast {(r['last_bought'] or '')[:10]}"
        f"\tdue {r['due'] or '?'}\t{r['name']}\t{euros(r['price'])}\t{promo_text(r)}\t{r['ref']}") for r in rs])


@cli.command(epilog="\b\nExamples:\n  monoprix orders\n  monoprix orders --json")
@click.option("--limit", type=int, default=None, help="Show at most N orders.")
@JSON_OPT
@PRETTY_OPT
@click.pass_obj
def orders(client: Monoprix, limit, as_json, pretty):
    """Past and pending orders, newest first."""
    rows = fetch_orders(client)[:limit]
    if pretty:
        from rich.console import Console
        from rich.table import Table

        t = Table(title="Commandes")
        cells = [((r["delivery"] or "")[:16].replace("T", " "), r["status"] or "", str(r["items"]), euros(r["total"]),
                  euros(r["savings"]), r["id"]) for r in rows]
        for n, label in enumerate(["Livraison", "Statut", "Articles", "Total", "Économies", "Commande"]):
            t.add_column(label, min_width=max([len(label)] + [len(c[n]) for c in cells]))
        for c in cells:
            t.add_row(*c)
        return Console().print(t, crop=False)
    emit(rows, as_json, lambda rs: [click.echo(
        f"{r['delivery']}\t{r['status']}\t{r['items']} items\t{euros(r['total'])}\t{r['id']}") for r in rs])


@cli.command(epilog="\b\nExamples:\n  monoprix order 1000000000001\n  monoprix order 1000000000001 --refs\n  monoprix add $(monoprix order 1000000000001 --refs) --yes")
@click.argument("order_id")
@click.option("--refs", is_flag=True, help="Print `REF:QTY` words for `monoprix add` (re-order).")
@JSON_OPT
@click.pass_obj
def order(client: Monoprix, order_id, refs, as_json):
    """The products of one order, with today's price and offers."""
    rows = order_lines(client, order_id)
    if refs:
        return click.echo(" ".join(f"{r['ref']}:{r['quantity']}" for r in rows if r.get("ref") and r.get("available")))
    emit(rows, as_json, lambda rs: [click.echo(f"{r['quantity']}×\t{product_line(r)}") for r in rs])


@cli.command(epilog="\b\nExamples:\n  monoprix history\n  monoprix history --json")
@click.option("--limit", type=int, default=None, help="Show at most N products.")
@JSON_OPT
@click.pass_obj
def history(client: Monoprix, limit, as_json):
    """Every product ever ordered: in how many orders, total and average quantity, last order date."""
    stats: dict[str, dict] = {}
    for o in fetch_orders(client):
        if o["status"] in ("CANCELLED",):
            continue
        for line in order_lines(client, o["id"]):
            s = stats.setdefault(line["id"], line | {"orders": 0, "total_quantity": 0, "last_order": o["delivery"]})
            s["orders"] += 1
            s["total_quantity"] += line["quantity"] or 0
    rows = sorted(stats.values(), key=lambda r: (-r["orders"], -r["total_quantity"], (r["name"] or "").lower()))[:limit]
    for r in rows:
        r["avg_quantity"] = round(r["total_quantity"] / r["orders"], 1)
        r.pop("quantity", None)
    emit(rows, as_json, lambda rs: [click.echo(
        f"{r['orders']} orders\t{r['total_quantity']} total\tavg {r['avg_quantity']}\tlast {(r['last_order'] or '')[:10]}"
        f"\t{r['name']}\t{euros(r['price'])}\t{promo_text(r)}\t{r['ref']}") for r in rs])


@cli.command("promotions", epilog="\b\nExamples:\n  monoprix promotions --categories\n  monoprix promotions --category 'Pain et Viennoiserie' --categories\n  monoprix promotions --category 'Pain et Viennoiserie' --category 'Pain de mie'\n  monoprix promotions --favorites\n  monoprix promotions --category Epicerie --best --limit 20 --json\n  monoprix promotions --best --min-saving 40\n  monoprix promotions --category Bébé --kind lot --refresh")
@click.option("--category", "category_path", multiple=True,
              help="Category name or id; repeat to go down the tree (names from --categories).")
@click.option("--categories", "list_categories", is_flag=True, help="List the (sub)categories with their promotion counts.")
@click.option("--favorites", is_flag=True, help="Only products among this account's favourites.")
@click.option("--kind", type=click.Choice(["immediate", "lot", "cashback"]), help="immediate: price cut; lot: 2nd at -x% / x+1 free; cashback: M+ wallet.")
@click.option("--match", help="Keep products whose name contains this text (client-side).")
@click.option("--best", is_flag=True, help="Sort by saving percentage, biggest first.")
@click.option("--min-saving", type=click.IntRange(0, 100), help="Keep offers saving at least N% (net, at deal quantity).")
@click.option("--all", "everything", is_flag=True, help="Every matching product, no --limit.")
@click.option("--refresh", is_flag=True, help="Re-pull from the site instead of the cache (fresh for PROMO_TTL, 6 h).")
@click.option("--limit", type=click.IntRange(1), default=50, show_default=True, help="Show at most N products.")
@JSON_OPT
@PRETTY_OPT
@click.pass_obj
def promotions_cmd(client: Monoprix, category_path, list_categories, favorites, kind, match, best, min_saving,
                   everything, refresh, limit, as_json, pretty):
    """Products on offer now, each with what its offer really costs (till and M+ cashback).

    Pulled whole per category and cached on disk, so further filters cost no request.
    """
    client.refresh = refresh
    cat_id, subcats = resolve_category(client, list(category_path))
    if list_categories:
        return emit(subcats, as_json, lambda cs: [click.echo(f"{c['count']}\t{c['name']}\t{c['id']}") for c in cs])
    rows = promotions(client, cat_id, favorites)
    if client.cache_age is not None:
        log.info("from cache (%d min old; --refresh to re-pull)", client.cache_age.total_seconds() // 60)
    kinds = {"immediate": ("immediate_pct", "immediate_eur"), "lot": ("nth_off", "free"),
             "cashback": ("cashback_pct", "cashback_nth", "cashback_fixed")}
    if kind:
        rows = [r for r in rows if any(p["kind"] in kinds[kind] for p in r["promotions"])]
    if match:
        rows = [r for r in rows if match.lower() in (r["name"] or "").lower()]
    if min_saving is not None:
        rows = [r for r in rows if r["deal"]["saving_pct"] >= min_saving]
    if best:
        rows.sort(key=lambda r: (-r["deal"]["saving_pct"], r["name"] or ""))
    if not everything:
        rows = rows[:limit]
    if pretty:
        return pretty_deals(rows, "Promotions")
    emit(rows, as_json, lambda rs: [click.echo(deal_line(r)) for r in rs])


def pretty_deals(rows: list[dict], title: str) -> None:
    from rich.console import Console
    from rich.table import Table

    t = Table(title=title)
    cells = [(f"-{r['deal']['saving_pct']}%", f"{r['deal']['qty']}× {r['deal']['net']} €",
              f"{r['deal']['unit_net']}/{r['unit']}" if r["deal"]["unit_net"] else "", r["name"] or "",
              promo_text(r), r["ref"]) for r in rows]
    for n, label in enumerate(["Remise", "Net", "€/unité net", "Produit", "Offre", "Réf"]):
        t.add_column(label, min_width=max([len(label)] + [len(c[n]) for c in cells]), justify="right" if n < 3 else "left")
    for c in cells:
        t.add_row(*c)
    Console().print(t, crop=False)


@cli.command(epilog="\b\nExamples:\n  monoprix compare MPX_875909\n  monoprix compare MPX_875909 --qty 2 --query 'lait demi écrémé'\n  monoprix compare MPX_875909 --json")
@click.argument("product")
@click.option("--qty", type=int, help="Packs of this product you would buy (default: your usual quantity, else 1).")
@click.option("--query", help="Search used to find competitors (default: two words of the name).")
@click.option("--limit", type=click.IntRange(1, 100), default=30, show_default=True, help="Search results to consider.")
@JSON_OPT
@click.pass_obj
def compare(client: Monoprix, product, qty, query, limit, as_json):
    """Price a product against same-unit competitors for the same amount, offers and cashback included."""
    pid = resolve_product_id(client, product)
    base = decorate(client, [pid])[pid]
    res = alternatives(client, base, qty or base["usual_quantity"] or 1, query, limit)

    def render(r):
        u = r["usual"]
        click.echo(f"usual\t{deal_text(u['deal'])}\t{u['name']}\t{promo_text(u)}\t{u['ref']}")
        click.echo(f"# query: {r['query']}")
        for a in r["alternatives"]:
            promo = f"\tor {deal_text(a['with_promo'])}" if a["with_promo"] else ""
            click.echo(f"{deal_text(a['deal'])}{promo}\t{a['name']}\t{promo_text(a)}\t{a['ref']}")
    emit(res, as_json, render)


@cli.command(epilog="\b\nExamples:\n  monoprix deals\n  monoprix deals --due --horizon 3\n  monoprix deals MPX_875909 MPX_2008202 --json")
@click.option("--due", is_flag=True, help="Only usual products due for re-purchase.")
@click.option("--horizon", type=int, default=0, show_default=True, help="With --due: also those due within N days.")
@click.argument("refs", nargs=-1)
@click.option("--top", type=int, default=3, show_default=True, help="Cheaper promoted alternatives kept per product.")
@click.option("--limit", type=click.IntRange(1, 100), default=24, show_default=True, help="Search results considered per product.")
@JSON_OPT
@click.pass_obj
def deals(client: Monoprix, due, horizon, refs, top, limit, as_json):
    """For each usual product (or each REF given): its own offer, and promoted competitors that end up cheaper."""
    if refs:
        ids = [resolve_product_id(client, r) for r in refs]
        products = decorate(client, ids)
        items = [products[i] for i in ids if i in products]
    else:
        items = usual_products(client)
        if due:
            limit_day = (datetime.now(UTC) + timedelta(days=horizon)).date().isoformat()
            items = [r for r in items if r.get("due") and r["due"] <= limit_day]
    out = []
    log.info("checking %d products, ~%.0f s (catalogue calls are spaced %.1f s apart)",
             len(items), len(items) * 1.3 * MIN_INTERVAL, MIN_INTERVAL)
    for it in items:
        qty = it.get("usual_quantity") or 1
        res = alternatives(client, it, qty, None, limit)
        own = res["usual"]["deal"]
        own_promo = deal(it, own["deal_qty"]) if it["promotions"] and own["deal_qty"] > qty else None
        cheaper = cheaper_on_promo(res, top)
        if it["promotions"] or cheaper:
            out.append({"usual": res["usual"] | {"with_promo": own_promo}, "query": res["query"], "cheaper": cheaper})
    log.info("%d of %d products have an offer worth a look", len(out), len(items))

    def render(rows):
        for r in rows:
            u = r["usual"]
            line = f"usual\t{u['deal']['qty']}× {u['name']}\t{deal_text(u['deal'])}\t{promo_text(u)}\t{u['ref']}"
            if u["with_promo"]:
                line += f"\tor {deal_text(u['with_promo'])}"
            click.echo(line)
            for a in r["cheaper"]:
                d = a["with_promo"] or a["deal"]
                click.echo(f"  cheaper\t-{a['saving_vs_usual']} €\t{d['qty']}× {a['name']}\t{deal_text(d)}"
                           f"\t{promo_text(a)}\t{a['ref']}")
    emit(out, as_json, render)


if __name__ == "__main__":
    cli()
