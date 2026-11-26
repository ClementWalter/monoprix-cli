#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "click==8.3.3",
#     "curl_cffi==0.13.0",
#     "pycryptodome==3.23.0",
#     "rich==14.2.0",
#     "pytest==9.1.1",
# ]
#
# [tool.uv]
# exclude-newer = "2026-10-27T00:00:00Z"
# ///
"""Offline tests for monoprix-cli: cookie decryption, normalization, cart deltas, CLI output.

HTTP goes through a stub session answering trimmed, synthetic payload shapes.
"""

import hashlib
import importlib.machinery
import importlib.util
import json
import sqlite3
import sys
from pathlib import Path
from urllib.parse import urlparse

import click
import pytest
from click.testing import CliRunner
from Crypto.Cipher import AES

KEY = hashlib.pbkdf2_hmac("sha1", b"synthetic-secret", b"saltysalt", 1003, 16)
MILK = "00000000-0000-0000-0000-000000000001"
EGGS = "00000000-0000-0000-0000-000000000002"


@pytest.fixture(scope="module")
def m():
    path = Path(__file__).resolve().parents[1] / "monoprix_cli.py"
    loader = importlib.machinery.SourceFileLoader("monoprix_cli", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def encrypt(value: str, host: str | None) -> bytes:
    """A Chromium v10 cookie; `host` set means DB version >= 24 (sha256(host) prefix)."""
    plain = (hashlib.sha256(host.encode()).digest() if host else b"") + value.encode()
    pad = 16 - len(plain) % 16
    return b"v10" + AES.new(KEY, AES.MODE_CBC, iv=b" " * 16).encrypt(plain + bytes([pad]) * pad)


def cookie_store(path: Path, rows: list[tuple[str, str, bytes, int]], version: int = 24) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE meta (key TEXT, value TEXT)")
    con.execute("INSERT INTO meta VALUES ('version', ?)", (str(version),))
    con.execute("CREATE TABLE cookies (host_key TEXT, name TEXT, encrypted_value BLOB, value TEXT, last_access_utc INT)")
    con.executemany("INSERT INTO cookies VALUES (?, ?, ?, '', ?)", rows)
    con.commit()
    con.close()
    return path


# --------------------------------------------------------------------------- #
# Stub HTTP
# --------------------------------------------------------------------------- #
class Resp:
    def __init__(self, status, body, headers=None):
        self.status_code = status
        self.headers = headers or {}
        self.text = body if isinstance(body, str) else json.dumps(body)
        self.content = self.text.encode()

    def json(self):
        return json.loads(self.text)


class StubCookies(dict):
    def set(self, name, value, domain=None):
        self[name] = value


class StubSession:
    """Answers by (method, path); records every call as (method, path, params, json)."""

    def __init__(self, routes: dict):
        self.routes = routes
        self.headers: dict = {}
        self.cookies = StubCookies()
        self.calls: list = []

    def request(self, method, url, params=None, json=None, headers=None, **kw):
        path = urlparse(url).path
        self.calls.append((method, path, dict(params or {}), json, dict(headers or {})))
        answer = self.routes[(method, path)]
        return answer(params or {}, json) if callable(answer) else answer


def home(logged_in=True):
    state = {"session": {"isLoggedIn": logged_in, "csrf": {"token": "csrf-123"},
                         "metadata": {"customerId": "cust-1"}}}
    return Resp(200, f"<script>window.__INITIAL_STATE__ = {json.dumps(state)};</script>")


def product(pid, ref, name, price="1.00", available=True, promos=None, in_cart=0):
    return {"productId": pid, "retailerProductId": ref, "name": name, "brand": "Monoprix",
            "packSizeDescription": "1L", "price": {"amount": price, "currency": "EUR"},
            "unitPrice": {"price": {"amount": price, "currency": "EUR"}, "unitName": "PER_LITRE"},
            "available": available, "quantityInBasket": in_cart,
            "promotions": [{"description": d} for d in promos or []]}


MILK_P = product(MILK, "MPX_1", "Lait demi-écrémé 1L", "1.10", promos=["-50% sur le 2ème"])
EGGS_P = product(EGGS, "MPX_2", "Œufs x6", "2.50")


def cart_body(items):
    return {"items": [{"productId": pid, "quantity": q, "price": {"amount": "1.00", "currency": "EUR"},
                       "totalPrices": {"finalPrice": {"amount": f"{q}.00", "currency": "EUR"}}} for pid, q in items],
            "totals": {"itemPriceAfterPromos": {"amount": "3.00", "currency": "EUR"},
                       "savingsPrice": {"amount": "0.00", "currency": "EUR"}},
            "activeCheckoutGroup": {"minimumCheckoutThreshold": {"amount": "60.00", "currency": "EUR"},
                                    "canCheckout": False, "checkoutRestrictions": ["NOT_REACHED_THRESHOLD"]}}


def bop_route(params, _):
    known = {"MPX_1": MILK_P, "MPX_2": EGGS_P}
    ref = params["retailerProductId"]
    if ref not in known:
        return Resp(404, {"message": "Decorated product cannot be found"})
    return Resp(200, {"product": known[ref], "bopData": {"detailedDescription": "<p>Bon   lait</p>",
                                                         "fields": [{"title": "ingredients", "content": "Lait"}]}})


@pytest.fixture
def stub():
    return StubSession({
        ("GET", "/"): home(),
        ("GET", "/api/cart/v1/carts/active"): Resp(200, cart_body([(MILK, 1)])),
        ("PUT", "/api/webproductpagews/v6/products"): lambda _, ids: Resp(
            200, {"products": [p for p in (MILK_P, EGGS_P) if p["productId"] in ids]}),
        ("POST", "/api/cart/v1/carts/active/apply-quantity"): Resp(200, {"basketUpdateResult": {}}),
        ("GET", "/api/webproductpagews/v5/products/bop"): bop_route,
        ("GET", "/api/webproductpagews/v6/product-pages/search"): lambda params, _: Resp(200, {
            "productGroups": [{"type": "favorite", "decoratedProducts": [MILK_P]},
                              {"type": "cluster", "decoratedProducts": [MILK_P, EGGS_P]}],
            "metadata": {}}),
        ("GET", "/api/webproductpagews/v5/product-pages/regulars"): Resp(200, {
            "productGroups": [{"type": "regular", "products": [{"productId": EGGS, "product": EGGS_P}]},
                              {"type": "favorite", "products": [{"productId": MILK, "product": MILK_P}]}]}),
        ("GET", "/api/customer/v3/customers/current"): Resp(200, {"customerId": "cust-1",
                                                                  "details": {"fullName": "Someone Example"}}),
    })


@pytest.fixture
def invoke(m, stub, monkeypatch):
    """Invoke the CLI with the stub session and a cookie from the environment."""
    monkeypatch.setenv("MONOPRIX_COOKIE", "global_sid=sid-123; aws-waf-token=tok")
    cls = m.Monoprix
    monkeypatch.setattr(m, "Monoprix", lambda: cls(stub))
    return lambda *args: CliRunner().invoke(m.cli, list(args))


# --------------------------------------------------------------------------- #
# Browser cookies
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("hashed", [True, False])
def test_decrypt_cookie_round_trips(m, hashed):
    enc = encrypt("sid-123", "courses.monoprix.fr" if hashed else None)
    assert m.decrypt_cookie(enc, KEY, hashed) == "sid-123"


def test_browser_sessions_reads_the_jar(m, tmp_path, monkeypatch):
    monkeypatch.setattr(m, "keychain_key", lambda service: KEY)
    cookie_store(tmp_path / "Library/Application Support/Dia/User Data/Default/Cookies", [
        (".courses.monoprix.fr", "global_sid", encrypt("sid-123", ".courses.monoprix.fr"), 10),
        (".courses.monoprix.fr", "aws-waf-token", encrypt("tok", ".courses.monoprix.fr"), 10),
        ("sso.monoprix.fr", "__Host-SESSION", encrypt("other", "sso.monoprix.fr"), 10),
    ])
    assert next(m.browser_sessions(tmp_path)) == ("dia:Default", {"global_sid": "sid-123", "aws-waf-token": "tok"})


def test_browser_without_session_never_asks_keychain(m, tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(m, "keychain_key", lambda service: asked.append(service) or KEY)
    cookie_store(tmp_path / "Library/Application Support/Google/Chrome/Default/Cookies", [
        (".courses.monoprix.fr", "aws-waf-token", encrypt("tok", ".courses.monoprix.fr"), 10)])
    list(m.browser_sessions(tmp_path))
    assert asked == []


def test_freshest_browser_wins(m, tmp_path, monkeypatch):
    monkeypatch.setattr(m, "keychain_key", lambda service: KEY)
    for root, sid, last in [("Google/Chrome", "old", 5), ("Dia/User Data", "new", 50)]:
        cookie_store(tmp_path / f"Library/Application Support/{root}/Default/Cookies",
                     [("courses.monoprix.fr", "global_sid", encrypt(sid, "courses.monoprix.fr"), last)])
    assert next(m.browser_sessions(tmp_path))[1]["global_sid"] == "new"


def test_parse_cookie_header(m):
    assert m.parse_cookie_header("global_sid=a=b; x=1") == {"global_sid": "a=b", "x": "1"}


# --------------------------------------------------------------------------- #
# Parsing and normalization
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("value,expected", [
    ("MPX_875909", "MPX_875909"),
    ("mpx_875909", "MPX_875909"),
    ("875909", "MPX_875909"),
    ("https://courses.monoprix.fr/products/monoprix-lait/MPX_875909", "MPX_875909"),
    ("https://courses.monoprix.fr/products/MPX_875909?x=1", "MPX_875909"),
    ("lait", None),
])
def test_resolve_ref(m, value, expected):
    assert m.resolve_ref(value) == expected


@pytest.mark.parametrize("spec,expected", [
    ("MPX_1", ("MPX_1", 1)),
    ("MPX_1:3", ("MPX_1", 3)),
    ("https://courses.monoprix.fr/products/MPX_1", ("https://courses.monoprix.fr/products/MPX_1", 1)),
    ("https://courses.monoprix.fr/products/MPX_1:2", ("https://courses.monoprix.fr/products/MPX_1", 2)),
])
def test_parse_item(m, spec, expected):
    assert m.parse_item(spec) == expected


def test_normalize_product_unit(m):
    assert m.normalize_product(MILK_P)["unit"] == "litre"


def test_normalize_product_promotions(m):
    assert m.normalize_product(MILK_P)["promotions"] == ["-50% sur le 2ème"]


def test_page_products_deduplicates_across_groups(m):
    body = {"productGroups": [{"type": "favorite", "decoratedProducts": [MILK_P]},
                              {"type": "cluster", "decoratedProducts": [MILK_P, EGGS_P]}]}
    assert [p["ref"] for p in m.page_products(body)] == ["MPX_1", "MPX_2"]


def test_page_products_reads_nested_product_groups(m):
    body = {"productGroups": [{"type": "regular", "products": [{"productId": EGGS, "product": EGGS_P}]}]}
    assert m.page_products(body)[0]["name"] == "Œufs x6"


def test_fetch_pages_follows_tokens(m, stub):
    pages = {None: {"productGroups": [{"decoratedProducts": [MILK_P]}], "metadata": {"nextPageToken": "t2"}},
             "t2": {"productGroups": [{"decoratedProducts": [EGGS_P]}], "metadata": {}}}
    stub.routes[("GET", "/x")] = lambda params, _: Resp(200, pages[params.get("pageToken")])
    client = m.Monoprix(stub)
    client._loaded = True
    assert [p["ref"] for p in m.fetch_pages(client, "/x", {}, None)] == ["MPX_1", "MPX_2"]


def test_fetch_pages_fails_loudly_at_page_cap(m, stub, monkeypatch):
    monkeypatch.setattr(m, "MAX_PAGES", 2)
    stub.routes[("GET", "/x")] = lambda params, _: Resp(200, {"productGroups": [], "metadata": {"nextPageToken": "again"}})
    client = m.Monoprix(stub)
    client._loaded = True
    with pytest.raises(click.ClickException, match="More than 2 pages"):
        m.fetch_pages(client, "/x", {}, None)


def test_normalize_cart_counts_items(m):
    cart = m.normalize_cart(cart_body([(MILK, 2), (EGGS, 1)]), {})
    assert cart["count"] == 3


# --------------------------------------------------------------------------- #
# Session and errors
# --------------------------------------------------------------------------- #
def test_signed_out_session_is_an_error(m, stub):
    stub.routes[("GET", "/")] = home(logged_in=False)
    client = m.Monoprix(stub)
    client._loaded = True
    with pytest.raises(click.ClickException, match="signed out or expired"):
        client.session_state()


def test_waf_challenge_names_the_fix(m, stub):
    stub.routes[("GET", "/api/cart/v1/carts/active")] = Resp(202, "<html>", {"x-amzn-waf-action": "challenge"})
    client = m.Monoprix(stub)
    client._loaded = True
    with pytest.raises(click.ClickException, match="anti-bot shield wants a fresh token"):
        client.get("/api/cart/v1/carts/active")


def test_writes_carry_the_csrf_token(invoke, stub):
    invoke("add", "MPX_2", "--yes")
    post = next(c for c in stub.calls if c[0] == "POST")
    assert post[4]["x-csrf-token"] == "csrf-123"


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def test_whoami_json(invoke):
    assert json.loads(invoke("whoami", "--json").output)["name"] == "Someone Example"


def test_search_json_is_a_list_for_one_term(invoke):
    assert [p["ref"] for p in json.loads(invoke("search", "lait", "--json").output)] == ["MPX_1", "MPX_2"]


def test_search_json_is_keyed_by_term_for_several(invoke):
    assert sorted(json.loads(invoke("search", "lait", "oeufs", "--json").output)) == ["lait", "oeufs"]


def test_search_limit(invoke):
    assert len(json.loads(invoke("search", "lait", "--limit", "1", "--json").output)) == 1


def test_product_strips_html(invoke):
    assert "description: Bon lait" in invoke("product", "MPX_1").output


def test_product_unknown_ref(invoke):
    assert "no product MPX_9" in invoke("product", "MPX_9").output


def test_regulars_match_is_client_side(invoke):
    assert [p["ref"] for p in json.loads(invoke("regulars", "--match", "œufs", "--json").output)] == ["MPX_2"]


def test_cart_json(invoke):
    assert json.loads(invoke("cart", "--json").output)["items"][0]["name"] == "Lait demi-écrémé 1L"


def test_add_dry_run_sends_nothing(invoke, stub):
    invoke("add", "MPX_2:2")
    assert not [c for c in stub.calls if c[0] == "POST"]


def test_add_posts_a_delta(invoke, stub):
    invoke("add", "MPX_1:2", "--yes")
    assert next(c[3] for c in stub.calls if c[0] == "POST") == [{"productId": MILK, "quantity": 2}]


def test_set_posts_the_difference(invoke, stub):
    invoke("set", "MPX_1:3", "--yes")
    assert next(c[3] for c in stub.calls if c[0] == "POST") == [{"productId": MILK, "quantity": 2}]


def test_remove_posts_minus_current(invoke, stub):
    invoke("remove", "MPX_1", "--yes")
    assert next(c[3] for c in stub.calls if c[0] == "POST") == [{"productId": MILK, "quantity": -1}]


def test_set_requires_quantity(invoke):
    assert "needs a quantity" in invoke("set", "MPX_1").output


def test_add_refuses_unavailable(invoke, stub):
    stub.routes[("PUT", "/api/webproductpagews/v6/products")] = Resp(
        200, {"products": [product(EGGS, "MPX_2", "Œufs x6", available=False)]})
    assert "Unavailable" in invoke("add", "MPX_2", "--yes").output


def test_add_json_reports_plan(invoke):
    assert json.loads(invoke("add", "MPX_2", "--json").output)["changes"][0]["after"] == 1


def test_clear_empty_cart(invoke, stub):
    stub.routes[("GET", "/api/cart/v1/carts/active")] = Resp(200, cart_body([]))
    assert "already empty" in invoke("clear", "--yes").output


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", *sys.argv[1:]]))
