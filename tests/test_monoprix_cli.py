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
import os
import sqlite3
import sys
from decimal import Decimal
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
    os.environ["MONOPRIX_MIN_INTERVAL"] = "0"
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
def invoke(m, stub, monkeypatch, tmp_path):
    """Invoke the CLI with the stub session, a cookie from the environment and a temp ref cache."""
    monkeypatch.setenv("MONOPRIX_COOKIE", "global_sid=sid-123; aws-waf-token=tok")
    monkeypatch.setattr(m, "CACHE_DIR", tmp_path)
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
    assert m.normalize_product(MILK_P)["promotions"][0]["kind"] == "nth_off"


def test_normalize_product_unit_amount(m):
    assert m.normalize_product(product(MILK, "MPX_1", "Lait 6x1L", "6.48") | {
        "unitPrice": {"price": {"amount": "1.08"}, "unitName": "PER_LITRE"}})["unit_amount"] == "6.000"


def test_normalize_product_usual_quantity(m):
    assert m.normalize_product(MILK_P | {"regular": {"quantity": 2, "frequency": "WEEKLY"}})["usual_quantity"] == 2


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
    with pytest.raises(click.ClickException, match="Wait ~6 minutes"):
        client.get("/api/cart/v1/carts/active")


def test_search_is_memoized(m, stub):
    client = m.Monoprix(stub)
    client._loaded = True
    m.search(client, "lait", 5)
    m.search(client, "Lait", 5)
    assert len([c for c in stub.calls if c[1].endswith("/search")]) == 1


def test_only_catalogue_is_paced(m, stub, monkeypatch):
    monkeypatch.setattr(m, "MIN_INTERVAL", 60)
    client = m.Monoprix(stub)
    client._loaded = True
    client.get("/api/cart/v1/carts/active")
    client.get("/api/cart/v1/carts/active")
    assert client._last == 0.0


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


def bop_calls(stub):
    return [c for c in stub.calls if c[1].endswith("/products/bop")]


def test_add_saves_refs_to_the_cache(m, invoke):
    invoke("add", "MPX_1")
    assert json.loads((m.CACHE_DIR / "refs.json").read_text())["MPX_1"] == MILK


def test_add_uses_cached_refs_without_bop(m, invoke, stub):
    (m.CACHE_DIR / "refs.json").write_text(json.dumps({"MPX_1": MILK}))
    invoke("add", "MPX_1")
    assert bop_calls(stub) == []


def test_search_fills_the_cache(m, invoke):
    invoke("search", "lait")
    assert json.loads((m.CACHE_DIR / "refs.json").read_text())["MPX_1"] == MILK


def test_no_cache_ignores_cached_refs(m, invoke, stub):
    (m.CACHE_DIR / "refs.json").write_text(json.dumps({"MPX_1": MILK}))
    invoke("--no-cache", "add", "MPX_1")
    assert len(bop_calls(stub)) == 1


def test_corrupt_cache_is_ignored(m, invoke):
    (m.CACHE_DIR / "refs.json").write_text("not json")
    assert invoke("add", "MPX_1").exit_code == 0


def test_clear_empty_cart(invoke, stub):
    stub.routes[("GET", "/api/cart/v1/carts/active")] = Resp(200, cart_body([]))
    assert "already empty" in invoke("clear", "--yes").output


# --------------------------------------------------------------------------- #
# Promotions engine
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text,kind", [
    ("-50% sur le 2ème produit - Cliquez ici pour composer votre lot", "nth_off"),
    ("2 +1 offert - Cliquez ici pour composer votre lot", "free"),
    ("30% cagnottés", "cashback_pct"),
    ("-34%  cagnottés", "cashback_pct"),
    ("50% cagnotté sur le 2ème produit - Cliquez ici", "cashback_nth"),
    ("Rien que pour vous : 0,60€ cagnottés dès 1 produit - Cliquez ici", "cashback_fixed"),
    ("-30% remise immédiate", "immediate_pct"),
    ("Promo anti-gaspi: -30% de remise immédiate", "immediate_pct"),
    ("-5€", "immediate_eur"),
    ("Offre du moment", "other"),
])
def test_parse_promotion_kind(m, text, kind):
    assert m.parse_promotion({"description": text})["kind"] == kind


def test_parse_promotion_drops_call_to_action(m):
    assert m.parse_promotion({"description": "2 +1 offert - Cliquez ici"})["text"] == "2 +1 offert"


def test_parse_promotion_decimal_comma(m):
    assert m.parse_promotion({"description": "Rien que pour vous : 0,60€ cagnottés dès 1 produit"})["eur"] == "0.60"


@pytest.fixture
def promo(m):
    def make(price, texts, promo_price=None, unit_price=None):
        return {"price": price, "promo_price": promo_price, "unit": "1kg",
                "unit_amount": str((Decimal(price) / Decimal(unit_price)).quantize(Decimal("0.001"))) if unit_price else None,
                "promotions": [m.parse_promotion({"description": t}) for t in texts]}
    return make


@pytest.mark.parametrize("texts,qty,net", [
    (["-50% sur le 2ème produit"], 1, "2.00"),
    (["-50% sur le 2ème produit"], 2, "3.00"),
    (["-50% sur le 2ème produit"], 3, "5.00"),
    (["2 +1 offert"], 3, "4.00"),
    (["2 +1 offert"], 2, "4.00"),
    (["30% cagnottés"], 1, "1.40"),
    (["50% cagnotté sur le 2ème produit"], 2, "3.00"),
    (["Rien que pour vous : 0,60€ cagnottés dès 1 produit"], 2, "3.40"),
    (["-25% remise immédiate"], 2, "3.00"),
    (["-1€"], 2, "2.00"),
    ([], 2, "4.00"),
])
def test_deal_net(m, promo, texts, qty, net):
    assert m.deal(promo("2.00", texts), qty)["net"] == net


def test_deal_promo_price_wins(m, promo):
    assert m.deal(promo("3.69", ["-30% remise immédiate"], promo_price="2.58"), 1)["net"] == "2.58"


def test_deal_cashback_apart_from_till(m, promo):
    assert m.deal(promo("2.00", ["30% cagnottés"]), 1)["cost"] == "2.00"


def test_deal_unit_net(m, promo):
    assert m.deal(promo("2.00", ["-50% sur le 2ème produit"], unit_price="4.00"), 2)["unit_net"] == "3.00"


@pytest.mark.parametrize("texts,deal_qty", [(["-50% sur le 2ème produit"], 2), (["2 +1 offert"], 3), ([], 1)])
def test_deal_qty(m, promo, texts, deal_qty):
    assert m.deal(promo("2.00", texts), 1)["deal_qty"] == deal_qty


@pytest.mark.parametrize("promo_json,flag", [
    ({"description": "Promo anti-gaspi: -30% de remise immédiate", "retailerPromotionId": "FLASH-SALE-0000"}, True),
    ({"description": "-30% de remise immédiate", "retailerPromotionId": "FLASH-SALE-0000"}, True),
    ({"description": "-30% remise immédiate", "retailerPromotionId": "9000000000_france_1"}, False),
])
def test_parse_promotion_flags_anti_gaspi(m, promo_json, flag):
    assert m.parse_promotion(promo_json)["anti_gaspi"] is flag


def test_deal_anti_gaspi_uses_promo_price(m, promo):
    assert m.deal(promo("3.09", ["Promo anti-gaspi: -30% de remise immédiate"], promo_price="2.16"), 1)["net"] == "2.16"


def test_deal_counts_a_duplicated_offer_once(m, promo):
    assert m.deal(promo("2.00", ["30% cagnottés", "30% cagnottés"]), 1)["net"] == "1.40"


def test_deal_keeps_only_the_cheapest_offer(m, promo):
    assert m.deal(promo("4.95", ["-34%  cagnottés", "50% cagnotté sur le 2ème produit"]), 2)["net"] == "6.53"


def test_deal_names_the_offer_kept(m, promo):
    assert m.deal(promo("4.95", ["-34%  cagnottés", "50% cagnotté sur le 2ème produit"]), 2)["offer"] == "-34%  cagnottés"


def test_deal_tie_points_to_the_best_offer(m, promo):
    assert m.deal(promo("2.00", ["-50% sur le 2ème produit", "2 +1 offert"]), 1)["deal_qty"] == 3


def test_deal_other_offer_drops_promo_price(m, promo):
    assert m.deal(promo("3.00", ["-10% remise immédiate", "50% cagnottés"], promo_price="2.70"), 1)["net"] == "1.50"


@pytest.mark.parametrize("texts,deal_qty", [
    (["30% cagnottés", "-50% sur le 2ème produit"], 1),
    (["-60% sur le 2ème produit", "10% cagnottés"], 2),
])
def test_best_deal_prices_the_best_offer_at_its_trigger(m, promo, texts, deal_qty):
    assert m.best_deal(promo("2.00", texts))["deal_qty"] == deal_qty


def test_deal_text(m, promo):
    assert m.deal_text(m.deal(promo("2.00", ["-50% sur le 2ème produit"], unit_price="4.00"), 2)) == \
        "2× 3.00 € net (-25%), 3.00 €/1kg"


# --------------------------------------------------------------------------- #
# Habits and alternatives
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name,brand,query", [
    ("Monoprix Pain de mie complet 550g", "Monoprix", "Pain de mie"),
    ("Monoprix Gourmet Café Moulu Du Costa Rica, Aromatique", "Monoprix", "Café Moulu"),
    ("Monoprix Yaourt à la Grecque Nature 450g", "Monoprix", "Yaourt à la Grecque"),
    ("Monoprix Endive x5", "Monoprix", "Endive"),
    ("Lotus Papier Toilette Xxl x6", "Lotus", "Papier Toilette"),
])
def test_search_query(m, name, brand, query):
    assert m.search_query({"name": name, "brand": brand}) == query


def test_name_words_fold_accents_and_plurals(m):
    assert m.name_words({"name": "Monoprix Œufs Frais Élevés", "brand": "Monoprix"}) == ["oeuf", "frai", "eleve"]


@pytest.mark.parametrize("freq,due", [("WEEKLY", "2026-01-08"), ("FORTNIGHTLY", "2026-01-15"), ("MONTHLY", "2026-01-31"),
                                      ("UNKNOWN", None)])
def test_due_date(m, freq, due):
    assert m.due_date({"frequency": freq, "last_bought": "2026-01-01T10:00:00Z"}) == due


HARRYS = product("00000000-0000-0000-0000-000000000003", "MPX_3", "Harrys Pain de mie nature 500g", "2.00",
                 promos=["-50% sur le 2ème produit"]) | {
    "unitPrice": {"price": {"amount": "4.00"}, "unitName": "PER_1KG"}}
USUAL_BREAD = product("00000000-0000-0000-0000-000000000004", "MPX_4", "Monoprix Pain de mie complet 500g", "1.80") | {
    "unitPrice": {"price": {"amount": "3.60"}, "unitName": "PER_1KG"}, "regular": {"quantity": 2, "frequency": "WEEKLY"},
    "favorite": {"lastBought": "2026-01-01T10:00:00Z"}}
CAKE = product("00000000-0000-0000-0000-000000000005", "MPX_5", "Brioche tranchée 500g", "1.00",
               promos=["-50% sur le 2ème produit"]) | {"unitPrice": {"price": {"amount": "2.00"}, "unitName": "PER_1KG"}}


@pytest.fixture
def bread_stub(stub):
    stub.routes[("GET", "/api/webproductpagews/v6/product-pages/search")] = lambda params, _: Resp(200, {
        "productGroups": [{"type": "cluster", "decoratedProducts": [USUAL_BREAD, HARRYS, CAKE]}], "metadata": {}})
    stub.routes[("GET", "/api/webproductpagews/v5/product-pages/regulars")] = Resp(200, {
        "productGroups": [{"type": "regular", "products": [{"productId": USUAL_BREAD["productId"]}]}]})
    stub.routes[("PUT", "/api/webproductpagews/v6/products")] = lambda _, ids: Resp(
        200, {"products": [p for p in (USUAL_BREAD, HARRYS, CAKE, MILK_P) if p["productId"] in ids]})
    return stub


def test_alternatives_need_shared_words(m, bread_stub):
    client = m.Monoprix(bread_stub)
    client._loaded, client._state = True, {"csrf": {"token": "t"}}
    res = m.alternatives(client, m.normalize_product(USUAL_BREAD), 2, None, 10)
    assert [a["ref"] for a in res["alternatives"]] == ["MPX_3"]


def test_cheaper_on_promo_saving(m, bread_stub):
    client = m.Monoprix(bread_stub)
    client._loaded, client._state = True, {"csrf": {"token": "t"}}
    usual_p = m.normalize_product(USUAL_BREAD) | {"unit_price": "4.00", "price": "2.00", "unit_amount": "0.500"}
    res = m.alternatives(client, usual_p, 2, None, 10)
    # Usual: 2 × 2.00 = 4.00 €/kg; Harrys 2 for 3.00 € = 3.00 €/kg, 1 kg bought → 1.00 € saved.
    assert m.cheaper_on_promo(res, 3)[0]["saving_vs_usual"] == "1.00"


def test_fallback_never_searches_qualifiers(m, stub):
    stub.routes[("GET", "/api/webproductpagews/v6/product-pages/search")] = lambda params, _: Resp(
        200, {"productGroups": [], "metadata": {}})
    client = m.Monoprix(stub)
    client._loaded = True
    usual_p = m.normalize_product(product(MILK, "MPX_1", "Champignon blanc petit prix 200g", "1.79"))
    m.alternatives(client, usual_p, 1, None, 10)
    assert [c[2]["q"] for c in stub.calls] == ["Champignon blanc"]


def test_usual_fills_undecorated_regulars(invoke, bread_stub):
    assert json.loads(invoke("usual", "--json").output)[0]["name"] == "Monoprix Pain de mie complet 500g"


def test_usual_refs(invoke, bread_stub):
    assert invoke("usual", "--refs").output.strip() == "MPX_4:2"


def test_usual_due_horizon_filters(invoke, bread_stub):
    assert json.loads(invoke("usual", "--due", "--json").output)[0]["due"] == "2026-01-08"


def test_deals_lists_cheaper_promo(invoke, bread_stub):
    rows = json.loads(invoke("deals", "--json").output)
    assert rows[0]["cheaper"][0]["ref"] == "MPX_3"


def test_compare_json(invoke, bread_stub):
    assert json.loads(invoke("compare", "MPX_1", "--query", "pain de mie", "--json").output)["query"] == "pain de mie"


def promo_page(params, _):
    cats = [{"categoryId": "cat-bread", "name": "Pain et Viennoiserie", "productCount": 2},
            {"categoryId": "cat-sweet", "name": "Epicerie Sucrée", "productCount": 9}]
    if params.get("categoryId") == "cat-bread":
        cats = [{"categoryId": "cat-mie", "name": "Pain de mie", "productCount": 2}]
    return Resp(200, {"productGroups": [{"type": "promo", "decoratedProducts": [HARRYS, CAKE]}],
                      "metadata": {}, "additionalPageInfo": {"categories": cats}})


def test_promotions_categories(invoke, stub):
    stub.routes[("GET", "/api/webproductpagews/v6/product-pages/promotions")] = promo_page
    assert "Pain de mie" in invoke("promotions", "--category", "pain et", "--categories").output


def test_promotions_ambiguous_category(invoke, stub):
    stub.routes[("GET", "/api/webproductpagews/v6/product-pages/promotions")] = promo_page
    assert "matches 0" in invoke("promotions", "--category", "Surgelés").output


def test_promotions_favorites_filter_param(invoke, stub):
    stub.routes[("GET", "/api/webproductpagews/v6/product-pages/promotions")] = promo_page
    invoke("promotions", "--favorites")
    assert stub.calls[-1][2]["filters"] == "boolean=favoritesOnly"


def test_promotions_best_sorts_by_saving(invoke, stub):
    stub.routes[("GET", "/api/webproductpagews/v6/product-pages/promotions")] = promo_page
    assert json.loads(invoke("promotions", "--best", "--json").output)[0]["deal"]["saving_pct"] == 25


def test_promotions_full_pull_uses_big_pages(invoke, stub):
    stub.routes[("GET", "/api/webproductpagews/v6/product-pages/promotions")] = promo_page
    invoke("promotions", "--best")
    assert stub.calls[-1][2]["maxPageSize"] == 200


def test_promotions_all_ignores_limit(invoke, stub):
    stub.routes[("GET", "/api/webproductpagews/v6/product-pages/promotions")] = promo_page
    assert len(json.loads(invoke("promotions", "--all", "--limit", "1", "--json").output)) == 2


def test_promotions_min_saving_filters(invoke, stub):
    stub.routes[("GET", "/api/webproductpagews/v6/product-pages/promotions")] = promo_page
    assert json.loads(invoke("promotions", "--min-saving", "30", "--json").output) == []


PROMOS = "/api/webproductpagews/v6/product-pages/promotions"


def promo_calls(stub):
    return [c for c in stub.calls if c[1] == PROMOS]


@pytest.fixture
def promo_stub(stub):
    stub.routes[("GET", PROMOS)] = promo_page
    return stub


def test_promotions_second_run_hits_the_cache(invoke, promo_stub):
    invoke("promotions")
    before = len(promo_calls(promo_stub))
    invoke("promotions", "--best", "--kind", "lot")
    assert len(promo_calls(promo_stub)) == before


def test_promotions_cached_rows_keep_deals(invoke, promo_stub):
    invoke("promotions")
    assert json.loads(invoke("promotions", "--best", "--json").output)[0]["deal"]["saving_pct"] == 25


def test_promotions_cached_category_tree(invoke, promo_stub):
    invoke("promotions", "--category", "pain et", "--categories")
    before = len(promo_calls(promo_stub))
    invoke("promotions", "--category", "pain et", "--categories")
    assert len(promo_calls(promo_stub)) == before


def test_promotions_refresh_re_pulls(invoke, promo_stub):
    invoke("promotions")
    before = len(promo_calls(promo_stub))
    invoke("promotions", "--refresh")
    assert len(promo_calls(promo_stub)) > before


def test_promotions_stale_cache_re_pulls(m, invoke, promo_stub):
    invoke("promotions")
    path = m.CACHE_DIR / "promotions" / "rows-all.json"
    entry = json.loads(path.read_text())
    path.write_text(json.dumps(entry | {"fetched_at": "2020-01-01T00:00:00+00:00"}))
    before = len(promo_calls(promo_stub))
    invoke("promotions")
    assert len(promo_calls(promo_stub)) > before


def test_promotions_no_cache_writes_nothing(m, invoke, promo_stub):
    invoke("--no-cache", "promotions")
    assert not (m.CACHE_DIR / "promotions").exists()


def test_promotions_favorites_cached_apart(invoke, promo_stub):
    invoke("promotions")
    invoke("promotions", "--favorites")
    assert promo_calls(promo_stub)[-1][2]["filters"] == "boolean=favoritesOnly"


def test_promotions_corrupt_cache_re_pulls(m, invoke, promo_stub):
    (m.CACHE_DIR / "promotions").mkdir(parents=True)
    (m.CACHE_DIR / "promotions" / "rows-all.json").write_text("garbage")
    assert json.loads(invoke("promotions", "--json").output)[0]["ref"] == "MPX_3"


ORDERS = {"entities": {"order": {
    "1000000000001": {"status": "DELIVERED", "dates": {"deliveryStartDate": "2026-01-02T10:00:00+01:00"},
                      "totalItems": 3, "orderTotals": {"totalPrice": {"amount": "5.00"}}},
    "1000000000002": {"status": "DELIVERED", "dates": {"deliveryStartDate": "2026-01-09T10:00:00+01:00"},
                      "totalItems": 1, "orderTotals": {"totalPrice": {"amount": "2.00"}}}}},
    "result": ["1000000000001", "1000000000002"], "nextPageToken": None}


@pytest.fixture
def order_stub(stub):
    stub.routes[("GET", "/api/order/v6/orders")] = Resp(200, ORDERS)
    for oid, items in [("1000000000001", [(MILK, 2), (EGGS, 1)]), ("1000000000002", [(MILK, 1)])]:
        stub.routes[("GET", f"/api/order/v6/orders/{oid}/decorated")] = Resp(200, {"entities": {"order": {
            oid: {"items": [{"product": p, "quantity": q} for p, q in items]}}}})
    return stub


def test_orders_newest_first(invoke, order_stub):
    assert json.loads(invoke("orders", "--json").output)[0]["id"] == "1000000000002"


def test_order_refs(invoke, order_stub):
    assert invoke("order", "1000000000001", "--refs").output.strip() == "MPX_1:2 MPX_2:1"


def test_history_counts_orders(invoke, order_stub):
    assert json.loads(invoke("history", "--json").output)[0]["total_quantity"] == 3


def test_order_rejects_bad_id(invoke):
    assert "not an order id" in invoke("order", "abc").output


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", *sys.argv[1:]]))
