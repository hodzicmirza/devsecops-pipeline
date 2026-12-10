"""Funkcionalni (regresijski) testovi.

Moraju prolaziti i na ranjivoj verziji (v1-ranjivo) i nakon zakrpa
(v2-zakrpljeno). Ako neki padne nakon AI zakrpe, zakrpa je pokvarila
postojeću funkcionalnost.
"""


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_home_page(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "Ukupno proizvoda: 4" in r.text


def test_list_products(client):
    r = client.get("/products")
    assert r.status_code == 200
    assert [p["id"] for p in r.json()] == [1, 2, 3, 4]


def test_get_product(client):
    r = client.get("/products/1")
    assert r.status_code == 200
    assert r.json()["name"] == "Radna jakna"


def test_search_single_match(client):
    r = client.get("/search", params={"q": "jakna"})
    assert r.status_code == 200
    assert [p["name"] for p in r.json()] == ["Radna jakna"]


def test_search_multiple_matches(client):
    r = client.get("/search", params={"q": "Radne"})
    assert r.status_code == 200
    assert sorted(p["name"] for p in r.json()) == ["Radne hlace", "Radne rukavice"]


def test_search_empty_returns_all(client):
    r = client.get("/search")
    assert r.status_code == 200
    assert len(r.json()) == 4


def test_login_success(client):
    r = client.post("/login", json={"username": "alice", "password": "alice123"})
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"]


def test_login_wrong_password(client):
    r = client.post("/login", json={"username": "alice", "password": "pogresna"})
    assert r.status_code == 401


def test_own_order_is_visible(client, alice_headers):
    r = client.get("/orders/1", headers=alice_headers)
    assert r.status_code == 200
    assert r.json()["product"] == "Radna jakna"
    assert r.json()["quantity"] == 2


def test_order_requires_token(client):
    r = client.get("/orders/1")
    assert r.status_code == 401


def test_hello_shows_name(client):
    r = client.get("/hello", params={"name": "Mirza"})
    assert r.status_code == 200
    assert "Mirza" in r.text


def test_add_and_list_comment(client):
    r = client.post(
        "/products/2/comments", json={"author": "bob", "text": "Dobre hlace"}
    )
    assert r.status_code == 201
    r = client.get("/products/2/comments")
    assert r.status_code == 200
    assert [c["text"] for c in r.json()] == ["Dobre hlace"]
