import importlib.util
import pathlib
import sqlite3

import pytest

APP_FILE = pathlib.Path(__file__).resolve().parent.parent / "web2-solution-6.5.10.py"


@pytest.fixture
def webapp(tmp_path, monkeypatch):
    """Load the app with its own empty database for each test."""
    monkeypatch.setenv("DB_NAME", str(tmp_path / "test.db"))
    spec = importlib.util.spec_from_file_location("password_app", APP_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.PBKDF2_ITERATIONS = 1_000  # keep the tests fast
    module.app.config["TESTING"] = True
    return module


@pytest.fixture
def client(webapp):
    return webapp.app.test_client()


@pytest.mark.parametrize("version", ["v1", "v2", "v3"])
def test_signup_then_login(client, version):
    creds = {"username": "alice", "password": "correct horse"}
    assert client.post(f"/signup/{version}", data=creds).status_code == 200

    response = client.post(f"/login/{version}", data=creds)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login_success")


@pytest.mark.parametrize("version", ["v1", "v2", "v3"])
def test_wrong_password_is_rejected(client, version):
    client.post(f"/signup/{version}", data={"username": "alice", "password": "right"})
    response = client.post(f"/login/{version}", data={"username": "alice", "password": "wrong"})
    assert response.get_data(as_text=True) == "Invalid username/password"


@pytest.mark.parametrize("version", ["v1", "v2", "v3"])
def test_duplicate_signup_is_rejected(client, version):
    creds = {"username": "alice", "password": "pw"}
    client.post(f"/signup/{version}", data=creds)
    response = client.post(f"/signup/{version}", data=creds)
    assert "registered" in response.get_data(as_text=True)


@pytest.mark.parametrize("version", ["v1", "v2", "v3"])
@pytest.mark.parametrize(
    "username, password",
    [
        ("alice' --", "anything"),
        # This one logged in without a real account before queries were parameterized.
        ("nobody' UNION SELECT 'x' --", "x"),
        ("nobody' UNION SELECT '2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881' --", "x"),
    ],
)
def test_sql_injection_does_not_log_in(client, version, username, password):
    client.post(f"/signup/{version}", data={"username": "alice", "password": "secret"})
    response = client.post(f"/login/{version}", data={"username": username, "password": password})
    assert response.status_code == 200
    assert response.get_data(as_text=True) == "Invalid username/password"


@pytest.mark.parametrize("version", ["v1", "v2", "v3"])
def test_login_get_reports_invalid_method(client, version):
    assert client.get(f"/login/{version}").get_data(as_text=True) == "Invalid Method"


def test_v3_uses_unique_salts(client, webapp):
    client.post("/signup/v3", data={"username": "alice", "password": "same"})
    client.post("/signup/v3", data={"username": "bob", "password": "same"})
    with sqlite3.connect(webapp.app.config["DB_NAME"]) as conn:
        rows = conn.execute("SELECT SALT, HASH FROM USER_SALTED ORDER BY USERNAME").fetchall()
    assert rows[0][0] != rows[1][0]
    assert rows[0][1] != rows[1][1]


def test_v2_stores_hash_not_password(client, webapp):
    client.post("/signup/v2", data={"username": "alice", "password": "pw"})
    with sqlite3.connect(webapp.app.config["DB_NAME"]) as conn:
        stored = conn.execute("SELECT HASH FROM USER_HASH").fetchone()[0]
    assert stored == webapp.sha256_hex("pw")
    assert stored != "pw"


def test_index_and_static_files_load(client):
    page = client.get("/")
    assert page.status_code == 200
    assert "/static/style.css" in page.get_data(as_text=True)
    assert client.get("/static/style.css").status_code == 200
    assert client.get("/static/images/404errorpageimage.jpg").status_code == 200


def test_unknown_page_shows_404(client):
    response = client.get("/does-not-exist")
    assert response.status_code == 404
    assert "404errorpageimage.jpg" in response.get_data(as_text=True)
