##
## Password storage methods: a teaching demo (Cisco DevNet lab 6.5.10).
##
## V1 stores passwords in PLAINTEXT and V2 stores UNSALTED SHA-256 hashes.
## Both are deliberately weak so you can compare them. V3 shows the right
## way: a random salt per user and a slow key-derivation function (PBKDF2).
## Never use V1 or V2 to store real passwords.
##
## All database queries use parameters (?) instead of building SQL strings,
## which protects every version against SQL injection.
##
import hashlib
import hmac
import os
import sqlite3
from contextlib import contextmanager

from flask import Flask, redirect, render_template, request, url_for

app = Flask(__name__)
app.config["DB_NAME"] = os.environ.get("DB_NAME", "webtest.db")

PBKDF2_ITERATIONS = 600_000


@contextmanager
def get_db():
    """Open the database, commit if everything worked, and always close it."""
    conn = sqlite3.connect(app.config["DB_NAME"])
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db():
    with get_db() as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS USER_PLAIN(USERNAME TEXT PRIMARY KEY NOT NULL, PASSWORD TEXT NOT NULL);")
        conn.execute("CREATE TABLE IF NOT EXISTS USER_HASH(USERNAME TEXT PRIMARY KEY NOT NULL, HASH TEXT NOT NULL);")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS USER_SALTED(USERNAME TEXT PRIMARY KEY NOT NULL, SALT TEXT NOT NULL, HASH TEXT NOT NULL);"
        )


def form_credentials():
    return request.form.get("username", "").strip(), request.form.get("password", "")


@app.route("/")
def index():
    return render_template("index.html")


##
## V1: Plaintext passwords (insecure, for comparison only)
##
@app.route("/signup/v1", methods=["POST"])
def signup_v1():
    username, password = form_credentials()
    try:
        with get_db() as conn:
            conn.execute("INSERT INTO USER_PLAIN (USERNAME, PASSWORD) VALUES (?, ?)", (username, password))
    except sqlite3.IntegrityError:
        return "username has already been registered."

    app.logger.info("V1 signup: %s", username)
    return render_template("signup_success.html")


def verify_plain(username, password):
    with get_db() as conn:
        record = conn.execute("SELECT PASSWORD FROM USER_PLAIN WHERE USERNAME = ?", (username,)).fetchone()
    if not record:
        return False
    return hmac.compare_digest(record[0], password)


@app.route("/login/v1", methods=["GET", "POST"])
def login_v1():
    if request.method == "POST":
        if verify_plain(*form_credentials()):
            return redirect(url_for("login_success"))
        return "Invalid username/password"
    return "Invalid Method"


##
## V2: Unsalted SHA-256 hashes (better, but still weak: identical passwords
## give identical hashes, and SHA-256 is fast to brute-force)
##
def sha256_hex(password):
    return hashlib.sha256(password.encode()).hexdigest()


@app.route("/signup/v2", methods=["POST"])
def signup_v2():
    username, password = form_credentials()
    try:
        with get_db() as conn:
            conn.execute("INSERT INTO USER_HASH (USERNAME, HASH) VALUES (?, ?)", (username, sha256_hex(password)))
    except sqlite3.IntegrityError:
        return "username has been registered."

    app.logger.info("V2 signup: %s", username)
    return render_template("signup_success.html")


def verify_hash(username, password):
    with get_db() as conn:
        record = conn.execute("SELECT HASH FROM USER_HASH WHERE USERNAME = ?", (username,)).fetchone()
    if not record:
        return False
    return hmac.compare_digest(record[0], sha256_hex(password))


@app.route("/login/v2", methods=["GET", "POST"])
def login_v2():
    if request.method == "POST":
        if verify_hash(*form_credentials()):
            return redirect(url_for("login_success"))
        return "Invalid username/password"
    return "Invalid Method"


##
## V3: Salted, slow hashes (the recommended approach)
##
def pbkdf2_hex(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS).hex()


@app.route("/signup/v3", methods=["POST"])
def signup_v3():
    username, password = form_credentials()
    salt = os.urandom(16)
    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO USER_SALTED (USERNAME, SALT, HASH) VALUES (?, ?, ?)",
                (username, salt.hex(), pbkdf2_hex(password, salt)),
            )
    except sqlite3.IntegrityError:
        return "username has been registered."

    app.logger.info("V3 signup: %s", username)
    return render_template("signup_success.html")


def verify_salted(username, password):
    with get_db() as conn:
        record = conn.execute("SELECT SALT, HASH FROM USER_SALTED WHERE USERNAME = ?", (username,)).fetchone()
    if not record:
        return False
    salt_hex, stored_hash = record
    return hmac.compare_digest(stored_hash, pbkdf2_hex(password, bytes.fromhex(salt_hex)))


@app.route("/login/v3", methods=["GET", "POST"])
def login_v3():
    if request.method == "POST":
        if verify_salted(*form_credentials()):
            return redirect(url_for("login_success"))
        return "Invalid username/password"
    return "Invalid Method"


@app.route("/login_success")
def login_success():
    return render_template("login_success.html")


@app.errorhandler(404)
def page_not_found(error):
    return render_template("404.html"), 404


init_db()

if __name__ == "__main__":
    app.run(
        host=os.environ.get("FLASK_HOST", "127.0.0.1"),
        port=int(os.environ.get("FLASK_PORT", "5555")),
        ssl_context="adhoc",
    )
