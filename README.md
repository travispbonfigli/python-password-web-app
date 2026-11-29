# python-password-web-app

A Python Flask web app that compares ways of storing usernames and passwords. It's based on the Cisco DevNet Associate lab 6.5.10.

> **This is a teaching demo.** V1 and V2 are deliberately weak so you can see why. Don't use them, or real passwords, outside a lab.

| Version | How the password is stored | Verdict |
|---|---|---|
| **V1** | Plaintext | ❌ Anyone who sees the database sees every password |
| **V2** | Unsalted SHA-256 hash | ⚠️ Better, but the same password always gives the same hash, and SHA-256 is fast to brute-force |
| **V3** | PBKDF2-SHA256 with a random salt per user, 600,000 iterations | ✅ The recommended approach |

All three versions use **parameterized SQL queries** (`?` placeholders), so none of them can be attacked with SQL injection. Earlier versions of this repo built queries by inserting form input directly into the SQL string. A username like `nobody' UNION SELECT 'x' --` with the password `x` logged in without an account. The tests in `tests/` check that this no longer works.

## Setup

Requires Python 3.10 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
python web2-solution-6.5.10.py
```

Open **https://127.0.0.1:5555**. The app uses a temporary self-signed certificate, so your browser will show a warning the first time.

| Variable | Default | Meaning |
|---|---|---|
| `FLASK_HOST` | `127.0.0.1` | Use `0.0.0.0` to reach the app from another machine, such as the DevNet VM's host |
| `FLASK_PORT` | `5555` | Port to listen on |
| `DB_NAME` | `webtest.db` | SQLite database file (ignored by git) |

Look inside the database to compare the three tables:

```bash
sqlite3 webtest.db "SELECT * FROM USER_PLAIN; SELECT * FROM USER_HASH; SELECT * FROM USER_SALTED;"
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

## License

[MIT](LICENSE)
