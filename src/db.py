import sqlite3, os, pathlib
from werkzeug.security import generate_password_hash

DB_PATH = os.environ.get("DB_PATH", "demo.sqlite3")

pathlib.Path(DB_PATH).unlink(missing_ok=True)
conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()
cur.executescript(
    '''
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL
    );
    CREATE TABLE posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        body TEXT NOT NULL
    );
    '''
)
# STOR-1: паролі зберігаю як сіль+хеш (PBKDF2), а не у відкритому вигляді.
cur.execute(
    "INSERT INTO users(username, password_hash) VALUES (?, ?)",
    ("alice", generate_password_hash("alice123")),
)
cur.execute(
    "INSERT INTO users(username, password_hash) VALUES (?, ?)",
    ("bob", generate_password_hash("bob12345")),
)
cur.executescript(
    '''
    INSERT INTO posts(title, body) VALUES
        ("Welcome", "This is a demo post."),
        ("Security Tips", "Never trust user input. Use parameterized queries.");
    '''
)
conn.commit()
conn.close()
print(f"Initialized SQLite DB at {DB_PATH}")
