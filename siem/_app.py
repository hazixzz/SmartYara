"""Shared setup for the siem/ scripts: backend/.env, backend/ on sys.path, the
working directory backend/ (so DB_PATH and UPLOAD_DIR resolve as for the app)."""
import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND = os.path.join(ROOT, "backend")
OUT = os.path.join(ROOT, "siem", "out")
sys.path.insert(0, BACKEND)
os.chdir(BACKEND)
from dotenv import load_dotenv   # noqa: E402
load_dotenv(os.path.join(BACKEND, ".env"))

def app():
    """The SmartYARA backend module (its real database)."""
    import main
    return main

def user_row(main, username: str):
    conn = main.get_db()
    row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if not row:
        sys.exit(f"no SmartYARA user {username!r}")
    return dict(row)
