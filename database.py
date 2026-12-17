import re
import sqlite3

DATABASE_NAME = "netpilot.db"
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")

DEFAULT_BLOCKED = [
    ("pornhub.com", "adult"), ("xvideos.com", "adult"),
    ("bet365.com", "gambling"), ("judi-online.example", "gambling"),
]


def connect_db():
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def query(sql, params=()):
    conn = connect_db()
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def execute(sql, params=()):
    """Return (ok, lastrowid). ok=False kalau melanggar UNIQUE."""
    conn = connect_db()
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return True, cur.lastrowid
    except sqlite3.IntegrityError:
        return False, None
    finally:
        conn.close()


def create_table():
    conn = connect_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            mac_address TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'allowed',      -- allowed / blocked
            max_down_mbps REAL NOT NULL DEFAULT 0,       -- 0 = unlimited
            max_up_mbps REAL NOT NULL DEFAULT 0,
            quota_mb INTEGER NOT NULL DEFAULT 0,         -- 0 = unlimited
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS blocked_sites (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL UNIQUE,
            category TEXT NOT NULL DEFAULT 'other',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            detail TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        INSERT OR IGNORE INTO settings (key, value) VALUES ('global_limit_mbps', '100');
    """)
    if not conn.execute("SELECT 1 FROM blocked_sites LIMIT 1").fetchone():
        conn.executemany("INSERT INTO blocked_sites (domain, category) VALUES (?, ?)", DEFAULT_BLOCKED)
    conn.commit()
    conn.close()


def log(action, detail=""):
    execute("INSERT INTO activity (action, detail) VALUES (?, ?)", (action, detail))


def normalize_mac(mac):
    mac = (mac or "").strip()
    if not MAC_RE.match(mac):
        return None
    return mac.upper().replace("-", ":")


def get_setting(key):
    rows = query("SELECT value FROM settings WHERE key = ?", (key,))
    return rows[0]["value"] if rows else None


def set_setting(key, value):
    execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))
