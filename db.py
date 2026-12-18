import os
import json
import sqlite3
import hashlib
import time
import re
import threading
from security import hash_password as _hash_password, validate_new_password, verify_password as _verify_password
from collections.abc import Mapping
import requests as _requests

# Try to import official libsql; fall back to sqlite3 for local dev
try:
    import libsql
    HAS_LIBSQL = True
except ImportError:
    try:
        import libsql_experimental as libsql
        HAS_LIBSQL = True
    except ImportError:
        HAS_LIBSQL = False

from config import get_config

_config = get_config()

# ---------------------------------------------------------------------------
# Encryption at rest for per-store Turso tokens
# ---------------------------------------------------------------------------
# Each store's database token is stored in the master `tenants` table. Anyone who can read that
# table could otherwise open every shop's database, so tokens are encrypted (Fernet/AES) with a
# key that lives only in an environment variable, never in the database.
#   TOKEN_ENCRYPTION_KEY  any long random string (falls back to SECRET_KEY if not set)
# Values written before this feature (no "enc1:" prefix) are still read, and are encrypted
# automatically at startup by encrypt_plaintext_tenant_tokens().
_TOKEN_PREFIX = 'enc1:'
_fernet_cache = None


def _get_fernet():
    global _fernet_cache
    if _fernet_cache is None:
        from cryptography.fernet import Fernet
        import base64
        secret = os.environ.get('TOKEN_ENCRYPTION_KEY') or _config.SECRET_KEY
        key = base64.urlsafe_b64encode(hashlib.sha256(b'velostore-token-v1|' + secret.encode('utf-8')).digest())
        _fernet_cache = Fernet(key)
    return _fernet_cache


def encrypt_token(token: str) -> str:
    """Encrypt a token for storage. Already-encrypted or empty values are returned unchanged."""
    if not token or token.startswith(_TOKEN_PREFIX):
        return token
    return _TOKEN_PREFIX + _get_fernet().encrypt(token.encode('utf-8')).decode('ascii')


def decrypt_token(stored: str) -> str:
    """Return the usable token. Legacy plain-text values pass straight through."""
    if not stored or not stored.startswith(_TOKEN_PREFIX):
        return stored
    from cryptography.fernet import InvalidToken
    try:
        return _get_fernet().decrypt(stored[len(_TOKEN_PREFIX):].encode('ascii')).decode('utf-8')
    except InvalidToken:
        raise RuntimeError('Could not decrypt a store database token. TOKEN_ENCRYPTION_KEY (or SECRET_KEY, '
                           'if no separate key is set) has changed since the token was saved.')


def encrypt_plaintext_tenant_tokens(conn):
    """One-time, idempotent upgrade: encrypt any tokens still stored as plain text."""
    rows = conn.execute("SELECT id, turso_auth_token FROM tenants "
                        "WHERE turso_auth_token IS NOT NULL AND turso_auth_token != '' "
                        "AND turso_auth_token NOT LIKE 'enc1:%'").fetchall()
    for r in rows:
        conn.execute("UPDATE tenants SET turso_auth_token = ? WHERE id = ? AND turso_auth_token = ?",
                     [encrypt_token(r['turso_auth_token']), r['id'], r['turso_auth_token']])
    if rows:
        conn.commit()
        print(f"[Security] Encrypted {len(rows)} store database token(s) at rest.", flush=True)


# ---------------------------------------------------------------------------
# Path constants (used only when Turso is NOT configured / local dev)
# ---------------------------------------------------------------------------
DATA_DIR = os.environ.get('DATA_DIR', os.path.dirname(__file__))
TENANTS_DIR = os.path.join(DATA_DIR, 'tenants_db')
os.makedirs(TENANTS_DIR, exist_ok=True)
MASTER_DB_PATH = os.path.join(DATA_DIR, 'master.db')
DEFAULT_DB_PATH = os.path.join(DATA_DIR, 'database.db')


# ---------------------------------------------------------------------------
# Turso Platform API helpers
# ---------------------------------------------------------------------------

def _turso_api_headers():
    api_token = os.environ.get('TURSO_API_TOKEN', '')
    return {'Authorization': f'Bearer {api_token}', 'Content-Type': 'application/json'}


def _turso_is_platform_configured() -> bool:
    return bool(os.environ.get('TURSO_API_TOKEN') and os.environ.get('TURSO_ORG_NAME'))


def _create_turso_tenant_db(slug: str):
    """
    Creates a dedicated Turso database for a tenant via the Turso Platform API.
    Returns (db_url, auth_token) or (None, None) if not configured.
    """
    if not _turso_is_platform_configured():
        return None, None

    org = os.environ.get('TURSO_ORG_NAME')
    db_name = f"vs-{slug}"
    headers = _turso_api_headers()

    try:
        resp = _requests.post(
            f'https://api.turso.tech/v1/organizations/{org}/databases',
            headers=headers,
            json={'name': db_name, 'group': 'default'},
            timeout=20
        )
        if resp.status_code not in (200, 201):
            print(f"[Turso] DB create failed ({resp.status_code}): {resp.text}")
            return None, None

        db_data = resp.json()
        hostname = (
            db_data.get('database', {}).get('Hostname') or
            db_data.get('Hostname') or
            db_data.get('hostname')
        )
        if not hostname:
            print(f"[Turso] No hostname in create response: {db_data}")
            return None, None

        db_url = f"libsql://{hostname}"
    except Exception as e:
        print(f"[Turso] DB create exception: {e}")
        return None, None

    try:
        token_resp = _requests.post(
            f'https://api.turso.tech/v1/organizations/{org}/databases/{db_name}/auth/tokens',
            headers=headers,
            timeout=20
        )
        if token_resp.status_code not in (200, 201):
            print(f"[Turso] Token create failed ({token_resp.status_code}): {token_resp.text}")
            return None, None

        auth_token = token_resp.json().get('jwt')
        if not auth_token:
            print(f"[Turso] No jwt in token response: {token_resp.json()}")
            return None, None
    except Exception as e:
        print(f"[Turso] Token create exception: {e}")
        return None, None

    print(f"[Turso] Created DB for tenant '{slug}': {db_url}")
    return db_url, auth_token


def _delete_turso_tenant_db(slug: str):
    """Deletes a tenant's Turso database via Turso Platform API."""
    if not _turso_is_platform_configured():
        return
    org = os.environ.get('TURSO_ORG_NAME')
    db_name = f"vs-{slug}"
    try:
        resp = _requests.delete(
            f'https://api.turso.tech/v1/organizations/{org}/databases/{db_name}',
            headers=_turso_api_headers(),
            timeout=15
        )
        if resp.status_code in (200, 204):
            print(f"[Turso] Deleted DB for tenant '{slug}'.")
        else:
            print(f"[Turso] DB delete failed ({resp.status_code}): {resp.text}")
    except Exception as e:
        print(f"[Turso] DB delete exception: {e}")


# ---------------------------------------------------------------------------
# Row wrapper & libSQL Connection/Cursor Wrappers
# ---------------------------------------------------------------------------

class TursoRow(Mapping):
    """Dict-like row wrapper for libSQL query results mimicking sqlite3.Row."""

    def __init__(self, columns, values):
        self._columns = list(columns)
        self._values = list(values) if values is not None else []
        self._data = dict(zip(self._columns, self._values))

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._values[key]
        return self._data[key]

    def __iter__(self):
        return iter(self._columns)

    def __len__(self):
        return len(self._columns)

    def __contains__(self, key):
        return key in self._data

    def keys(self):
        return list(self._columns)

    def values(self):
        return list(self._values)

    def items(self):
        return list(self._data.items())

    def get(self, key, default=None):
        return self._data.get(key, default)

    def __repr__(self):
        return f"TursoRow({self._data})"


def _normalize_params(params):
    if params is None:
        return ()
    if isinstance(params, tuple):
        return params
    if isinstance(params, (list, set)):
        return tuple(params)
    if isinstance(params, dict):
        return params
    return (params,)


class LibsqlCursorWrapper:
    """Wraps a raw libSQL cursor to return TursoRow objects."""

    def __init__(self, raw_cursor):
        self._raw = raw_cursor

    def execute(self, sql, params=None):
        if params is None:
            self._raw.execute(sql)
        else:
            self._raw.execute(sql, _normalize_params(params))
        return self

    def executemany(self, sql, seq_of_params):
        normalized_seq = [_normalize_params(p) for p in seq_of_params]
        self._raw.executemany(sql, normalized_seq)
        return self

    @property
    def description(self):
        return self._raw.description

    @property
    def lastrowid(self):
        return getattr(self._raw, 'lastrowid', None)

    @property
    def rowcount(self):
        return getattr(self._raw, 'rowcount', -1)

    def _wrap_row(self, raw_row):
        if raw_row is None:
            return None
        if self._raw.description:
            columns = [col[0] for col in self._raw.description]
            return TursoRow(columns, raw_row)
        return raw_row

    def fetchone(self):
        return self._wrap_row(self._raw.fetchone())

    def fetchall(self):
        rows = self._raw.fetchall()
        if not rows:
            return []
        if self._raw.description:
            columns = [col[0] for col in self._raw.description]
            return [TursoRow(columns, r) for r in rows]
        return rows

    def fetchmany(self, size=None):
        rows = self._raw.fetchmany(size) if size is not None else self._raw.fetchmany()
        if not rows:
            return []
        if self._raw.description:
            columns = [col[0] for col in self._raw.description]
            return [TursoRow(columns, r) for r in rows]
        return rows

    def __iter__(self):
        for row in self.fetchall():
            yield row

    def close(self):
        try:
            self._raw.close()
        except Exception:
            pass


class LibsqlConnectionWrapper:
    """Wraps a raw libSQL connection with sqlite3-compatible API & Row wrappers."""

    def __init__(self, raw_conn):
        self._raw = raw_conn
        self._row_factory = None

    @property
    def row_factory(self):
        return self._row_factory

    @row_factory.setter
    def row_factory(self, val):
        self._row_factory = val

    def cursor(self):
        return LibsqlCursorWrapper(self._raw.cursor())

    def execute(self, sql, params=None):
        cur = self.cursor()
        cur.execute(sql, params)
        return cur

    def executemany(self, sql, seq_of_params):
        cur = self.cursor()
        cur.executemany(sql, seq_of_params)
        return cur

    def executescript(self, script_str):
        lines = [ln for ln in script_str.splitlines() if not ln.strip().startswith('--')]
        clean_sql = '\n'.join(lines)
        statements = [s.strip() for s in clean_sql.split(';') if s.strip()]
        for stmt in statements:
            try:
                self.execute(stmt)
            except Exception as e:
                print(f"[Executescript] Warning: {e}")
        self.commit()

    def commit(self):
        return self._raw.commit()

    def rollback(self):
        if hasattr(self._raw, 'rollback'):
            return self._raw.rollback()

    def close(self):
        try:
            return self._raw.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is not None:
            self.rollback()
        else:
            self.commit()


def _connect_turso(database_url: str, auth_token: str):
    """Establishes and returns a wrapped Turso libSQL connection."""
    try:
        raw_conn = libsql.connect(database_url, auth_token=auth_token)
    except TypeError:
        raw_conn = libsql.connect(database=database_url, auth_token=auth_token)
    return LibsqlConnectionWrapper(raw_conn)


# ---------------------------------------------------------------------------
# Schema executor — works with both sqlite3 and libsql (Turso)
# ---------------------------------------------------------------------------

def _execute_schema(conn, schema_path: str):
    """Execute SQL schema file one statement at a time (compatible with Turso)."""
    with open(schema_path, 'r', encoding='utf-8') as f:
        raw_sql = f.read()
    lines = [ln for ln in raw_sql.splitlines() if not ln.strip().startswith('--')]
    clean_sql = '\n'.join(lines)
    statements = [s.strip() for s in clean_sql.split(';') if s.strip()]
    for stmt in statements:
        try:
            conn.execute(stmt)
        except Exception as e:
            print(f"[Schema] Warning: {e}")
    conn.commit()


# ---------------------------------------------------------------------------
# Database class
# ---------------------------------------------------------------------------

class Database:
    """Unified database interface for Turso (libsql) and local SQLite."""

    def __init__(self, turso_url: str = None, auth_token: str = None,
                 local_path: str = None):
        if local_path:
            self.local_path = local_path
            self.turso_url = None
            self.auth_token = None
            self._use_turso = False
        else:
            self.turso_url = turso_url or _config.TURSO_DB_URL
            self.auth_token = auth_token or _config.TURSO_AUTH_TOKEN
            self.local_path = None
            self._use_turso = bool(self.turso_url and self.auth_token and HAS_LIBSQL)

    def connect(self):
        if self._use_turso:
            return _connect_turso(self.turso_url, self.auth_token)
        else:
            path = self.local_path or DEFAULT_DB_PATH
            conn = sqlite3.connect(path)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            return conn

    @property
    def is_turso(self) -> bool:
        return self._use_turso


# ---------------------------------------------------------------------------
# Master Database connection
# ---------------------------------------------------------------------------

_WRITE_PREFIXES = ('INSERT', 'UPDATE', 'DELETE', 'REPLACE', 'CREATE', 'ALTER', 'DROP')


class _ReusableCursor:
    """
    Cursor handed out by _ReusableTursoConn. It runs every statement through the owning
    connection so a stale Turso stream is detected and healed here too, because most call
    sites do ``conn.cursor().execute(...)`` and never touch conn.execute().
    """

    def __init__(self, owner):
        self._owner = owner
        self._cur = owner._conn.cursor()

    def execute(self, sql, params=None):
        self._owner._run(self, 'execute', sql, (params,) if params is not None else ())
        return self

    def executemany(self, sql, seq_of_params):
        self._owner._run(self, 'executemany', sql, (seq_of_params,))
        return self

    def fetchone(self):
        with self._owner._lock:
            return self._cur.fetchone()

    def fetchall(self):
        with self._owner._lock:
            return self._cur.fetchall()

    def fetchmany(self, size=None):
        with self._owner._lock:
            return self._cur.fetchmany(size) if size is not None else self._cur.fetchmany()

    def __iter__(self):
        for row in self.fetchall():
            yield row

    def close(self):
        try:
            self._cur.close()
        except Exception:
            pass

    def __getattr__(self, name):
        # description, lastrowid, rowcount, ...
        return getattr(self._cur, name)


class _ReusableTursoConn:
    """
    Per-process cached Turso connection with auto-reconnect.

    Why:  Every call to _connect_turso() opens a new TLS + HTTP/2 session to
          Turso's servers (300-800 ms of latency). Sharing one connection per
          process avoids that cost on every request.

    Reconnect: Turso drops idle connections server-side (after a few minutes the
          "stream" is gone and every query fails with
          "Hrana: status=404 ... stream not found"). When we detect a stale
          connection we transparently reconnect and retry the statement once, so the
          caller never sees the error.

    Safety rule: a retry is only done when there are NO uncommitted writes on the
          connection. If the stream died in the middle of a transaction, the
          uncommitted work is already lost on Turso's side, so we reconnect (so the
          next request works) but raise the original error instead of pretending
          the write succeeded.

    Threads: gunicorn runs with --threads, so several requests can share this
          connection. A lock makes each statement / fetch / commit atomic with
          respect to the raw connection.

    close(): Made a no-op so the many existing ``conn.close()`` call-sites
          don't destroy the cached connection.
    """

    _RECONNECT_HINTS = ('closed', 'reset', 'eof', 'broken pipe', 'pipe', 'connection',
                        'stream not found', 'stream expired', 'baton', 'status=404')

    def __init__(self, url: str, token: str):
        self._url = url
        self._token = token
        self._lock = threading.RLock()
        self._dirty = False          # True while there are uncommitted writes
        self._conn = _connect_turso(url, token)

    def _reconnect(self):
        with self._lock:
            old = self._conn
            try:
                self._conn = _connect_turso(self._url, self._token)
            except Exception as exc:
                raise RuntimeError(f'[DB] Turso reconnect failed: {exc}') from exc
            try:
                old.close()
            except Exception:
                pass
            print('[DB] Turso connection was stale - reconnected.', flush=True)

    def _is_stale_error(self, exc: Exception) -> bool:
        msg = str(exc).lower()
        return any(hint in msg for hint in self._RECONNECT_HINTS)

    def _run(self, cursor, method, sql, args):
        """Run one statement on `cursor`, healing a stale connection once if it is safe to."""
        is_write = sql.lstrip().upper().startswith(_WRITE_PREFIXES)
        with self._lock:
            try:
                getattr(cursor._cur, method)(sql, *args)
            except Exception as exc:
                if not self._is_stale_error(exc):
                    raise
                had_pending_writes = self._dirty
                self._reconnect()
                if had_pending_writes:
                    self._dirty = False
                    raise            # uncommitted work was lost - do not hide it
                cursor._cur = self._conn.cursor()
                getattr(cursor._cur, method)(sql, *args)
            if is_write:
                self._dirty = True

    # --- public API (mirrors the sqlite3 / LibsqlConnectionWrapper interface) ---

    def close(self):
        pass  # intentional no-op - keep the connection alive between requests

    def cursor(self):
        with self._lock:
            return _ReusableCursor(self)

    def commit(self):
        with self._lock:
            try:
                result = self._conn.commit()
            except Exception as exc:
                if not self._is_stale_error(exc):
                    raise
                had_pending_writes = self._dirty
                self._reconnect()
                self._dirty = False
                if had_pending_writes:
                    raise            # the writes never reached Turso
                return self._conn.commit()
            self._dirty = False
            return result

    def rollback(self):
        with self._lock:
            self._dirty = False
            try:
                return self._conn.rollback()
            except Exception:
                pass  # best-effort on a stale connection

    def execute(self, sql, params=None):
        cur = self.cursor()
        cur.execute(sql, params)
        return cur

    def executemany(self, sql, seq):
        cur = self.cursor()
        cur.executemany(sql, seq)
        return cur

    def __getattr__(self, name):
        # Forward anything else (e.g. row_factory) to the real connection
        return getattr(self._conn, name)


# One cached connection per Gunicorn worker process
_master_reusable_conn: '_ReusableTursoConn | None' = None
# Per-slug tenant connection cache (same approach)
_tenant_reusable_conns: 'dict[str, _ReusableTursoConn]' = {}


def get_master_db_connection():
    """
    Returns a connection to the Master Database.
    For Turso: returns a long-lived per-process connection (auto-reconnects on
    stale errors). For local SQLite: opens a fresh connection each time.
    """
    turso_url = _config.TURSO_DB_URL
    turso_token = _config.TURSO_AUTH_TOKEN

    if turso_url and turso_token and HAS_LIBSQL:
        global _master_reusable_conn
        if _master_reusable_conn is None:
            _master_reusable_conn = _ReusableTursoConn(turso_url, turso_token)
            print('[DB] Opened persistent Turso master connection.', flush=True)
        return _master_reusable_conn

    conn = sqlite3.connect(MASTER_DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    return conn


# ---------------------------------------------------------------------------
# Plan configuration
# ---------------------------------------------------------------------------

DEFAULT_PLAN_CONFIG = {
    'free': {
        'max_products': 25,
        'features': {
            'custom_domain': False,
            'analytics': False,
            'export_csv': False,
            'discount_codes': False,
            'whatsapp_checkout': True,
            'pos_receipt': False
        }
    },
    'basic': {
        'max_products': 100,
        'features': {
            'custom_domain': False,
            'analytics': False,
            'export_csv': True,
            'discount_codes': True,
            'whatsapp_checkout': True,
            'pos_receipt': True
        }
    },
    'premium': {
        'max_products': 1000,
        'features': {
            'custom_domain': True,
            'analytics': True,
            'export_csv': True,
            'discount_codes': True,
            'whatsapp_checkout': True,
            'pos_receipt': True
        }
    }
}


def get_tenant_feature_flags(tenant) -> dict:
    if not tenant:
        return DEFAULT_PLAN_CONFIG['free']['features'].copy()

    plan = (tenant['plan'] if 'plan' in tenant.keys() else 'free') or 'free'
    base_features = DEFAULT_PLAN_CONFIG.get(plan, DEFAULT_PLAN_CONFIG['free'])['features'].copy()

    raw_flags = tenant['feature_flags'] if 'feature_flags' in tenant.keys() else None
    if raw_flags:
        try:
            overrides = json.loads(raw_flags) if isinstance(raw_flags, str) else raw_flags
            if isinstance(overrides, dict):
                base_features.update(overrides)
        except Exception:
            pass
    return base_features


# ---------------------------------------------------------------------------
# Master DB initialization
# ---------------------------------------------------------------------------

def init_master_db():
    """Initialize master database tables and seed defaults. Safe to call on every startup."""
    conn = get_master_db_connection()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS master_admins (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS tenants (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        slug TEXT NOT NULL UNIQUE,
        store_name TEXT NOT NULL,
        owner_name TEXT NOT NULL,
        owner_email TEXT,
        owner_phone TEXT,
        custom_domain TEXT UNIQUE,
        turso_db_url TEXT,
        turso_auth_token TEXT,
        admin_username TEXT,
        cloudinary_folder TEXT,
        plan TEXT DEFAULT 'free',
        theme TEXT DEFAULT 'standard',
        is_active INTEGER DEFAULT 1,
        max_products INTEGER DEFAULT 100,
        feature_flags TEXT DEFAULT '{}',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    for migration_sql in [
        "ALTER TABLE tenants ADD COLUMN feature_flags TEXT DEFAULT '{}'",
        "ALTER TABLE tenants ADD COLUMN theme TEXT DEFAULT 'standard'",
        "ALTER TABLE tenants ADD COLUMN turso_db_url TEXT",
        "ALTER TABLE tenants ADD COLUMN turso_auth_token TEXT",
        "ALTER TABLE tenants ADD COLUMN admin_username TEXT",
    ]:
        try:
            cur.execute(migration_sql)
        except Exception:
            pass

    cur.execute("SELECT COUNT(*) as cnt FROM master_admins")
    if cur.fetchone()['cnt'] == 0:
        default_user = os.environ.get('MASTER_ADMIN_USERNAME', 'master')
        env_pwd = os.environ.get('MASTER_ADMIN_PASSWORD', '')
        if env_pwd:
            cur.execute(
                "INSERT INTO master_admins (username, password_hash) VALUES (?, ?)",
                [default_user, _hash_password(env_pwd)]
            )
        elif os.environ.get('FLASK_ENV', 'development') == 'production':
            # Never create a master admin with a guessable default password on a live server.
            print('[Security] ERROR: MASTER_ADMIN_PASSWORD is not set, so NO master admin was created. '
                  'Set MASTER_ADMIN_PASSWORD (and MASTER_ADMIN_USERNAME) in Render and restart.', flush=True)
        else:
            # Local development only
            cur.execute(
                "INSERT INTO master_admins (username, password_hash) VALUES (?, ?)",
                [default_user, _hash_password('master123')]
            )
            print('[Security] DEV: created master admin "%s" with the dev password "master123".' % default_user, flush=True)
    else:
        try:
            cur.execute("SELECT password_hash FROM master_admins")
            for row in cur.fetchall():
                if _verify_password('master123', row['password_hash']):
                    print('[Security] WARNING: a master admin still uses the password "master123". Change it immediately.', flush=True)
        except Exception:
            pass

    cur.execute("SELECT COUNT(*) as cnt FROM tenants")
    if cur.fetchone()['cnt'] == 0:
        cur.execute("""
        INSERT INTO tenants (slug, store_name, owner_name, owner_email, plan, is_active, max_products, feature_flags)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, ['default', 'The Cozy Corner', 'Store Owner', 'owner@example.com',
              'free', 1, 100, json.dumps(DEFAULT_PLAN_CONFIG['free']['features'])])

    conn.commit()
    try:
        encrypt_plaintext_tenant_tokens(conn)
    except Exception as e:
        print(f"[Security] Could not encrypt existing store tokens yet: {e}", flush=True)
    try:
        backfill_admin_usernames(conn)
    except Exception as e:
        print(f"[Init] Could not copy admin usernames into the master table yet: {e}", flush=True)
    try:
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_tenants_admin_username "
                     "ON tenants(lower(admin_username)) WHERE admin_username IS NOT NULL")
        conn.commit()
    except Exception as e:
        print(f"[Init] WARNING: could not create the unique admin-username index: {e}", flush=True)
    conn.close()
    clear_tenant_cache()


# ---------------------------------------------------------------------------
# Tenant DB helpers
# ---------------------------------------------------------------------------

# Small in-memory cache so every page view doesn't hit the master database several times.
# Entries expire after TENANT_CACHE_SECONDS (default 60) and are cleared whenever a store is
# created, edited, suspended or deleted from this server.
_TENANT_CACHE_TTL = int(os.environ.get('TENANT_CACHE_SECONDS', '60'))
_tenant_cache = {}


def clear_tenant_cache():
    """Forget cached store lookups AND evict any cached DB connection (call after changing the tenants table)."""
    _tenant_cache.clear()
    _tenant_reusable_conns.clear()  # force fresh connection if credentials changed


def get_tenant_by_identifier(identifier: str):
    """Looks up tenant by slug or custom_domain (cached for a short time)."""
    now = time.time()
    hit = _tenant_cache.get(identifier)
    if hit and (now - hit[0]) < _TENANT_CACHE_TTL:
        return hit[1]

    conn = get_master_db_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM tenants WHERE slug = ? OR custom_domain = ? LIMIT 1",
            [identifier, identifier]
        )
        tenant = cur.fetchone()
    finally:
        conn.close()
    _tenant_cache[identifier] = (now, tenant)
    return tenant


def get_tenant_db_connection(tenant_slug: str):
    """
    Returns a connection to the specific tenant's database.
    Priority:
      1. Tenant's own Turso DB (cached per slug, auto-reconnects on stale errors)
      2. Default Turso DB (for 'default' tenant via TURSO_DB_URL env var)
      3. Local SQLite fallback (local dev only)
    """
    if not tenant_slug or tenant_slug == 'default':
        return Database().connect()

    # Return cached connection for this slug if available
    if tenant_slug in _tenant_reusable_conns:
        return _tenant_reusable_conns[tenant_slug]

    try:
        row = get_tenant_by_identifier(tenant_slug)

        if row and row['turso_db_url'] and row['turso_auth_token'] and HAS_LIBSQL:
            try:
                token = decrypt_token(row['turso_auth_token'])
            except RuntimeError as e:
                print(f"[DB] {e} (store '{tenant_slug}')", flush=True)
                raise
            cached = _ReusableTursoConn(row['turso_db_url'], token)
            _tenant_reusable_conns[tenant_slug] = cached
            print(f"[DB] Opened persistent Turso connection for tenant '{tenant_slug}'.", flush=True)
            return cached
    except RuntimeError:
        raise
    except Exception as e:
        print(f"[DB] Could not fetch Turso credentials for '{tenant_slug}': {e}")

    tenant_db_path = os.path.join(TENANTS_DIR, f"{tenant_slug}.db")
    return Database(local_path=tenant_db_path).connect()


def _is_unique_violation(exc) -> bool:
    return 'UNIQUE' in str(exc).upper()


def backfill_admin_usernames(conn):
    """Copy each store's admin username from its own database into tenants.admin_username.

    Runs at startup, only for stores that do not have it yet (normally once). If two legacy stores
    share a username, the older one keeps it and the newer one is left empty (and reported), so the
    unique index can still be created. A store whose database is unreachable is retried next start.
    """
    rows = conn.execute("SELECT id, slug FROM tenants WHERE admin_username IS NULL ORDER BY id").fetchall()
    if not rows:
        return
    taken = {r['k'] for r in conn.execute(
        "SELECT lower(admin_username) AS k FROM tenants WHERE admin_username IS NOT NULL").fetchall()}
    filled = 0
    for r in rows:
        try:
            t_conn = get_tenant_db_connection(r['slug'])
            try:
                u_row = t_conn.execute("SELECT value FROM settings WHERE key = 'admin_username'").fetchone()
            finally:
                t_conn.close()
        except Exception as e:
            print(f"[Init] Could not read the admin username of store '{r['slug']}' yet: {e}", flush=True)
            continue
        name = ((u_row['value'] if u_row else 'admin') or 'admin').strip() or 'admin'
        if name.lower() in taken:
            print(f"[Init] WARNING: store '{r['slug']}' uses the admin username '{name}', which another store already "
                  f"has. Give one of them a different username (Master > Edit store).", flush=True)
            continue
        try:
            conn.execute("UPDATE tenants SET admin_username = ? WHERE id = ?", [name, r['id']])
            conn.commit()
            taken.add(name.lower())
            filled += 1
        except Exception as e:   # e.g. another worker filled it first
            print(f"[Init] admin username for '{r['slug']}' not stored: {e}", flush=True)
    if filled:
        print(f"[Init] Stored admin usernames for {filled} store(s) in the master table.", flush=True)


def is_admin_username_taken(username: str, exclude_slug: str = None) -> bool:
    """True if a *different* store already uses this admin username (case-insensitive).

    One indexed query on the master table. Only stores that have no username stored yet (a startup
    backfill that could not reach their database) fall back to reading that store's own database.
    Suspended stores keep their username reserved.
    """
    username_lower = (username or '').strip().lower()
    if not username_lower:
        return False

    master_conn = get_master_db_connection()
    try:
        sql = "SELECT 1 AS hit FROM tenants WHERE lower(admin_username) = ?"
        args = [username_lower]
        if exclude_slug:
            sql += " AND slug != ?"
            args.append(exclude_slug)
        if master_conn.execute(sql + " LIMIT 1", args).fetchone():
            return True
        pending_sql = "SELECT slug FROM tenants WHERE admin_username IS NULL"
        pending_args = []
        if exclude_slug:
            pending_sql += " AND slug != ?"
            pending_args.append(exclude_slug)
        pending = [r['slug'] for r in master_conn.execute(pending_sql, pending_args).fetchall()]
    finally:
        master_conn.close()

    for slug in pending:
        try:
            t_conn = get_tenant_db_connection(slug)
            try:
                u_row = t_conn.execute("SELECT value FROM settings WHERE key = 'admin_username'").fetchone()
            finally:
                t_conn.close()
            if ((u_row['value'] if u_row else 'admin') or 'admin').strip().lower() == username_lower:
                return True
        except Exception:
            continue
    return False


def get_tenant_admin_username(slug: str):
    """The username stored in the master table (None if not stored yet)."""
    conn = get_master_db_connection()
    try:
        row = conn.execute("SELECT admin_username FROM tenants WHERE slug = ?", [slug]).fetchone()
        return row['admin_username'] if row else None
    finally:
        conn.close()


def set_tenant_admin_username(slug: str, username: str):
    """Store a store's admin username in the master table. The unique index makes the claim atomic:
    if another store already has the name this raises ValueError and nothing changes."""
    username = (username or '').strip()
    conn = get_master_db_connection()
    try:
        conn.execute("UPDATE tenants SET admin_username = ? WHERE slug = ?", [username, slug])
        conn.commit()
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        if _is_unique_violation(e):
            raise ValueError(f"Admin username '{username}' is already used by another store.")
        raise
    finally:
        conn.close()
    clear_tenant_cache()


def change_admin_username(slug: str, new_username: str, write_tenant_setting):
    """Rename a store's admin login. Claims the name in the master table first (unique), then calls
    write_tenant_setting(new_username) to update the store's own database; if that second step fails
    the claim is undone, so the two places never disagree. Raises ValueError if the name is taken."""
    old = get_tenant_admin_username(slug)
    set_tenant_admin_username(slug, new_username)
    try:
        write_tenant_setting(new_username.strip())
    except Exception:
        try:
            if old:
                set_tenant_admin_username(slug, old)
        except Exception:
            pass
        raise


def update_tenant_admin_password(slug: str, new_password: str):
    """Updates the admin_password for a tenant in their settings table."""
    pwd_hash = _hash_password(new_password)
    t_conn = get_tenant_db_connection(slug)
    t_conn.execute(
        "INSERT OR REPLACE INTO settings (key, value) VALUES ('admin_password', ?)",
        [pwd_hash]
    )
    t_conn.commit()
    t_conn.close()
    return True


def delete_tenant(tenant_id: int):
    """Deletes a tenant from master DB and removes their Turso DB or local SQLite file."""
    m_conn = get_master_db_connection()
    cur = m_conn.cursor()
    cur.execute(
        "SELECT slug, store_name, turso_db_url FROM tenants WHERE id = ?",
        [tenant_id]
    )
    tenant = cur.fetchone()
    if not tenant:
        m_conn.close()
        raise ValueError("Store tenant not found.")

    slug = tenant['slug']
    store_name = tenant['store_name']
    if slug == 'default':
        m_conn.close()
        raise ValueError("The default primary store cannot be deleted.")

    cur.execute("DELETE FROM tenants WHERE id = ?", [tenant_id])
    m_conn.commit()
    clear_tenant_cache()
    m_conn.close()

    if tenant['turso_db_url']:
        _delete_turso_tenant_db(slug)

    db_path = os.path.join(TENANTS_DIR, f"{slug}.db")
    if os.path.exists(db_path):
        try:
            os.remove(db_path)
        except Exception:
            pass

    return store_name


# Store identifiers end up in URLs (/s/<slug>) and, for local SQLite, in a file path - keep them strict.
SLUG_RE = re.compile(r'[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){1,38}[a-z0-9]')
RESERVED_SLUGS = {
    'admin', 'master', 'static', 'api', 's', 'health', 'diag', 'welcome', 'checkout', 'product',
    'order-success', 'login', 'logout', 'default', 'www', 'app', 'null', 'undefined',
}


def provision_new_tenant(slug: str, store_name: str, owner_name: str,
                         owner_email: str = '', owner_phone: str = '',
                         plan: str = 'free', theme: str = 'standard',
                         max_products: int = 100, custom_domain: str = '',
                         admin_username: str = 'admin',
                         admin_password: str = '',
                         feature_flags: dict = None):
    """
    Provisions a new tenant:
      1. Creates a dedicated Turso database (if Turso Platform API is configured).
      2. Inserts tenant record in master DB with Turso credentials.
      3. Initializes schema and seeds settings in the new tenant DB.
    """
    slug = slug.strip().lower()
    if not SLUG_RE.fullmatch(slug):
        raise ValueError("Store identifier must be 3-40 characters: lowercase letters, numbers and single hyphens "
                         "(for example 'my-shop').")
    if slug in RESERVED_SLUGS:
        raise ValueError(f"'{slug}' is a reserved name. Please choose a different store identifier.")
    pw_error = validate_new_password(admin_password or '', admin_username)
    if pw_error:
        raise ValueError(pw_error)
    master_conn = get_master_db_connection()
    m_cur = master_conn.cursor()

    m_cur.execute("SELECT id FROM tenants WHERE slug = ?", [slug])
    if m_cur.fetchone():
        master_conn.close()
        raise ValueError(f"Store identifier '{slug}' is already taken.")

    if custom_domain:
        m_cur.execute("SELECT id FROM tenants WHERE custom_domain = ?", [custom_domain])
        if m_cur.fetchone():
            master_conn.close()
            raise ValueError(f"Custom domain '{custom_domain}' is already assigned to another store.")

    # Enforce unique admin usernames across all shops
    user_to_check = (admin_username or 'admin').strip() or 'admin'
    if is_admin_username_taken(user_to_check):
        master_conn.close()
        raise ValueError(f"Admin username '{user_to_check}' is already used by another store. Please choose a different username.")

    resolved_features = DEFAULT_PLAN_CONFIG.get(plan, DEFAULT_PLAN_CONFIG['free'])['features'].copy()
    if feature_flags:
        resolved_features.update(feature_flags)
    flags_json = json.dumps(resolved_features)

    # Try to create a dedicated Turso database for this tenant
    tenant_turso_url, tenant_turso_token = _create_turso_tenant_db(slug)

    try:
        m_cur.execute("""
        INSERT INTO tenants (slug, store_name, owner_name, owner_email, owner_phone,
                             custom_domain, plan, theme, max_products, feature_flags,
                             turso_db_url, turso_auth_token, admin_username)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, [slug, store_name, owner_name, owner_email, owner_phone,
              custom_domain or None, plan, theme or 'standard', max_products, flags_json,
              tenant_turso_url, encrypt_token(tenant_turso_token), user_to_check])
        master_conn.commit()
    except Exception as e:
        # Two people creating stores at the same moment: the unique index lets only one win.
        try:
            master_conn.rollback()
        except Exception:
            pass
        master_conn.close()
        if tenant_turso_url:
            try:
                _delete_turso_tenant_db(slug)
            except Exception:
                pass
        if _is_unique_violation(e):
            raise ValueError(f"Admin username '{user_to_check}' (or the store identifier / domain) was just taken by "
                             f"another store. Please choose a different one.")
        raise
    clear_tenant_cache()
    master_conn.close()

    # Initialize tenant database (Turso or local SQLite)
    if tenant_turso_url and tenant_turso_token and HAS_LIBSQL:
        t_conn = _connect_turso(tenant_turso_url, tenant_turso_token)
    else:
        tenant_db_path = os.path.join(TENANTS_DIR, f"{slug}.db")
        t_conn = sqlite3.connect(tenant_db_path)
        t_conn.row_factory = sqlite3.Row

    base_dir = os.path.dirname(__file__)
    schema_path = os.path.join(base_dir, 'schema.sql')
    _execute_schema(t_conn, schema_path)

    user_to_set = (admin_username or 'admin').strip() or 'admin'
    pwd_hash = _hash_password(admin_password)
    t_conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('shop_name', ?)", [store_name])
    t_conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('admin_username', ?)", [user_to_set])
    t_conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('admin_password', ?)", [pwd_hash])
    if owner_phone:
        t_conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('whatsapp_number', ?)", [owner_phone])

    for migration in [
        "ALTER TABLE orders ADD COLUMN reserved_until TEXT",
        "ALTER TABLE customers ADD COLUMN post_office TEXT",
        "ALTER TABLE customers ADD COLUMN district TEXT",
        "ALTER TABLE customers ADD COLUMN landmark TEXT",
    ]:
        try:
            t_conn.execute(migration)
        except Exception:
            pass

    t_conn.commit()
    t_conn.close()
    return True


# ---------------------------------------------------------------------------
# Default database convenience helpers
# ---------------------------------------------------------------------------

_default_db = Database()


def get_connection():
    """Get a connection from the default (main) database."""
    return _default_db.connect()


def is_turso() -> bool:
    """Check if the default DB is using Turso."""
    return _default_db.is_turso