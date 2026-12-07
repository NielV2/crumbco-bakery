#!/usr/bin/env python3
"""Self-hosted API for Crumb & Co. Run with: python server.py"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent
COOKIE_NAME = "crumbco_session"
SESSION_SECONDS = 8 * 60 * 60
PASSWORD_ITERATIONS = 600_000
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
MAX_REQUEST_BYTES = 8 * 1024 * 1024
MAX_BACKUP_RECORDS = 10_000
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
LOGGER = logging.getLogger("crumbco")
_DUMMY_SALT = bytes.fromhex("c47207b21c789b5b95cd445384ec2f16")
_DUMMY_PASSWORD_HASH = hashlib.pbkdf2_hmac(
    "sha256", b"invalid-login-password", _DUMMY_SALT, PASSWORD_ITERATIONS
)


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class BakeryApplication:
    def __init__(self, database_path: Path, public_origin: str, cookie_secure: bool):
        parsed_origin = urlsplit(public_origin)
        if (
            parsed_origin.scheme not in {"http", "https"}
            or not parsed_origin.netloc
            or parsed_origin.path not in {"", "/"}
            or parsed_origin.query
            or parsed_origin.fragment
            or parsed_origin.username
            or parsed_origin.password
        ):
            raise ValueError("BAKERY_PUBLIC_ORIGIN must be an origin such as http://127.0.0.1:8000.")
        if parsed_origin.scheme == "https" and not cookie_secure:
            raise ValueError("Enable BAKERY_COOKIE_SECURE when using an HTTPS public origin.")

        self.database_path = database_path
        self.public_origin = public_origin.rstrip("/")
        self.public_netloc = parsed_origin.netloc.lower()
        self.cookie_secure = cookie_secure
        self.cookie_name = "__Host-crumbco_session" if cookie_secure else COOKIE_NAME
        self.setup_token_path = self.database_path.parent / "setup-token.txt"
        self.initialize_database()

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.database_path, timeout=15, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 15000")
        try:
            yield connection
        finally:
            connection.close()

    def initialize_database(self):
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS accounts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('staff', 'admin')),
                    status TEXT NOT NULL CHECK (status IN ('approved', 'pending')),
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER REFERENCES accounts(id) ON DELETE CASCADE,
                    csrf_token TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS registration_limits (
                    source_key TEXT PRIMARY KEY,
                    registrations INTEGER NOT NULL,
                    window_start INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS login_attempts (
                    attempt_key TEXT PRIMARY KEY,
                    attempts INTEGER NOT NULL,
                    locked_until INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS login_attempts_locked_until
                    ON login_attempts(locked_until);
                CREATE INDEX IF NOT EXISTS login_attempts_updated_at
                    ON login_attempts(updated_at);
                CREATE TABLE IF NOT EXISTS products (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    category TEXT NOT NULL DEFAULT '',
                    price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
                    stock INTEGER NOT NULL CHECK (stock >= 0)
                );
                CREATE TABLE IF NOT EXISTS sales (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    receipt TEXT NOT NULL UNIQUE,
                    total_cents INTEGER NOT NULL CHECK (total_cents >= 0),
                    units INTEGER NOT NULL CHECK (units > 0)
                );
                CREATE TABLE IF NOT EXISTS sale_lines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sale_id INTEGER NOT NULL REFERENCES sales(id) ON DELETE CASCADE,
                    product_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
                    quantity INTEGER NOT NULL CHECK (quantity > 0),
                    subtotal_cents INTEGER NOT NULL CHECK (subtotal_cents >= 0)
                );
                CREATE INDEX IF NOT EXISTS sales_timestamp ON sales(timestamp);
                CREATE INDEX IF NOT EXISTS sale_lines_sale_id ON sale_lines(sale_id);
            """)

        with self.connect() as connection:
            connection.execute("DELETE FROM sessions")

        if os.name != "nt":
            try:
                os.chmod(self.database_path.parent, 0o700)
                if self.database_path.exists():
                    os.chmod(self.database_path, 0o600)
            except OSError:
                LOGGER.warning("Could not restrict database file permissions; review host filesystem ACLs.")
        self.ensure_setup_token()

    def ensure_setup_token(self):
        with self.connect() as connection:
            owner_exists = connection.execute(
                "SELECT 1 FROM accounts WHERE role='admin' AND status='approved' LIMIT 1"
            ).fetchone()
            if owner_exists:
                connection.execute("DELETE FROM settings WHERE key='setup_token_hash'")
                try:
                    self.setup_token_path.unlink(missing_ok=True)
                except OSError:
                    LOGGER.warning("Could not remove a stale first-run setup token file.")
                return

            self.setup_token_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                token = self.setup_token_path.read_text(encoding="utf-8").strip()
            except FileNotFoundError:
                token = ""
            if not token:
                token = secrets.token_urlsafe(32)
                try:
                    descriptor = os.open(
                        self.setup_token_path,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                        0o600,
                    )
                except FileExistsError:
                    token = self.setup_token_path.read_text(encoding="utf-8").strip()
                else:
                    with os.fdopen(descriptor, "w", encoding="utf-8") as token_file:
                        token_file.write(token + "\n")
            token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
            connection.execute(
                "INSERT INTO settings(key, value) VALUES ('setup_token_hash', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (token_hash,),
            )

    def consume_setup_token_file(self):
        try:
            self.setup_token_path.unlink(missing_ok=True)
        except OSError:
            LOGGER.warning("The owner account was created, but the setup token file could not be removed.")

    @staticmethod
    def token_hash(token: str) -> str:
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    def create_session(self, connection: sqlite3.Connection, user_id: int | None):
        raw_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        connection.execute(
            "INSERT INTO sessions(token_hash, user_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)",
            (self.token_hash(raw_token), user_id, csrf_token, int(time.time()) + SESSION_SECONDS),
        )
        return raw_token, csrf_token

    def cookie_header(self, token: str, max_age: int = SESSION_SECONDS):
        attributes = [
            f"{self.cookie_name}={token}",
            "Path=/",
            "HttpOnly",
            "SameSite=Strict",
            f"Max-Age={max_age}",
        ]
        if self.cookie_secure:
            attributes.append("Secure")
        return "; ".join(attributes)


class BakeryHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, application):
        self.application = application
        super().__init__(address, BakeryRequestHandler)


class BakeryRequestHandler(BaseHTTPRequestHandler):
    server_version = "CrumbCo"
    sys_version = ""

    @property
    def application(self) -> BakeryApplication:
        return self.server.application

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Permitted-Cross-Domain-Policies", "none")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        )
        if self.application.cookie_secure:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, format_string, *args):
        LOGGER.info("%s - %s", self.client_address[0], format_string % args)

    def _handle(self, action):
        try:
            if self.headers.get("Host", "").lower() != self.application.public_netloc:
                raise ApiError(400, "Invalid host.")
            action()
        except ApiError as error:
            self._json_response(error.status, {"error": error.message})
        except sqlite3.IntegrityError:
            self._json_response(409, {"error": "The request conflicts with existing data."})
        except Exception:
            LOGGER.exception("Unhandled request error")
            self._json_response(500, {"error": "The server could not complete the request."})

    def do_GET(self):
        self._handle(self._get)

    def do_POST(self):
        self._handle(self._post)

    def do_PUT(self):
        self._handle(self._put)

    def do_DELETE(self):
        self._handle(self._delete)

    def _json_response(self, status: int, body: dict, cookie: str | None = None):
        encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(encoded)

    def _static_response(self, filename: str, content_type: str):
        path = ROOT / filename
        if not path.is_file():
            raise ApiError(404, "The requested page was not found.")
        content = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _origin_guard(self):
        origin = self.headers.get("Origin")
        if origin != self.application.public_origin:
            raise ApiError(403, "Request origin is not allowed.")

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ApiError(400, "Invalid request length.") from exc
        if length <= 0 or length > MAX_REQUEST_BYTES:
            raise ApiError(413 if length > MAX_REQUEST_BYTES else 400, "Invalid request body size.")
        if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
            raise ApiError(415, "Content-Type must be application/json.")
        try:
            body = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ApiError(400, "Request body must contain valid JSON.") from exc
        if not isinstance(body, dict):
            raise ApiError(400, "Request body must be a JSON object.")
        return body

    def _cookie_token(self) -> str | None:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        morsel = cookie.get(self.application.cookie_name)
        return morsel.value if morsel else None

    def _session(self, connection: sqlite3.Connection):
        token = self._cookie_token()
        if not token or len(token) > 128:
            return None
        token_hash = self.application.token_hash(token)
        row = connection.execute(
            "SELECT s.token_hash, s.user_id, s.csrf_token, s.expires_at, "
            "a.username, a.role, a.status "
            "FROM sessions s LEFT JOIN accounts a ON a.id=s.user_id "
            "WHERE s.token_hash=?",
            (token_hash,),
        ).fetchone()
        if not row:
            return None
        if row["expires_at"] <= int(time.time()):
            connection.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
            return None
        user = None
        if row["user_id"] is not None and row["status"] == "approved":
            user = {"id": row["user_id"], "username": row["username"], "role": row["role"]}
        return row, user

    def _require_csrf(self, session):
        if not session:
            raise ApiError(401, "Session expired. Refresh the page and sign in again.")
        supplied = self.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(supplied, session["csrf_token"]):
            raise ApiError(403, "Security token is missing or invalid. Refresh the page and try again.")

    @staticmethod
    def _require_user(user):
        if not user:
            raise ApiError(401, "Please sign in to continue.")
        return user

    @staticmethod
    def _require_admin(user):
        if not user or user["role"] != "admin":
            raise ApiError(403, "Administrator approval is required.")
        return user

    def _get(self):
        path = urlsplit(self.path).path
        if path in {"/", "/index.html"}:
            self._static_response("index.html", "text/html; charset=utf-8")
            return
        if path == "/app.js":
            self._static_response("app.js", "text/javascript; charset=utf-8")
            return
        if path == "/styles.css":
            self._static_response("styles.css", "text/css; charset=utf-8")
            return
        if not path.startswith("/api/"):
            raise ApiError(404, "The requested page was not found.")

        with self.application.connect() as connection:
            if path == "/api/session":
                connection.execute(
                    "DELETE FROM sessions WHERE expires_at <= ?",
                    (int(time.time()),),
                )
                current = self._session(connection)
                cookie = None
                if current is None:
                    token, csrf = self.application.create_session(connection, None)
                    cookie = self.application.cookie_header(token)
                    session = {"csrf_token": csrf}
                    user = None
                else:
                    session, user = current
                    csrf = session["csrf_token"]
                setup_needed = connection.execute(
                    "SELECT NOT EXISTS (SELECT 1 FROM accounts)"
                ).fetchone()[0]
                self._json_response(200, {
                    "csrfToken": csrf,
                    "needsSetup": bool(setup_needed),
                    "user": user,
                }, cookie)
                return

            current = self._session(connection)
            user = self._require_user(current[1] if current else None)
            if path == "/api/products":
                rows = connection.execute(
                    "SELECT id, name, category, price_cents, stock FROM products ORDER BY name COLLATE NOCASE"
                ).fetchall()
                self._json_response(200, {"records": [self._product_json(row) for row in rows]})
                return
            if path == "/api/sales":
                self._json_response(200, {"records": self._sales_json(connection)})
                return
            if path == "/api/admin/requests":
                self._require_admin(user)
                rows = connection.execute(
                    "SELECT id, username, role, created_at FROM accounts "
                    "WHERE status='pending' ORDER BY created_at, id"
                ).fetchall()
                self._json_response(200, {"requests": [
                    {
                        "id": row["id"],
                        "username": row["username"],
                        "role": row["role"],
                        "createdAt": row["created_at"],
                    }
                    for row in rows
                ]})
                return
        raise ApiError(404, "The requested API resource was not found.")

    @staticmethod
    def _product_json(row):
        return {
            "id": row["id"],
            "name": row["name"],
            "category": row["category"],
            "price": row["price_cents"] / 100,
            "stock": row["stock"],
        }

    @staticmethod
    def _sales_json(connection):
        sales = connection.execute(
            "SELECT id, timestamp, receipt, total_cents, units FROM sales ORDER BY timestamp DESC, id DESC"
        ).fetchall()
        if not sales:
            return []
        lines = connection.execute(
            "SELECT sale_id, product_id, name, price_cents, quantity, subtotal_cents "
            "FROM sale_lines ORDER BY id",
        ).fetchall()
        lines_by_sale = {}
        for line in lines:
            lines_by_sale.setdefault(line["sale_id"], []).append({
                "productId": line["product_id"],
                "name": line["name"],
                "price": line["price_cents"] / 100,
                "quantity": line["quantity"],
                "subtotal": line["subtotal_cents"] / 100,
            })
        return [{
            "id": row["id"],
            "timestamp": row["timestamp"],
            "receipt": row["receipt"],
            "total": row["total_cents"] / 100,
            "units": row["units"],
            "lines": lines_by_sale.get(row["id"], []),
        } for row in sales]

    def _post(self):
        self._origin_guard()
        path = urlsplit(self.path).path
        if not path.startswith("/api/"):
            raise ApiError(404, "The requested page was not found.")
        body = self._read_json()

        with self.application.connect() as connection:
            current = self._session(connection)
            session = current[0] if current else None
            self._require_csrf(session)
            user = current[1] if current else None

            if path == "/api/setup":
                if connection.execute("SELECT 1 FROM accounts LIMIT 1").fetchone():
                    raise ApiError(409, "Owner setup has already been completed.")
                setup_token = body.get("setupToken")
                if not isinstance(setup_token, str) or len(setup_token) > 128:
                    raise ApiError(403, "A valid one-time server setup token is required.")
                connection.execute("BEGIN IMMEDIATE")
                if connection.execute("SELECT 1 FROM accounts LIMIT 1").fetchone():
                    connection.rollback()
                    raise ApiError(409, "Owner setup has already been completed.")
                token_record = connection.execute(
                    "SELECT value FROM settings WHERE key='setup_token_hash'"
                ).fetchone()
                supplied_token_hash = hashlib.sha256(setup_token.encode("utf-8")).hexdigest()
                if not token_record or not hmac.compare_digest(
                    supplied_token_hash, token_record["value"]
                ):
                    connection.rollback()
                    raise ApiError(403, "A valid one-time server setup token is required.")
                username, salt, password_hash = self._new_account_fields(body)
                cursor = connection.execute(
                    "INSERT INTO accounts(username, password_salt, password_hash, role, status, created_at) "
                    "VALUES (?, ?, ?, 'admin', 'approved', ?)",
                    (username, salt, password_hash, self._now()),
                )
                user = {"id": cursor.lastrowid, "username": username, "role": "admin"}
                token, csrf = self._replace_session(connection, session, user["id"])
                connection.execute("DELETE FROM settings WHERE key='setup_token_hash'")
                connection.commit()
                self.application.consume_setup_token_file()
                self._json_response(201, {"user": user, "csrfToken": csrf},
                                    self.application.cookie_header(token))
                return

            if path == "/api/register":
                role = body.get("role")
                if role not in {"staff", "admin"}:
                    raise ApiError(400, "Choose a valid account role.")
                if not connection.execute(
                    "SELECT 1 FROM accounts WHERE role='admin' AND status='approved' LIMIT 1"
                ).fetchone():
                    raise ApiError(409, "Owner setup must be completed before registration.")
                self._check_registration_limit(connection)
                username, salt, password_hash = self._new_account_fields(body)
                status = "pending"
                connection.execute(
                    "INSERT INTO accounts(username, password_salt, password_hash, role, status, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (username, salt, password_hash, role, status, self._now()),
                )
                self._json_response(201, {"role": role, "status": status})
                return

            if path == "/api/login":
                self._login(connection, session, body)
                return

            if path == "/api/logout":
                token, csrf = self._replace_session(connection, session, None)
                self._json_response(200, {"csrfToken": csrf},
                                    self.application.cookie_header(token))
                return

            if path == "/api/sales":
                user = self._require_user(user)
                self._record_sale(connection, body, user)
                return
            if path == "/api/products":
                self._require_user(user)
                product = self._validate_product(body)
                cursor = connection.execute(
                    "INSERT INTO products(name, category, price_cents, stock) VALUES (?, ?, ?, ?)",
                    product,
                )
                row = connection.execute(
                    "SELECT id, name, category, price_cents, stock FROM products WHERE id=?",
                    (cursor.lastrowid,),
                ).fetchone()
                self._json_response(201, {"product": self._product_json(row)})
                return

            approval = re.fullmatch(r"/api/admin/requests/([1-9][0-9]*)/(approve|reject)", path)
            if approval:
                self._require_admin(user)
                self._review_admin_request(connection, int(approval.group(1)), approval.group(2))
                return

        raise ApiError(404, "The requested API resource was not found.")

    def _put(self):
        self._origin_guard()
        path = urlsplit(self.path).path
        if not path.startswith("/api/"):
            raise ApiError(404, "The requested page was not found.")
        body = self._read_json()
        with self.application.connect() as connection:
            current = self._session(connection)
            session = current[0] if current else None
            self._require_csrf(session)
            user = self._require_user(current[1] if current else None)
            if path == "/api/backup":
                self._require_admin(user)
                self._restore_backup(connection, body)
                self._json_response(200, {"ok": True})
                return
            product_match = re.fullmatch(r"/api/products/([1-9][0-9]*)", path)
            if product_match:
                product = self._validate_product(body)
                with connection:
                    cursor = connection.execute(
                        "UPDATE products SET name=?, category=?, price_cents=?, stock=? WHERE id=?",
                        (*product, int(product_match.group(1))),
                    )
                if cursor.rowcount == 0:
                    raise ApiError(404, "Product was not found.")
                self._json_response(200, {"product": self._product_json(
                    connection.execute("SELECT * FROM products WHERE id=?", (int(product_match.group(1)),)).fetchone()
                )})
                return
        raise ApiError(404, "The requested API resource was not found.")

    def _delete(self):
        self._origin_guard()
        path = urlsplit(self.path).path
        product_match = re.fullmatch(r"/api/products/([1-9][0-9]*)", path)
        if not product_match:
            raise ApiError(404, "The requested API resource was not found.")
        with self.application.connect() as connection:
            current = self._session(connection)
            session = current[0] if current else None
            self._require_csrf(session)
            self._require_user(current[1] if current else None)
            with connection:
                cursor = connection.execute("DELETE FROM products WHERE id=?",
                                            (int(product_match.group(1)),))
            if cursor.rowcount == 0:
                raise ApiError(404, "Product was not found.")
            self._json_response(200, {"ok": True})

    def _replace_session(self, connection, old_session, user_id):
        if old_session:
            connection.execute("DELETE FROM sessions WHERE token_hash=?",
                               (old_session["token_hash"],))
        return self.application.create_session(connection, user_id)

    def _check_registration_limit(self, connection):
        source = self.client_address[0] if self.client_address else "unknown"
        source_key = hashlib.sha256(source.encode("utf-8", "replace")).hexdigest()
        now = int(time.time())
        row = connection.execute(
            "SELECT registrations, window_start FROM registration_limits WHERE source_key=?",
            (source_key,),
        ).fetchone()
        if row and now-row["window_start"] < 3600 and row["registrations"] >= 20:
            raise ApiError(429, "Too many registrations from this connection. Try again later.")
        if row and now-row["window_start"] < 3600:
            registrations = row["registrations"] + 1
            window_start = row["window_start"]
        else:
            registrations = 1
            window_start = now
        connection.execute(
            "INSERT INTO registration_limits(source_key, registrations, window_start) "
            "VALUES (?, ?, ?) ON CONFLICT(source_key) DO UPDATE SET "
            "registrations=excluded.registrations, window_start=excluded.window_start",
            (source_key, registrations, window_start),
        )

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    @staticmethod
    def _new_account_fields(body):
        username = body.get("username")
        password = body.get("password")
        if not isinstance(username, str):
            raise ApiError(400, "Enter a valid username.")
        username = username.strip()
        if not USERNAME_PATTERN.fullmatch(username):
            raise ApiError(400, "Use 3–32 letters, numbers, periods, underscores, or hyphens.")
        if not isinstance(password, str) or not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH:
            raise ApiError(400, f"Password must be {PASSWORD_MIN_LENGTH}–{PASSWORD_MAX_LENGTH} characters.")
        if password.casefold() == username.casefold():
            raise ApiError(400, "Password must not be the same as the username.")
        try:
            encoded = password.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ApiError(400, "Password contains unsupported characters.") from exc
        salt = secrets.token_bytes(16)
        password_hash = hashlib.pbkdf2_hmac("sha256", encoded, salt, PASSWORD_ITERATIONS)
        return username, salt, password_hash

    def _login(self, connection, session, body):
        username = body.get("username")
        password = body.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            raise ApiError(400, "Enter your username and password.")
        username = username.strip()
        ip = self.client_address[0] if self.client_address else "unknown"
        attempt_key = hashlib.sha256(
            (username.casefold() + "\0" + ip).encode("utf-8", "replace")
        ).hexdigest()
        now = int(time.time())
        connection.execute(
            "DELETE FROM login_attempts WHERE updated_at < ?",
            (now - 86_400,),
        )
        attempt = connection.execute(
            "SELECT attempts, locked_until, updated_at FROM login_attempts WHERE attempt_key=?",
            (attempt_key,),
        ).fetchone()
        if attempt and attempt["locked_until"] > now:
            raise ApiError(429, "Too many sign-in attempts. Try again later.")
        account = connection.execute(
            "SELECT id, username, password_salt, password_hash, role, status "
            "FROM accounts WHERE username=? COLLATE NOCASE",
            (username if len(username) <= 32 else "",),
        ).fetchone()
        stored_hash = bytes(account["password_hash"]) if account else _DUMMY_PASSWORD_HASH
        salt = bytes(account["password_salt"]) if account else _DUMMY_SALT
        if len(password) > PASSWORD_MAX_LENGTH or len(username) > 32:
            supplied_hash = _DUMMY_PASSWORD_HASH
        else:
            try:
                encoded_password = password.encode("utf-8")
            except UnicodeEncodeError:
                supplied_hash = _DUMMY_PASSWORD_HASH
            else:
                supplied_hash = hashlib.pbkdf2_hmac(
                    "sha256", encoded_password, salt, PASSWORD_ITERATIONS
                )
        valid = hmac.compare_digest(supplied_hash, stored_hash)

        if not account or not valid:
            previous_attempts = (
                attempt["attempts"]
                if attempt and attempt["locked_until"] == 0
                and now-attempt["updated_at"] < 86_400
                else 0
            )
            attempts = previous_attempts + 1
            locked_until = now + 900 if attempts >= 5 else 0
            connection.execute(
                "INSERT INTO login_attempts(attempt_key, attempts, locked_until, updated_at) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT(attempt_key) DO UPDATE SET attempts=excluded.attempts, "
                "locked_until=excluded.locked_until, updated_at=excluded.updated_at",
                (attempt_key, attempts, locked_until, now),
            )
            raise ApiError(429 if locked_until else 401,
                           "Too many sign-in attempts. Try again later."
                           if locked_until else "Username or password is incorrect.")

        connection.execute("DELETE FROM login_attempts WHERE attempt_key=?", (attempt_key,))
        if account["status"] != "approved":
            raise ApiError(403, "This account is waiting for admin approval.")

        user = {"id": account["id"], "username": account["username"], "role": account["role"]}
        token, csrf = self._replace_session(connection, session, user["id"])
        self._json_response(200, {"user": user, "csrfToken": csrf},
                            self.application.cookie_header(token))

    def _review_admin_request(self, connection, account_id: int, action: str):
        connection.execute("BEGIN IMMEDIATE")
        try:
            account = connection.execute(
                "SELECT id FROM accounts WHERE id=? AND status='pending'",
                (account_id,),
            ).fetchone()
            if not account:
                raise ApiError(404, "That account request is no longer pending.")
            if action == "approve":
                connection.execute(
                    "UPDATE accounts SET status='approved' WHERE id=?", (account_id,)
                )
            else:
                connection.execute("DELETE FROM accounts WHERE id=?", (account_id,))
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        self._json_response(200, {"ok": True})

    @staticmethod
    def _validate_product(body):
        name = body.get("name")
        category = body.get("category", "")
        stock = body.get("stock")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 120:
            raise ApiError(400, "Product name must contain 1–120 characters.")
        if not isinstance(category, str) or len(category) > 60:
            raise ApiError(400, "Product category must be at most 60 characters.")
        if type(stock) is not int or not 0 <= stock <= 10_000_000:
            raise ApiError(400, "Stock must be a whole number between 0 and 10,000,000.")
        try:
            price = Decimal(str(body.get("price")))
            if not price.is_finite() or price < 0 or price > Decimal("100000000"):
                raise InvalidOperation
            cents = int((price * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
        except (InvalidOperation, ValueError):
            raise ApiError(400, "Price must be a valid amount between 0 and 100,000,000.")
        return name.strip(), category.strip(), cents, stock

    def _record_sale(self, connection, body, _user):
        lines = body.get("lines")
        if not isinstance(lines, list) or not lines or len(lines) > 100:
            raise ApiError(400, "A sale must contain between 1 and 100 product lines.")
        quantities = {}
        for line in lines:
            if not isinstance(line, dict):
                raise ApiError(400, "Sale contains an invalid line.")
            product_id = line.get("productId")
            quantity = line.get("quantity")
            if type(product_id) is not int or product_id < 1:
                raise ApiError(400, "Sale contains an invalid product.")
            if type(quantity) is not int or not 1 <= quantity <= 10_000_000:
                raise ApiError(400, "Sale quantities must be positive whole numbers.")
            quantities[product_id] = quantities.get(product_id, 0) + quantity
            if quantities[product_id] > 10_000_000:
                raise ApiError(400, "Requested quantity is too large.")

        connection.execute("BEGIN IMMEDIATE")
        saved_lines = []
        total_cents = 0
        units = 0
        for product_id, quantity in quantities.items():
            product = connection.execute(
                "SELECT id, name, price_cents, stock FROM products WHERE id=?",
                (product_id,),
            ).fetchone()
            if not product:
                connection.rollback()
                raise ApiError(409, "A selected product no longer exists.")
            if product["stock"] < quantity:
                connection.rollback()
                raise ApiError(409, f"Not enough stock for {product['name']}. Available: {product['stock']}.")
            subtotal = product["price_cents"] * quantity
            saved_lines.append({
                "productId": product["id"],
                "name": product["name"],
                "price": product["price_cents"] / 100,
                "quantity": quantity,
                "subtotal": subtotal / 100,
                "subtotal_cents": subtotal,
            })
            total_cents += subtotal
            units += quantity
        timestamp = self._now()
        receipt = "BS-" + str(int(time.time() * 1000)) + "-" + secrets.token_hex(2).upper()
        cursor = connection.execute(
            "INSERT INTO sales(timestamp, receipt, total_cents, units) VALUES (?, ?, ?, ?)",
            (timestamp, receipt, total_cents, units),
        )
        sale_id = cursor.lastrowid
        for line in saved_lines:
            connection.execute(
                "UPDATE products SET stock=stock-? WHERE id=?",
                (line["quantity"], line["productId"]),
            )
            connection.execute(
                "INSERT INTO sale_lines(sale_id, product_id, name, price_cents, quantity, subtotal_cents) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (sale_id, line["productId"], line["name"],
                 int(round(line["price"] * 100)), line["quantity"], line["subtotal_cents"]),
            )
        connection.commit()
        self._json_response(201, {"sale": {
            "id": sale_id,
            "timestamp": timestamp,
            "receipt": receipt,
            "lines": [{key: value for key, value in line.items() if key != "subtotal_cents"}
                      for line in saved_lines],
            "total": total_cents / 100,
            "units": units,
        }})

    def _restore_backup(self, connection, body):
        products = body.get("products")
        sales = body.get("sales")
        if (
            not isinstance(products, list) or not isinstance(sales, list)
            or len(products) > MAX_BACKUP_RECORDS or len(sales) > MAX_BACKUP_RECORDS
        ):
            raise ApiError(400, "Backup must contain valid product and sales lists.")

        validated_products = []
        product_ids = set()
        product_names = set()
        for item in products:
            if not isinstance(item, dict):
                raise ApiError(400, "Backup contains invalid product data.")
            product_id = item.get("id")
            if type(product_id) is not int or product_id < 1 or product_id in product_ids:
                raise ApiError(400, "Backup contains invalid product IDs.")
            product = self._validate_product(item)
            name_key = product[0].casefold()
            if name_key in product_names:
                raise ApiError(400, "Backup contains duplicate product names.")
            product_ids.add(product_id)
            product_names.add(name_key)
            validated_products.append((product_id, *product))

        validated_sales = []
        sale_ids = set()
        receipts = set()
        for item in sales:
            if not isinstance(item, dict):
                raise ApiError(400, "Backup contains invalid sales data.")
            sale_id = item.get("id")
            receipt = item.get("receipt")
            timestamp = item.get("timestamp")
            sale_lines = item.get("lines")
            if (
                type(sale_id) is not int or sale_id < 1 or sale_id in sale_ids
                or not isinstance(receipt, str) or not receipt or len(receipt) > 128
                or receipt in receipts
                or not isinstance(timestamp, str) or len(timestamp) > 64
                or not isinstance(sale_lines, list) or not sale_lines or len(sale_lines) > 100
            ):
                raise ApiError(400, "Backup contains invalid sale data.")
            try:
                datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ApiError(400, "Backup contains an invalid sale timestamp.") from exc
            validated_lines = []
            total_cents = 0
            units = 0
            for line in sale_lines:
                if not isinstance(line, dict):
                    raise ApiError(400, "Backup contains an invalid sale line.")
                product_id = line.get("productId")
                name = line.get("name")
                quantity = line.get("quantity")
                if type(product_id) is not int or product_id < 1:
                    raise ApiError(400, "Backup contains an invalid sale product ID.")
                if not isinstance(name, str) or not name or len(name) > 120:
                    raise ApiError(400, "Backup contains an invalid sale product name.")
                if type(quantity) is not int or not 1 <= quantity <= 10_000_000:
                    raise ApiError(400, "Backup contains an invalid sale quantity.")
                line_product = self._validate_product({
                    "name": name,
                    "category": "",
                    "price": line.get("price"),
                    "stock": 0,
                })
                expected_subtotal = line_product[2] * quantity
                supplied_subtotal = self._money_cents(line.get("subtotal"))
                if supplied_subtotal != expected_subtotal:
                    raise ApiError(400, "Backup line totals do not match their prices.")
                validated_lines.append((
                    product_id, name, line_product[2], quantity, expected_subtotal
                ))
                total_cents += expected_subtotal
                units += quantity
            if self._money_cents(item.get("total")) != total_cents or item.get("units") != units:
                raise ApiError(400, "Backup sale totals do not match their items.")
            sale_ids.add(sale_id)
            receipts.add(receipt)
            validated_sales.append((sale_id, timestamp, receipt, total_cents, units, validated_lines))

        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute("DELETE FROM sale_lines")
            connection.execute("DELETE FROM sales")
            connection.execute("DELETE FROM products")
            for product_id, name, category, price_cents, stock in validated_products:
                connection.execute(
                    "INSERT INTO products(id, name, category, price_cents, stock) VALUES (?, ?, ?, ?, ?)",
                    (product_id, name, category, price_cents, stock),
                )
            for sale_id, timestamp, receipt, total_cents, units, lines in validated_sales:
                connection.execute(
                    "INSERT INTO sales(id, timestamp, receipt, total_cents, units) VALUES (?, ?, ?, ?, ?)",
                    (sale_id, timestamp, receipt, total_cents, units),
                )
                for product_id, name, price_cents, quantity, subtotal_cents in lines:
                    connection.execute(
                        "INSERT INTO sale_lines(sale_id, product_id, name, price_cents, quantity, subtotal_cents) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (sale_id, product_id, name, price_cents, quantity, subtotal_cents),
                    )
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    @staticmethod
    def _money_cents(value):
        try:
            amount = Decimal(str(value))
            if not amount.is_finite() or amount < 0:
                raise InvalidOperation
            return int((amount * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
        except (InvalidOperation, ValueError):
            raise ApiError(400, "Backup contains an invalid monetary amount.")


def main():
    logging.basicConfig(
        level=os.environ.get("BAKERY_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(message)s",
    )
    bind_host = os.environ.get("BAKERY_BIND_HOST", "127.0.0.1")
    if bind_host not in {"127.0.0.1", "::1", "localhost"}:
        raise SystemExit("Bind only to loopback; use an HTTPS reverse proxy for remote access.")
    port = int(os.environ.get("BAKERY_PORT", "8000"))
    public_origin = os.environ.get("BAKERY_PUBLIC_ORIGIN", f"http://127.0.0.1:{port}")
    cookie_secure = os.environ.get("BAKERY_COOKIE_SECURE", "0") == "1"
    database_path = Path(os.environ.get(
        "BAKERY_DB_PATH", str(ROOT / "data" / "bakery.sqlite3")
    )).expanduser().resolve()
    application = BakeryApplication(database_path, public_origin, cookie_secure)
    server = BakeryHTTPServer((bind_host, port), application)
    LOGGER.info("Serving bakery system at %s", public_origin)
    LOGGER.info("SQLite database: %s", database_path)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOGGER.info("Shutting down")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
