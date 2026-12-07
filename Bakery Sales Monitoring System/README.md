# Crumb & Co. Bakery Sales Monitoring

## Run locally

Requires Python 3.11 or newer. The backend uses only Python's standard library.

```powershell
python server.py
```

Open `http://127.0.0.1:8000` in your browser. Do not open `index.html` directly. On first startup, the server creates a one-time owner setup token beside the SQLite database (by default, `data/setup-token.txt`); read it on the server and enter it in the setup form. The token is invalidated and removed when the owner account is created. All new staff and admin accounts require approval by an approved admin before they can sign in.

Accounts, product data, sales, sessions, and admin approvals are stored on the server in `data/bakery.sqlite3`. Account passwords are hashed on the server with PBKDF2-HMAC-SHA256. Sessions use HttpOnly, SameSite cookies, CSRF tokens, same-origin checks, and expire after eight hours. Restarting the server revokes active sessions, so users must sign in again. Five invalid sign-in attempts lock that username/source pair for fifteen minutes. New passwords must be 12–128 characters.

## Hosting and security

The server binds to loopback only by default. Do not expose its built-in HTTP server directly to a network. For remote use, keep the Python server on loopback behind a maintained HTTPS reverse proxy and set:

```powershell
$env:BAKERY_PUBLIC_ORIGIN = "https://bakery.example.com"
$env:BAKERY_COOKIE_SECURE = "1"
python server.py
```

The proxy must preserve the public `Host` header and forward the site to the loopback server. Restrict operating-system access to the project and database directory. Back up the SQLite database regularly and store backup files securely.

Optional settings are `BAKERY_PORT` (default `8000`) and `BAKERY_DB_PATH` (default `data/bakery.sqlite3`). The server intentionally refuses to bind to a non-loopback address.

## Existing browser-only records

After creating the server owner account, an admin can use **Backup & Restore → Import previous browser data** to migrate products and sales from the older browser-only version in that same browser. This replaces server products and sales after confirmation. Account records are never migrated; create new staff accounts and re-approve admin requests. A previously downloaded JSON backup can also be restored from that page.

For production or internet-facing deployment, have the hosting and reverse-proxy configuration reviewed and maintained; this application does not configure TLS certificates or host firewall rules for you.
