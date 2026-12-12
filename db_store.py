"""
PostgreSQL (Supabase / Neon / Render) Data Store, AES-256-GCM Vault,
IP-Locked Ephemeral Links, Link-Preview Bot Shield, API Keys, MCP OAuth 2.0,
Deep Audit Logs, and Portable Encrypted DB Export/Import.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

logger = logging.getLogger("db_store")

ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

LINK_PREVIEW_BOT_RE = re.compile(
    r"(TelegramBot|WhatsApp|Discordbot|Twitterbot|Slackbot|facebookexternalhit|"
    r"Facebot|LinkedInBot|Applebot|Googlebot|Bingbot|PreviewBot|Embedly|"
    r"SkypeUriPreview|Viber|Line/|Snapchat|Pinterest|vkShare|DuckDuckBot|"
    r"YandexBot|crawler|spider|headless|curl/|wget/|python-requests)",
    re.IGNORECASE,
)

SECRET_REDACT_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(ds_[A-Za-z0-9_]{8,})"), "[REDACTED_KEY]"),
    (re.compile(r"(https?://[^\s\"']+/c/)[A-Za-z0-9_\-]{16,}"), r"\1[REDACTED_COOKIE_TOKEN]"),
    (re.compile(r"(\"password\"\s*:\s*\")[^\"]+\""), r'\1[REDACTED]"'),
]


def rand_alnum(length: int) -> str:
    return "".join(secrets.choice(ALNUM) for _ in range(length))


def sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def redact_secrets(text: str) -> str:
    out = str(text or "")
    for pat, repl in SECRET_REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def parse_origins(raw: str) -> List[str]:
    """
    Accepts comma-separated bare domains OR full https:// URLs.
    Returns normalized base origins like ["https://myapp.onrender.com"].
    """
    items = []
    for part in (raw or "").split(","):
        s = part.strip().strip("\"'").rstrip("/")
        if not s:
            continue
        if not s.startswith(("http://", "https://")):
            s = "https://" + s
        # Keep scheme + host[:port] only (strip any trailing path for origin-only URLs)
        m = re.match(r"^(https?://[^/]+)", s)
        if m:
            items.append(m.group(1))
    return items


def primary_origin(raw: str) -> str:
    origins = parse_origins(raw)
    if origins:
        return origins[0]
    render_ext = os.getenv("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
    if render_ext:
        return render_ext
    return "http://localhost:10000"


def safe_parse_db_url(raw: str) -> str:
    """
    Safely normalizes PostgreSQL connection strings even when passwords contain
    unencoded special characters (@, #, ?, %, /) or accidental surrounding quotes.
    """
    s = (raw or "").strip().strip("\"'").strip()
    if not s:
        return ""
    if s.startswith("postgres://"):
        s = "postgresql://" + s[len("postgres://") :]
    if not s.startswith("postgresql://"):
        return s

    rest = s[len("postgresql://") :]
    # Split off query string if present (after last /dbname)
    if "@" not in rest:
        return s

    # Use rsplit on '@' so '@' inside password doesn't break host parsing
    auth_part, host_and_path = rest.rsplit("@", 1)
    if ":" in auth_part:
        user, pwd = auth_part.split(":", 1)
        # Decode first if already partially percent-encoded, then re-encode safely
        user_enc = quote(unquote(user), safe="")
        pwd_enc = quote(unquote(pwd), safe="")
        auth_safe = f"{user_enc}:{pwd_enc}"
    else:
        auth_safe = quote(unquote(auth_part), safe="")

    return f"postgresql://{auth_safe}@{host_and_path}"


def is_link_preview_bot(method: str, headers: Dict[str, str]) -> bool:
    """
    Detects link-preview bots, unfurlers, HEAD probes, and empty User-Agents
    BEFORE touching DB or locking IP on ephemeral links.
    """
    if method.upper() == "HEAD":
        return True
    h = {k.lower(): v for k, v in headers.items()}
    ua = (h.get("user-agent") or "").strip()
    if not ua or len(ua) < 8:
        return True
    purpose = (h.get("purpose") or h.get("x-purpose") or h.get("sec-purpose") or "").lower()
    if any(p in purpose for p in ("preview", "prefetch", "prerender")):
        return True
    if LINK_PREVIEW_BOT_RE.search(ua):
        return True
    return False


def get_client_ip(headers: Dict[str, str], fallback_host: str = "127.0.0.1") -> str:
    h = {k.lower(): v for k, v in headers.items()}
    for key in ("cf-connecting-ip", "true-client-ip", "x-real-ip", "x-forwarded-for"):
        val = (h.get(key) or "").strip()
        if val:
            return val.split(",")[0].strip()
    return fallback_host or "127.0.0.1"


# ---------------------------------------------------------------------------
# AES-256-GCM Encryption Helper
# ---------------------------------------------------------------------------


class CryptoBox:
    def __init__(self, master_key: str) -> None:
        raw = (master_key or "default-dev-master-key-change-me").encode("utf-8")
        self._key = hashlib.sha256(raw).digest()
        self._aes = AESGCM(self._key)

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return ""
        nonce = secrets.token_bytes(12)
        ct = self._aes.encrypt(nonce, plaintext.encode("utf-8"), None)
        return "v1:" + base64.b64encode(nonce + ct).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext:
            return ""
        if not ciphertext.startswith("v1:"):
            return ciphertext
        raw = base64.b64decode(ciphertext[3:].encode("ascii"))
        nonce, ct = raw[:12], raw[12:]
        return self._aes.decrypt(nonce, ct, None).decode("utf-8")

    @staticmethod
    def encrypt_portable(payload_obj: Dict[str, Any], password: str) -> Dict[str, Any]:
        salt = secrets.token_bytes(32)
        iv = secrets.token_bytes(12)
        iterations = 310_000
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
        aes = AESGCM(dk)
        plaintext = json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ct_and_tag = aes.encrypt(iv, plaintext, None)
        ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
        return {
            "format": "deepseek-enterprise-backup-v1",
            "exported_at": int(time.time()),
            "kdf": "PBKDF2-HMAC-SHA256",
            "kdf_params": {"iterations": iterations, "salt_b64": base64.b64encode(salt).decode("ascii")},
            "cipher": "AES-256-GCM",
            "iv_b64": base64.b64encode(iv).decode("ascii"),
            "tag_b64": base64.b64encode(tag).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        }

    @staticmethod
    def decrypt_portable(envelope: Dict[str, Any], password: str) -> Dict[str, Any]:
        if envelope.get("format") != "deepseek-enterprise-backup-v1":
            raise ValueError("Unsupported backup format.")
        kdf_p = envelope.get("kdf_params") or {}
        salt = base64.b64decode(kdf_p["salt_b64"])
        iterations = int(kdf_p.get("iterations", 310_000))
        iv = base64.b64decode(envelope["iv_b64"])
        tag = base64.b64decode(envelope["tag_b64"])
        ct = base64.b64decode(envelope["ciphertext_b64"])
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
        aes = AESGCM(dk)
        plaintext = aes.decrypt(iv, ct + tag, None)
        return json.loads(plaintext.decode("utf-8"))


# ---------------------------------------------------------------------------
# Sliding-Window Rate Limiter (RPM)
# ---------------------------------------------------------------------------


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, key_id: str, rpm_limit: int) -> Tuple[bool, int, int]:
        """Returns (allowed, remaining, reset_sec). rpm_limit <= 0 means unlimited."""
        if rpm_limit <= 0:
            return True, 999999, 0
        now = time.time()
        q = self._hits[key_id]
        while q and now - q[0] >= 60.0:
            q.popleft()
        if len(q) >= rpm_limit:
            reset_sec = max(1, int(60.0 - (now - q[0])))
            return False, 0, reset_sec
        q.append(now)
        return True, max(0, rpm_limit - len(q)), 60


# ---------------------------------------------------------------------------
# Main PostgreSQL Store
# ---------------------------------------------------------------------------


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ds_accounts (
    id SERIAL PRIMARY KEY,
    label TEXT NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'hosting',
    cookies_url TEXT DEFAULT '',
    token_url TEXT DEFAULT '',
    cookies_enc TEXT DEFAULT '',
    token_enc TEXT DEFAULT '',
    device_id TEXT DEFAULT '',
    account_email TEXT DEFAULT '',
    priority INTEGER NOT NULL DEFAULT 100,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    status TEXT NOT NULL DEFAULT 'unverified',
    last_error TEXT DEFAULT '',
    cooldown_until DOUBLE PRECISION NOT NULL DEFAULT 0,
    total_requests INTEGER NOT NULL DEFAULT 0,
    total_errors INTEGER NOT NULL DEFAULT 0,
    last_verified_at DOUBLE PRECISION NOT NULL DEFAULT 0,
    last_used_at DOUBLE PRECISION NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id SERIAL PRIMARY KEY,
    label TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT UNIQUE NOT NULL,
    scopes TEXT NOT NULL DEFAULT 'chat,search,reason,files,sessions,pool',
    rpm_limit INTEGER NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at DOUBLE PRECISION NOT NULL DEFAULT 0,
    request_count INTEGER NOT NULL DEFAULT 0,
    last_used_at DOUBLE PRECISION NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_clients (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    client_id TEXT UNIQUE NOT NULL,
    client_secret_enc TEXT NOT NULL,
    client_secret_hash TEXT NOT NULL,
    scopes TEXT NOT NULL DEFAULT 'mcp,chat,search,reason,sessions,pool',
    rpm_limit INTEGER NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    request_count INTEGER NOT NULL DEFAULT 0,
    last_used_at DOUBLE PRECISION NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    scopes TEXT NOT NULL,
    expires_at DOUBLE PRECISION NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS ephemeral_links (
    token_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    locked_ip TEXT DEFAULT '',
    expires_at DOUBLE PRECISION NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    ts DOUBLE PRECISION NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    meta_json TEXT DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_cat ON audit_logs (category);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class DBStore:
    def __init__(self, db_url: str, master_key: str) -> None:
        self.db_url = safe_parse_db_url(db_url)
        self.crypto = CryptoBox(master_key)
        self.limiter = SlidingWindowLimiter()
        self.pool: Optional[AsyncConnectionPool] = None

    async def init(self) -> None:
        if not self.db_url:
            raise RuntimeError("DB environment variable is missing! Set external PostgreSQL URL in DB.")
        self.pool = AsyncConnectionPool(
            conninfo=self.db_url,
            min_size=1,
            max_size=10,
            open=False,
            kwargs={"autocommit": True, "row_factory": dict_row, "prepare_threshold": None},
        )
        await self.pool.open()
        async with self.pool.connection() as conn:
            await conn.execute(SCHEMA_SQL)
        logger.info("PostgreSQL DB initialized cleanly.")

    async def close(self) -> None:
        if self.pool:
            await self.pool.close()
            self.pool = None

    # ---- Settings ----

    async def get_setting(self, key: str, default: str = "") -> str:
        async with self.pool.connection() as conn:
            cur = await conn.execute("SELECT value FROM app_settings WHERE key = %s", (key,))
            row = await cur.fetchone()
            return row["value"] if row else default

    async def set_setting(self, key: str, value: str) -> None:
        async with self.pool.connection() as conn:
            await conn.execute(
                "INSERT INTO app_settings (key, value) VALUES (%s, %s) "
                "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                (key, value),
            )

    # ---- Deep Audit Logs ----

    async def add_log(
        self,
        category: str,
        severity: str,
        message: str,
        meta: Optional[Dict[str, Any]] = None,
    ) -> None:
        try:
            safe_msg = redact_secrets(message)[:2000]
            safe_meta = redact_secrets(json.dumps(meta or {}, ensure_ascii=False))[:4000]
            async with self.pool.connection() as conn:
                await conn.execute(
                    "INSERT INTO audit_logs (ts, category, severity, message, meta_json) VALUES (%s, %s, %s, %s, %s)",
                    (time.time(), category.upper(), severity.upper(), safe_msg, safe_meta),
                )
        except Exception as exc:
            logger.debug("Audit log write skipped: %s", exc)

    async def query_logs(
        self,
        since_ts: Optional[float] = None,
        until_ts: Optional[float] = None,
        category: Optional[str] = None,
        severity: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 300,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if since_ts:
            clauses.append("ts >= %s")
            params.append(float(since_ts))
        if until_ts:
            clauses.append("ts <= %s")
            params.append(float(until_ts))
        if category and category.upper() != "ALL":
            clauses.append("category = %s")
            params.append(category.upper())
        if severity and severity.upper() != "ALL":
            clauses.append("severity = %s")
            params.append(severity.upper())
        if search:
            clauses.append("(message ILIKE %s OR meta_json ILIKE %s)")
            like = f"%{search.strip()}%"
            params.extend([like, like])

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        lim = max(1, min(int(limit), 1000))
        sql = f"SELECT id, ts, category, severity, message, meta_json FROM audit_logs {where} ORDER BY ts DESC LIMIT {lim}"
        async with self.pool.connection() as conn:
            cur = await conn.execute(sql, tuple(params))
            return await cur.fetchall()

    async def clear_logs(self) -> int:
        async with self.pool.connection() as conn:
            cur = await conn.execute("DELETE FROM audit_logs")
            return cur.rowcount or 0

    # ---- Ephemeral IP-Locked Links ----

    async def create_ephemeral_link(self, kind: str, ttl_minutes: int) -> str:
        token = secrets.token_hex(32)  # 64 chars
        now = time.time()
        async with self.pool.connection() as conn:
            await conn.execute(
                "INSERT INTO ephemeral_links (token_hash, kind, locked_ip, expires_at, revoked, created_at) "
                "VALUES (%s, %s, '', %s, FALSE, %s)",
                (sha256_hex(token), kind, now + ttl_minutes * 60, now),
            )
        return token

    async def verify_ephemeral_link(self, token: str, kind: str, client_ip: str) -> Optional[Dict[str, Any]]:
        if not token or len(token) < 32:
            return None
        th = sha256_hex(token)
        now = time.time()
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                "SELECT token_hash, kind, locked_ip, expires_at, revoked, created_at "
                "FROM ephemeral_links WHERE token_hash = %s AND kind = %s",
                (th, kind),
            )
            row = await cur.fetchone()
            if not row or row["revoked"] or row["expires_at"] < now:
                return None
            locked = (row["locked_ip"] or "").strip()
            if not locked:
                await conn.execute(
                    "UPDATE ephemeral_links SET locked_ip = %s WHERE token_hash = %s",
                    (client_ip, th),
                )
                row["locked_ip"] = client_ip
            elif locked != client_ip:
                return None
            return row

    async def revoke_ephemeral_links(self, kind: Optional[str] = None) -> int:
        async with self.pool.connection() as conn:
            if kind:
                cur = await conn.execute("UPDATE ephemeral_links SET revoked = TRUE WHERE kind = %s AND revoked = FALSE", (kind,))
            else:
                cur = await conn.execute("UPDATE ephemeral_links SET revoked = TRUE WHERE revoked = FALSE")
            return cur.rowcount or 0

    # ---- DeepSeek Accounts Pool ----

    def _decrypt_account_row(self, row: Dict[str, Any]) -> Dict[str, Any]:
        out = dict(row)
        out["cookies_raw"] = self.crypto.decrypt(row.get("cookies_enc") or "")
        out["token_raw"] = self.crypto.decrypt(row.get("token_enc") or "")
        out.pop("cookies_enc", None)
        out.pop("token_enc", None)
        return out

    async def list_accounts(self, include_secrets: bool = False) -> List[Dict[str, Any]]:
        async with self.pool.connection() as conn:
            cur = await conn.execute("SELECT * FROM ds_accounts ORDER BY priority ASC, id ASC")
            rows = await cur.fetchall()
        if include_secrets:
            return [self._decrypt_account_row(r) for r in rows]
        safe = []
        for r in rows:
            item = dict(r)
            item["has_cookies"] = bool(r.get("cookies_enc") or r.get("cookies_url"))
            item["has_token"] = bool(r.get("token_enc") or r.get("token_url"))
            item.pop("cookies_enc", None)
            item.pop("token_enc", None)
            safe.append(item)
        return safe

    async def get_account(self, account_id: int) -> Optional[Dict[str, Any]]:
        async with self.pool.connection() as conn:
            cur = await conn.execute("SELECT * FROM ds_accounts WHERE id = %s", (account_id,))
            row = await cur.fetchone()
            return self._decrypt_account_row(row) if row else None

    async def create_account(
        self,
        label: str,
        source_type: str,
        cookies_url: str,
        token_url: str,
        cookies_raw: str,
        token_raw: str,
        device_id: str,
        account_email: str,
        priority: int = 100,
        status: str = "healthy",
        last_error: str = "",
    ) -> int:
        now = time.time()
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                """
                INSERT INTO ds_accounts
                  (label, source_type, cookies_url, token_url, cookies_enc, token_enc, device_id,
                   account_email, priority, enabled, status, last_error, cooldown_until, last_verified_at, created_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,TRUE,%s,%s,0,%s,%s)
                RETURNING id
                """,
                (
                    label.strip(),
                    source_type,
                    cookies_url.strip(),
                    token_url.strip(),
                    self.crypto.encrypt(cookies_raw),
                    self.crypto.encrypt(token_raw),
                    device_id.strip(),
                    account_email.strip(),
                    int(priority),
                    status,
                    last_error[:500],
                    now if status == "healthy" else 0,
                    now,
                ),
            )
            row = await cur.fetchone()
            return int(row["id"])

    async def update_account(self, account_id: int, fields: Dict[str, Any]) -> bool:
        allowed = {}
        for k, v in fields.items():
            if k == "cookies_raw":
                allowed["cookies_enc"] = self.crypto.encrypt(str(v or ""))
            elif k == "token_raw":
                allowed["token_enc"] = self.crypto.encrypt(str(v or ""))
            elif k in (
                "label", "source_type", "cookies_url", "token_url", "device_id",
                "account_email", "priority", "enabled", "status", "last_error",
                "cooldown_until", "last_verified_at", "last_used_at",
            ):
                allowed[k] = v
        if not allowed:
            return False
        sets = ", ".join(f"{k} = %s" for k in allowed.keys())
        params = list(allowed.values()) + [account_id]
        async with self.pool.connection() as conn:
            cur = await conn.execute(f"UPDATE ds_accounts SET {sets} WHERE id = %s", tuple(params))
            return (cur.rowcount or 0) > 0

    async def bump_account_usage(self, account_id: int, ok: bool, error_msg: str = "", cooldown_sec: int = 0) -> None:
        now = time.time()
        async with self.pool.connection() as conn:
            if ok:
                await conn.execute(
                    "UPDATE ds_accounts SET total_requests = total_requests + 1, last_used_at = %s, "
                    "status = 'healthy', last_error = '', cooldown_until = 0 WHERE id = %s",
                    (now, account_id),
                )
            else:
                cd_until = (now + cooldown_sec) if cooldown_sec > 0 else 0
                new_status = "cooldown" if cooldown_sec > 0 else "error"
                await conn.execute(
                    "UPDATE ds_accounts SET total_errors = total_errors + 1, status = %s, "
                    "last_error = %s, cooldown_until = %s WHERE id = %s",
                    (new_status, error_msg[:500], cd_until, account_id),
                )

    async def delete_account(self, account_id: int) -> bool:
        async with self.pool.connection() as conn:
            cur = await conn.execute("DELETE FROM ds_accounts WHERE id = %s", (account_id,))
            return (cur.rowcount or 0) > 0

    # ---- API Keys ----

    async def create_api_key(self, label: str, scopes: str, rpm_limit: int = 0, expires_days: int = 0) -> Tuple[int, str]:
        raw_key = "ds_" + rand_alnum(29)  # 32 chars exact
        prefix = raw_key[:10] + "..." + raw_key[-4:]
        now = time.time()
        exp = (now + expires_days * 86400) if expires_days > 0 else 0
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                "INSERT INTO api_keys (label, key_prefix, key_hash, scopes, rpm_limit, enabled, expires_at, created_at) "
                "VALUES (%s,%s,%s,%s,%s,TRUE,%s,%s) RETURNING id",
                (label.strip(), prefix, sha256_hex(raw_key), scopes.strip(), int(rpm_limit), exp, now),
            )
            row = await cur.fetchone()
            return int(row["id"]), raw_key

    async def list_api_keys(self) -> List[Dict[str, Any]]:
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                "SELECT id, label, key_prefix, scopes, rpm_limit, enabled, expires_at, request_count, last_used_at, created_at "
                "FROM api_keys ORDER BY id DESC"
            )
            return await cur.fetchall()

    async def update_api_key(self, key_id: int, fields: Dict[str, Any]) -> bool:
        allowed = {k: v for k, v in fields.items() if k in ("label", "scopes", "rpm_limit", "enabled", "expires_at")}
        if not allowed:
            return False
        sets = ", ".join(f"{k} = %s" for k in allowed.keys())
        async with self.pool.connection() as conn:
            cur = await conn.execute(f"UPDATE api_keys SET {sets} WHERE id = %s", tuple(allowed.values()) + (key_id,))
            return (cur.rowcount or 0) > 0

    async def delete_api_key(self, key_id: int) -> bool:
        async with self.pool.connection() as conn:
            cur = await conn.execute("DELETE FROM api_keys WHERE id = %s", (key_id,))
            return (cur.rowcount or 0) > 0

    async def verify_api_key(self, raw_key: str) -> Optional[Dict[str, Any]]:
        if not raw_key:
            return None
        async with self.pool.connection() as conn:
            cur = await conn.execute("SELECT * FROM api_keys WHERE key_hash = %s", (sha256_hex(raw_key),))
            row = await cur.fetchone()
            if not row or not row["enabled"]:
                return None
            if row["expires_at"] and row["expires_at"] < time.time():
                return None
            await conn.execute(
                "UPDATE api_keys SET request_count = request_count + 1, last_used_at = %s WHERE id = %s",
                (time.time(), row["id"]),
            )
            return row

    # ---- MCP OAuth 2.0 Clients & Tokens ----

    async def create_oauth_client(self, name: str, scopes: str, rpm_limit: int = 0) -> Dict[str, Any]:
        cid = "ds_cid_" + rand_alnum(22)
        csec = "ds_csec_" + rand_alnum(32)
        now = time.time()
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                "INSERT INTO oauth_clients (name, client_id, client_secret_enc, client_secret_hash, scopes, rpm_limit, enabled, created_at) "
                "VALUES (%s,%s,%s,%s,%s,%s,TRUE,%s) RETURNING id",
                (name.strip(), cid, self.crypto.encrypt(csec), sha256_hex(csec), scopes.strip(), int(rpm_limit), now),
            )
            row = await cur.fetchone()
            return {"id": int(row["id"]), "name": name.strip(), "client_id": cid, "client_secret": csec, "scopes": scopes, "rpm_limit": rpm_limit}

    async def list_oauth_clients(self) -> List[Dict[str, Any]]:
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                "SELECT id, name, client_id, scopes, rpm_limit, enabled, request_count, last_used_at, created_at "
                "FROM oauth_clients ORDER BY id DESC"
            )
            return await cur.fetchall()

    async def update_oauth_client(self, cid_pk: int, fields: Dict[str, Any]) -> bool:
        allowed = {k: v for k, v in fields.items() if k in ("name", "scopes", "rpm_limit", "enabled")}
        if not allowed:
            return False
        sets = ", ".join(f"{k} = %s" for k in allowed.keys())
        async with self.pool.connection() as conn:
            cur = await conn.execute(f"UPDATE oauth_clients SET {sets} WHERE id = %s", tuple(allowed.values()) + (cid_pk,))
            return (cur.rowcount or 0) > 0

    async def delete_oauth_client(self, cid_pk: int) -> bool:
        async with self.pool.connection() as conn:
            cur = await conn.execute("DELETE FROM oauth_clients WHERE id = %s", (cid_pk,))
            return (cur.rowcount or 0) > 0

    async def issue_oauth_token(self, client_id: str, client_secret: str) -> Optional[Dict[str, Any]]:
        async with self.pool.connection() as conn:
            cur = await conn.execute("SELECT * FROM oauth_clients WHERE client_id = %s", (client_id,))
            row = await cur.fetchone()
            if not row or not row["enabled"]:
                return None
            if not hmac.compare_digest(row["client_secret_hash"], sha256_hex(client_secret)):
                return None
            access_token = "ds_mcp_" + rand_alnum(40)
            now = time.time()
            ttl = 86400  # 24 hours
            await conn.execute(
                "INSERT INTO oauth_tokens (token_hash, client_id, scopes, expires_at, created_at) VALUES (%s,%s,%s,%s,%s)",
                (sha256_hex(access_token), client_id, row["scopes"], now + ttl, now),
            )
            return {"access_token": access_token, "token_type": "Bearer", "expires_in": ttl, "scope": row["scopes"]}

    async def verify_oauth_token(self, token: str) -> Optional[Dict[str, Any]]:
        if not token:
            return None
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                """
                SELECT t.client_id, t.scopes, t.expires_at, c.rpm_limit, c.enabled, c.name
                FROM oauth_tokens t JOIN oauth_clients c ON t.client_id = c.client_id
                WHERE t.token_hash = %s
                """,
                (sha256_hex(token),),
            )
            row = await cur.fetchone()
            if not row or not row["enabled"] or row["expires_at"] < time.time():
                return None
            await conn.execute(
                "UPDATE oauth_clients SET request_count = request_count + 1, last_used_at = %s WHERE client_id = %s",
                (time.time(), row["client_id"]),
            )
            return row

    # ---- Portable AES-256-GCM Backup Export / Import ----

    async def export_backup(self, password: str) -> Dict[str, Any]:
        accounts = await self.list_accounts(include_secrets=True)
        async with self.pool.connection() as conn:
            keys = await (await conn.execute("SELECT * FROM api_keys ORDER BY id ASC")).fetchall()
            clients = await (await conn.execute("SELECT * FROM oauth_clients ORDER BY id ASC")).fetchall()
            settings = await (await conn.execute("SELECT * FROM app_settings")).fetchall()

        dec_clients = []
        for c in clients:
            item = dict(c)
            item["client_secret"] = self.crypto.decrypt(item.pop("client_secret_enc", ""))
            dec_clients.append(item)

        payload = {
            "accounts": accounts,
            "api_keys": [dict(k) for k in keys],
            "oauth_clients": dec_clients,
            "settings": {s["key"]: s["value"] for s in settings},
        }
        return CryptoBox.encrypt_portable(payload, password)

    async def import_backup(self, envelope: Dict[str, Any], password: str) -> Dict[str, int]:
        payload = CryptoBox.decrypt_portable(envelope, password)
        counts = {"accounts": 0, "api_keys": 0, "oauth_clients": 0, "settings": 0}
        async with self.pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("DELETE FROM ds_accounts")
                await conn.execute("DELETE FROM api_keys")
                await conn.execute("DELETE FROM oauth_clients")
                for a in payload.get("accounts") or []:
                    await conn.execute(
                        """
                        INSERT INTO ds_accounts
                          (label, source_type, cookies_url, token_url, cookies_enc, token_enc, device_id,
                           account_email, priority, enabled, status, last_error, cooldown_until,
                           total_requests, total_errors, last_verified_at, last_used_at, created_at)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                        """,
                        (
                            a.get("label", "Account"),
                            a.get("source_type", "direct"),
                            a.get("cookies_url", ""),
                            a.get("token_url", ""),
                            self.crypto.encrypt(a.get("cookies_raw", "")),
                            self.crypto.encrypt(a.get("token_raw", "")),
                            a.get("device_id", ""),
                            a.get("account_email", ""),
                            int(a.get("priority", 100)),
                            bool(a.get("enabled", True)),
                            a.get("status", "unverified"),
                            a.get("last_error", ""),
                            float(a.get("cooldown_until", 0)),
                            int(a.get("total_requests", 0)),
                            int(a.get("total_errors", 0)),
                            float(a.get("last_verified_at", 0)),
                            float(a.get("last_used_at", 0)),
                            float(a.get("created_at", time.time())),
                        ),
                    )
                    counts["accounts"] += 1

                for k in payload.get("api_keys") or []:
                    await conn.execute(
                        """
                        INSERT INTO api_keys
                          (label, key_prefix, key_hash, scopes, rpm_limit, enabled, expires_at, request_count, last_used_at, created_at)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                        """,
                        (
                            k["label"], k["key_prefix"], k["key_hash"], k.get("scopes", "chat,search,reason,files,sessions,pool"),
                            int(k.get("rpm_limit", 0)), bool(k.get("enabled", True)), float(k.get("expires_at", 0)),
                            int(k.get("request_count", 0)), float(k.get("last_used_at", 0)), float(k.get("created_at", time.time())),
                        ),
                    )
                    counts["api_keys"] += 1

                for c in payload.get("oauth_clients") or []:
                    sec = c.get("client_secret", "")
                    await conn.execute(
                        """
                        INSERT INTO oauth_clients
                          (name, client_id, client_secret_enc, client_secret_hash, scopes, rpm_limit, enabled, request_count, last_used_at, created_at)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                        """,
                        (
                            c["name"], c["client_id"], self.crypto.encrypt(sec), c.get("client_secret_hash") or sha256_hex(sec),
                            c.get("scopes", "mcp,chat,search,reason,sessions,pool"), int(c.get("rpm_limit", 0)),
                            bool(c.get("enabled", True)), int(c.get("request_count", 0)), float(c.get("last_used_at", 0)),
                            float(c.get("created_at", time.time())),
                        ),
                    )
                    counts["oauth_clients"] += 1

                for sk, sv in (payload.get("settings") or {}).items():
                    await conn.execute(
                        "INSERT INTO app_settings (key, value) VALUES (%s,%s) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                        (sk, str(sv)),
                    )
                    counts["settings"] += 1
        return counts
