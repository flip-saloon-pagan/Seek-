"""
DeepSeek Enterprise Platform — Render Web Service Entrypoint
- Stealth Mode: Zero public website (root / returns 0-byte 404); Admin Panel is 60m IP-locked via /admin
- Universal ENV Vars: DB, ORIGIN, MASTER_KEY, API_TOKEN, TG_BOT_TOKEN, TG_ID
- Telegram Bot: Owner-locked, Default OFF on boot, auto-syncs commands on boot, Webhook/Polling
- Unlimited Multi-Account DeepSeek Pool (Hosting /c/<token> URLs + Direct Paste + Live Verify + Auto-Failover)
- Full REST API (/v1/models, /v1/chat/completions, /api/v1/*) + Streamable HTTP MCP (/mcp) + OAuth 2.0
- Render + cron-job.org keep-alive (/health, /ping GET/HEAD)
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator, Dict, List, Optional, Set, Tuple

from fastapi import FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from telegram import Update
from telegram.ext import Application

from bot_handlers import DeepSeekBotController, register_handlers, sync_bot_commands
from db_store import (
    DBStore,
    get_client_ip,
    is_link_preview_bot,
    primary_origin,
)
from deepseek_pool import DeepSeekError, DeepSeekPoolManager
from web_ui import (
    DEFAULT_LOGO_SVG,
    render_admin_panel_html,
    render_api_docs_html,
    render_logs_page_html,
    render_mcp_docs_html,
)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("main")

START_TIME = time.time()
CRON_STATS: Dict[str, Any] = {"pings": 0, "last_ping_ts": None}

# Universal ENV vars
DB_URL = os.getenv("DB", "").strip()
ORIGIN_RAW = os.getenv("ORIGIN", "").strip()
APP_ORIGIN = primary_origin(ORIGIN_RAW)
MASTER_KEY = os.getenv("MASTER_KEY", "").strip() or secrets.token_hex(32)
API_TOKEN = os.getenv("API_TOKEN", "").strip()
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "").strip()
TG_ID_RAW = os.getenv("TG_ID", "").strip()

ALLOWED_IDS: Set[int] = set()
for _p in TG_ID_RAW.replace(";", ",").split(","):
    _p = _p.strip()
    if _p.lstrip("-").isdigit():
        ALLOWED_IDS.add(int(_p))

WEBHOOK_SECRET = secrets.token_urlsafe(24)

db_store = DBStore(DB_URL, MASTER_KEY)
ds_pool = DeepSeekPoolManager(db_store, APP_ORIGIN)
ptb_app: Optional[Application] = None
bot_ctrl: Optional[DeepSeekBotController] = None
polling_task: Optional[asyncio.Task] = None

ROBOTS_HEADERS = {"X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet", "Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"}


def _zero_404() -> Response:
    return Response(content=b"", status_code=404, headers=ROBOTS_HEADERS)


def _stats_provider() -> Dict[str, Any]:
    lp = CRON_STATS["last_ping_ts"]
    return {
        "uptime_sec": int(time.time() - START_TIME),
        "cron_pings": CRON_STATS["pings"],
        "last_ping_ago": f"{int(time.time() - lp)}s ago" if lp else "never",
    }


async def _get_logo_url() -> str:
    return (await db_store.get_setting("logo_url", "")) or DEFAULT_LOGO_SVG


# ---------------------------------------------------------------------------
# FastAPI Lifespan (DB Init + Telegram Auto-Sync on Boot)
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global ptb_app, bot_ctrl, polling_task
    await db_store.init()
    await db_store.add_log("SYSTEM", "INFO", f"DeepSeek Enterprise server booted (origin: {APP_ORIGIN}).")

    if TG_BOT_TOKEN:
        bot_ctrl = DeepSeekBotController(ds_pool, db_store, ALLOWED_IDS, APP_ORIGIN, _stats_provider)
        ptb_app = Application.builder().token(TG_BOT_TOKEN).build()
        register_handlers(ptb_app, bot_ctrl)
        await ptb_app.initialize()
        await ptb_app.start()
        await sync_bot_commands(ptb_app)

        if APP_ORIGIN.startswith("https://"):
            wh_url = f"{APP_ORIGIN}/tg-webhook/{WEBHOOK_SECRET}"
            try:
                await ptb_app.bot.set_webhook(url=wh_url, drop_pending_updates=False)
                logger.info("Telegram webhook registered at %s/tg-webhook/***", APP_ORIGIN)
            except Exception as exc:
                logger.error("Webhook setup failed, falling back to polling: %s", exc)
                polling_task = asyncio.create_task(ptb_app.updater.start_polling(drop_pending_updates=False))
        else:
            logger.info("Non-HTTPS ORIGIN (%s) — running Telegram polling mode.", APP_ORIGIN)
            polling_task = asyncio.create_task(ptb_app.updater.start_polling(drop_pending_updates=False))
    else:
        logger.warning("TG_BOT_TOKEN not set — running API/MCP-only mode.")

    yield

    if polling_task and not polling_task.done():
        polling_task.cancel()
    if ptb_app:
        try:
            if ptb_app.updater and ptb_app.updater.running:
                await ptb_app.updater.stop()
            await ptb_app.stop()
            await ptb_app.shutdown()
        except Exception:
            pass
    await ds_pool.close_all()
    await db_store.close()


app = FastAPI(title="DeepSeek Enterprise", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


# ---------------------------------------------------------------------------
# Keep-Alive & Telegram Webhook
# ---------------------------------------------------------------------------


@app.api_route("/health", methods=["GET", "HEAD"])
@app.api_route("/ping", methods=["GET", "HEAD"])
async def health_ping(request: Request):
    CRON_STATS["pings"] += 1
    CRON_STATS["last_ping_ts"] = time.time()
    if request.method == "HEAD":
        return Response(status_code=200)
    return {"ok": True, "service": "deepseek-enterprise", **_stats_provider()}


@app.post("/tg-webhook/{secret}")
async def telegram_webhook(secret: str, request: Request):
    if not ptb_app or not hmac.compare_digest(secret, WEBHOOK_SECRET):
        return _zero_404()
    try:
        data = await request.json()
        update = Update.de_json(data, ptb_app.bot)
        asyncio.create_task(ptb_app.process_update(update))
    except Exception as exc:
        logger.error("Webhook error: %s", exc)
    return {"ok": True}


# ---------------------------------------------------------------------------
# Ephemeral IP-Locked Helper (Bot Shield BEFORE DB / IP Lock)
# ---------------------------------------------------------------------------


async def _check_ephemeral(request: Request, token: str, kind: str) -> Optional[Dict[str, Any]]:
    if is_link_preview_bot(request.method, dict(request.headers)):
        return None
    ip = get_client_ip(dict(request.headers), request.client.host if request.client else "127.0.0.1")
    return await db_store.verify_ephemeral_link(token, kind, ip)


# ---------------------------------------------------------------------------
# Ephemeral Pages: /panel/{token}, /Rest-api/{token}, /mcp-docs/{token}, /logs/{token}
# ---------------------------------------------------------------------------


@app.get("/panel/{token}")
async def admin_panel_page(token: str, request: Request):
    row = await _check_ephemeral(request, token, "panel")
    if not row:
        return _zero_404()
    logo = await _get_logo_url()
    ttl = max(1, int(row["expires_at"] - time.time()))
    return HTMLResponse(
        render_admin_panel_html(token, APP_ORIGIN, logo, ttl, row["locked_ip"]),
        headers=ROBOTS_HEADERS,
    )


@app.get("/Rest-api/{token}")
async def api_docs_page(token: str, request: Request):
    row = await _check_ephemeral(request, token, "api_docs")
    if not row:
        return _zero_404()
    logo = await _get_logo_url()
    ttl = max(1, int(row["expires_at"] - time.time()))
    return HTMLResponse(render_api_docs_html(APP_ORIGIN, logo, ttl), headers=ROBOTS_HEADERS)


@app.get("/mcp-docs/{token}")
async def mcp_docs_page(token: str, request: Request):
    row = await _check_ephemeral(request, token, "mcp_docs")
    if not row:
        return _zero_404()
    logo = await _get_logo_url()
    ttl = max(1, int(row["expires_at"] - time.time()))
    return HTMLResponse(render_mcp_docs_html(APP_ORIGIN, logo, ttl), headers=ROBOTS_HEADERS)


@app.get("/logs/{token}")
async def logs_page(token: str, request: Request):
    row = await _check_ephemeral(request, token, "logs")
    if not row:
        return _zero_404()
    logo = await _get_logo_url()
    ttl = max(1, int(row["expires_at"] - time.time()))
    return HTMLResponse(render_logs_page_html(token, APP_ORIGIN, logo, ttl), headers=ROBOTS_HEADERS)


@app.get("/logs-api/{token}")
async def logs_ephemeral_api(
    token: str,
    request: Request,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
):
    row = await _check_ephemeral(request, token, "logs")
    if not row:
        return _zero_404()
    return await db_store.query_logs(category=category, severity=severity, search=search, limit=400)


# ---------------------------------------------------------------------------
# Admin Panel Backend APIs (/panel-api/{token}/*) — Strictly IP-Locked
# ---------------------------------------------------------------------------


async def _require_panel(token: str, request: Request) -> Dict[str, Any]:
    row = await _check_ephemeral(request, token, "panel")
    if not row:
        raise HTTPException(status_code=404, detail="")
    return row


@app.get("/panel-api/{token}/accounts")
async def panel_list_accounts(token: str, request: Request):
    await _require_panel(token, request)
    return await ds_pool.pool_summary()


@app.post("/panel-api/{token}/accounts/verify")
async def panel_verify_account_draft(token: str, request: Request):
    await _require_panel(token, request)
    body = await request.json()
    try:
        res = await ds_pool.verify_candidate(
            source_type=body.get("source_type", "hosting"),
            cookies_url=body.get("cookies_url", ""),
            token_url=body.get("token_url", ""),
            cookies_raw=body.get("cookies_raw", ""),
            token_raw=body.get("token_raw", ""),
            label=body.get("label", "Test"),
        )
        res.pop("cookies_raw", None)
        res.pop("token_raw", None)
        return res
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/panel-api/{token}/accounts")
async def panel_add_account(token: str, request: Request):
    await _require_panel(token, request)
    body = await request.json()
    try:
        return await ds_pool.add_account_verified(
            label=body.get("label", "DS-Account"),
            source_type=body.get("source_type", "hosting"),
            cookies_url=body.get("cookies_url", ""),
            token_url=body.get("token_url", ""),
            cookies_raw=body.get("cookies_raw", ""),
            token_raw=body.get("token_raw", ""),
            priority=int(body.get("priority", 100)),
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/panel-api/{token}/accounts/verify-all")
async def panel_verify_all(token: str, request: Request):
    await _require_panel(token, request)
    return {"results": await ds_pool.verify_all_accounts()}


@app.post("/panel-api/{token}/accounts/{account_id}/sync")
async def panel_sync_account(token: str, account_id: int, request: Request):
    await _require_panel(token, request)
    return await ds_pool.sync_and_verify_account(account_id)


@app.patch("/panel-api/{token}/accounts/{account_id}")
async def panel_update_account(token: str, account_id: int, request: Request):
    await _require_panel(token, request)
    body = await request.json()
    ok = await db_store.update_account(account_id, body)
    ds_pool.invalidate_client(account_id)
    return {"ok": ok}


@app.delete("/panel-api/{token}/accounts/{account_id}")
async def panel_delete_account(token: str, account_id: int, request: Request):
    await _require_panel(token, request)
    ok = await db_store.delete_account(account_id)
    ds_pool.invalidate_client(account_id)
    await db_store.add_log("POOL", "WARN", f"Deleted DeepSeek account #{account_id}.")
    return {"ok": ok}


@app.get("/panel-api/{token}/keys")
async def panel_list_keys(token: str, request: Request):
    await _require_panel(token, request)
    return await db_store.list_api_keys()


@app.post("/panel-api/{token}/keys")
async def panel_create_key(token: str, request: Request):
    await _require_panel(token, request)
    body = await request.json()
    kid, raw = await db_store.create_api_key(
        label=body.get("label", "API Key"),
        scopes=body.get("scopes", "chat,search,reason,files,sessions,pool"),
        rpm_limit=int(body.get("rpm_limit", 0)),
        expires_days=int(body.get("expires_days", 0)),
    )
    await db_store.add_log("AUTH", "INFO", f"Created API key #{kid} ({body.get('label', 'API Key')}).")
    return {"id": kid, "api_key": raw}


@app.patch("/panel-api/{token}/keys/{key_id}")
async def panel_update_key(token: str, key_id: int, request: Request):
    await _require_panel(token, request)
    body = await request.json()
    return {"ok": await db_store.update_api_key(key_id, body)}


@app.delete("/panel-api/{token}/keys/{key_id}")
async def panel_delete_key(token: str, key_id: int, request: Request):
    await _require_panel(token, request)
    ok = await db_store.delete_api_key(key_id)
    await db_store.add_log("AUTH", "WARN", f"Revoked API key #{key_id}.")
    return {"ok": ok}


@app.get("/panel-api/{token}/mcp-clients")
async def panel_list_mcp(token: str, request: Request):
    await _require_panel(token, request)
    return await db_store.list_oauth_clients()


@app.post("/panel-api/{token}/mcp-clients")
async def panel_create_mcp(token: str, request: Request):
    await _require_panel(token, request)
    body = await request.json()
    res = await db_store.create_oauth_client(
        name=body.get("name", "MCP Client"),
        scopes=body.get("scopes", "mcp,chat,search,reason,sessions,pool"),
        rpm_limit=int(body.get("rpm_limit", 0)),
    )
    await db_store.add_log("MCP", "INFO", f"Created OAuth 2.0 MCP client '{res['name']}'.")
    return res


@app.patch("/panel-api/{token}/mcp-clients/{cid_pk}")
async def panel_update_mcp(token: str, cid_pk: int, request: Request):
    await _require_panel(token, request)
    body = await request.json()
    return {"ok": await db_store.update_oauth_client(cid_pk, body)}


@app.delete("/panel-api/{token}/mcp-clients/{cid_pk}")
async def panel_delete_mcp(token: str, cid_pk: int, request: Request):
    await _require_panel(token, request)
    ok = await db_store.delete_oauth_client(cid_pk)
    await db_store.add_log("MCP", "WARN", f"Revoked OAuth 2.0 MCP client #{cid_pk}.")
    return {"ok": ok}


@app.get("/panel-api/{token}/logs")
async def panel_logs(
    token: str,
    request: Request,
    since_ts: Optional[float] = None,
    until_ts: Optional[float] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
):
    await _require_panel(token, request)
    return await db_store.query_logs(since_ts=since_ts, until_ts=until_ts, category=category, severity=severity, search=search, limit=400)


@app.delete("/panel-api/{token}/logs")
async def panel_clear_logs(token: str, request: Request):
    await _require_panel(token, request)
    return {"deleted": await db_store.clear_logs()}


@app.post("/panel-api/{token}/settings/logo")
async def panel_save_logo(token: str, request: Request):
    await _require_panel(token, request)
    body = await request.json()
    await db_store.set_setting("logo_url", str(body.get("logo_url", "")).strip())
    return {"ok": True}


@app.post("/panel-api/{token}/backup/export")
async def panel_backup_export(token: str, request: Request):
    await _require_panel(token, request)
    body = await request.json()
    pwd = str(body.get("password", ""))
    if len(pwd) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters.")
    await db_store.add_log("SYSTEM", "INFO", "Encrypted AES-256-GCM DB backup exported from Admin Panel.")
    return await db_store.export_backup(pwd)


@app.post("/panel-api/{token}/backup/import")
async def panel_backup_import(token: str, request: Request):
    await _require_panel(token, request)
    body = await request.json()
    try:
        counts = await db_store.import_backup(body.get("envelope") or {}, str(body.get("password", "")))
        await ds_pool.close_all()
        await db_store.add_log("SYSTEM", "INFO", f"Encrypted DB backup imported via Admin Panel: {counts}")
        return counts
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Decryption/import failed: {exc}")


@app.post("/panel-api/{token}/playground")
async def panel_playground(token: str, request: Request):
    await _require_panel(token, request)
    body = await request.json()
    res = await _collect_deepseek_chat(
        prompt=str(body.get("prompt", "")),
        thinking_enabled=bool(body.get("thinking_enabled", True)),
        search_enabled=bool(body.get("search_enabled", False)),
    )
    return res


@app.post("/panel-api/{token}/revoke")
async def panel_revoke_self(token: str, request: Request):
    await _require_panel(token, request)
    await db_store.revoke_ephemeral_links("panel")
    return {"ok": True}


# ---------------------------------------------------------------------------
# Unified API & MCP Auth Guard (Master API_TOKEN Unlimited + Scoped Keys + OAuth)
# ---------------------------------------------------------------------------


async def _authenticate_api(request: Request, required_scope: str = "chat") -> Dict[str, Any]:
    auth_hdr = (request.headers.get("authorization") or "").strip()
    token = ""
    if auth_hdr.lower().startswith("bearer "):
        token = auth_hdr[7:].strip()
    if not token:
        token = (request.headers.get("x-api-key") or "").strip()
    if not token:
        raise HTTPException(status_code=401, detail="Missing Authorization Bearer token or X-API-Key.")

    # 1. Universal Master API_TOKEN — ALWAYS unlimited, full scopes
    if API_TOKEN and hmac.compare_digest(token, API_TOKEN):
        return {"kind": "master", "id": "master", "scopes": {"*"}, "rpm": 0}

    # 2. Scoped API Key (ds_...)
    if token.startswith("ds_") and not token.startswith("ds_mcp_"):
        row = await db_store.verify_api_key(token)
        if not row:
            raise HTTPException(status_code=401, detail="Invalid, disabled, or expired API key.")
        scopes = {s.strip().lower() for s in (row["scopes"] or "").split(",") if s.strip()}
        if "*" not in scopes and required_scope not in scopes:
            raise HTTPException(status_code=403, detail=f"API key missing required scope: {required_scope}")
        allowed, rem, reset = db_store.limiter.check(f"key:{row['id']}", int(row["rpm_limit"]))
        if not allowed:
            raise HTTPException(status_code=429, detail=f"Rate limit exceeded. Retry in {reset}s.")
        return {"kind": "api_key", "id": f"key:{row['id']}", "label": row["label"], "scopes": scopes, "rpm": row["rpm_limit"], "remaining": rem}

    # 3. OAuth 2.0 Bearer Token (ds_mcp_...)
    if token.startswith("ds_mcp_"):
        row = await db_store.verify_oauth_token(token)
        if not row:
            raise HTTPException(status_code=401, detail="Invalid or expired OAuth 2.0 access token.")
        scopes = {s.strip().lower() for s in (row["scopes"] or "").split(",") if s.strip()}
        if "*" not in scopes and required_scope not in scopes:
            raise HTTPException(status_code=403, detail=f"OAuth token missing scope: {required_scope}")
        allowed, rem, reset = db_store.limiter.check(f"oauth:{row['client_id']}", int(row["rpm_limit"]))
        if not allowed:
            raise HTTPException(status_code=429, detail=f"Rate limit exceeded. Retry in {reset}s.")
        return {"kind": "oauth", "id": row["client_id"], "label": row["name"], "scopes": scopes, "rpm": row["rpm_limit"], "remaining": rem}

    raise HTTPException(status_code=401, detail="Invalid credentials.")


async def _collect_deepseek_chat(
    prompt: str,
    session_id: Optional[str] = None,
    parent_message_id: Optional[int] = None,
    thinking_enabled: bool = True,
    search_enabled: bool = False,
    ref_file_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    thinking_parts: List[str] = []
    content_parts: List[str] = []
    citations: List[Dict[str, str]] = []
    seen_urls: Set[str] = set()
    final_sid = session_id or ""
    final_mid: Optional[int] = None
    account_used = ""
    failover_msg = ""

    async for d in ds_pool.stream_chat(
        prompt=prompt,
        session_id=session_id,
        parent_message_id=parent_message_id,
        thinking_enabled=thinking_enabled,
        search_enabled=search_enabled,
        ref_file_ids=ref_file_ids,
    ):
        if d.session_id:
            final_sid = d.session_id
        if d.account_label:
            account_used = d.account_label
        if d.kind == "failover":
            failover_msg = d.text
        elif d.kind == "thinking":
            thinking_parts.append(d.text)
        elif d.kind == "content":
            content_parts.append(d.text)
        elif d.kind == "search":
            for r in d.search_results:
                if r["url"] not in seen_urls:
                    seen_urls.add(r["url"])
                    citations.append(r)
        elif d.kind in ("meta", "done") and d.message_id is not None:
            final_mid = d.message_id

    return {
        "session_id": final_sid,
        "message_id": final_mid,
        "account_used": account_used,
        "failover": failover_msg or None,
        "thinking": "".join(thinking_parts).strip(),
        "content": "".join(content_parts).strip(),
        "citations": citations,
    }


# ---------------------------------------------------------------------------
# OpenAI-Compatible REST API (/v1/models, /v1/chat/completions)
# ---------------------------------------------------------------------------


OPENAI_MODELS = [
    {"id": "deepseek-chat", "object": "model", "owned_by": "deepseek-enterprise"},
    {"id": "deepseek-reasoner", "object": "model", "owned_by": "deepseek-enterprise"},
    {"id": "deepseek-chat-search", "object": "model", "owned_by": "deepseek-enterprise"},
    {"id": "deepseek-reasoner-search", "object": "model", "owned_by": "deepseek-enterprise"},
]


@app.get("/v1/models")
async def openai_list_models(request: Request):
    await _authenticate_api(request, "chat")
    return {"object": "list", "data": OPENAI_MODELS}


@app.post("/v1/chat/completions")
async def openai_chat_completions(request: Request):
    principal = await _authenticate_api(request, "chat")
    body = await request.json()
    model = str(body.get("model") or "deepseek-chat")
    messages = body.get("messages") or []
    stream = bool(body.get("stream", False))

    # Build prompt from messages
    if isinstance(messages, list) and messages:
        prompt_parts = []
        for m in messages:
            role = str(m.get("role", "user"))
            c = m.get("content", "")
            if isinstance(c, list):
                c = "\n".join(str(p.get("text", "")) for p in c if isinstance(p, dict))
            if len(messages) == 1 and role == "user":
                prompt_parts.append(str(c))
            else:
                prompt_parts.append(f"[{role.upper()}]: {c}")
        prompt = "\n\n".join(prompt_parts).strip()
    else:
        prompt = str(body.get("prompt") or "").strip()

    if not prompt:
        raise HTTPException(status_code=400, detail="Empty messages/prompt.")

    thinking = bool(body.get("thinking_enabled", "reasoner" in model or body.get("reasoning_effort") in ("medium", "high", "max")))
    search = bool(body.get("search_enabled", "search" in model or body.get("web_search") or body.get("web_search_options")))
    session_id = body.get("session_id")
    parent_mid = body.get("parent_message_id")
    ref_files = body.get("ref_file_ids") or []

    await db_store.add_log("API", "INFO", f"/v1/chat/completions model={model} stream={stream} think={thinking} search={search} caller={principal['id']}")

    if stream:
        cid = "chatcmpl-" + uuid.uuid4().hex[:20]
        created = int(time.time())

        async def _sse_gen() -> AsyncGenerator[str, None]:
            try:
                async for d in ds_pool.stream_chat(
                    prompt=prompt,
                    session_id=session_id,
                    parent_message_id=parent_mid,
                    thinking_enabled=thinking,
                    search_enabled=search,
                    ref_file_ids=ref_files,
                ):
                    if d.kind == "thinking" and d.text:
                        chunk = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [{"index": 0, "delta": {"reasoning_content": d.text}, "finish_reason": None}]}
                        yield f"data: {json.dumps(chunk)}\n\n"
                    elif d.kind == "content" and d.text:
                        chunk = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [{"index": 0, "delta": {"content": d.text}, "finish_reason": None}]}
                        yield f"data: {json.dumps(chunk)}\n\n"
                    elif d.kind == "done":
                        end_chunk = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": model, "session_id": d.session_id, "message_id": d.message_id, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
                        yield f"data: {json.dumps(end_chunk)}\n\n"
                yield "data: [DONE]\n\n"
            except Exception as exc:
                yield f"data: {json.dumps({'error': {'message': str(exc)}})}\n\n"

        return StreamingResponse(_sse_gen(), media_type="text/event-stream")

    try:
        res = await _collect_deepseek_chat(prompt, session_id, parent_mid, thinking, search, ref_files)
    except DeepSeekError as exc:
        raise HTTPException(status_code=502, detail=str(exc))

    return {
        "id": "chatcmpl-" + uuid.uuid4().hex[:20],
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "session_id": res["session_id"],
        "message_id": res["message_id"],
        "account_used": res["account_used"],
        "citations": res["citations"],
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": res["content"],
                    "reasoning_content": res["thinking"] or None,
                },
                "finish_reason": "stop",
            }
        ],
    }


# ---------------------------------------------------------------------------
# Native Advanced DeepSeek REST API (/api/v1/*)
# ---------------------------------------------------------------------------


@app.post("/api/v1/chat")
async def native_chat(request: Request):
    principal = await _authenticate_api(request, "chat")
    body = await request.json()
    prompt = str(body.get("prompt") or "").strip()
    if not prompt:
        raise HTTPException(status_code=400, detail="Missing 'prompt'.")
    thinking = bool(body.get("thinking_enabled", True))
    search = bool(body.get("search_enabled", False))
    stream = bool(body.get("stream", False))
    session_id = body.get("session_id")
    parent_mid = body.get("parent_message_id")
    ref_files = body.get("ref_file_ids") or []

    await db_store.add_log("API", "INFO", f"/api/v1/chat stream={stream} think={thinking} search={search} caller={principal['id']}")

    if stream:
        async def _sse() -> AsyncGenerator[str, None]:
            try:
                async for d in ds_pool.stream_chat(prompt, session_id, parent_mid, thinking, search, ref_files):
                    evt = {
                        "kind": d.kind,
                        "text": d.text,
                        "session_id": d.session_id,
                        "message_id": d.message_id,
                        "account": d.account_label,
                        "citations": d.search_results,
                    }
                    yield f"data: {json.dumps(evt)}\n\n"
                yield "data: [DONE]\n\n"
            except Exception as exc:
                yield f"data: {json.dumps({'kind': 'error', 'text': str(exc)})}\n\n"
        return StreamingResponse(_sse(), media_type="text/event-stream")

    try:
        return await _collect_deepseek_chat(prompt, session_id, parent_mid, thinking, search, ref_files)
    except DeepSeekError as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@app.post("/api/v1/sessions")
async def native_create_session(request: Request):
    await _authenticate_api(request, "sessions")
    sid, aid, label = await ds_pool.create_session()
    return {"ok": True, "session_id": sid, "account_id": aid, "account_label": label}


@app.delete("/api/v1/sessions/{session_id}")
async def native_delete_session(session_id: str, request: Request):
    await _authenticate_api(request, "sessions")
    await ds_pool.delete_session(session_id)
    return {"ok": True, "session_id": session_id}


@app.post("/api/v1/stop")
async def native_stop_stream(request: Request):
    await _authenticate_api(request, "chat")
    body = await request.json()
    await ds_pool.stop_stream(str(body.get("session_id", "")), body.get("message_id"))
    return {"ok": True}


@app.post("/api/v1/files/upload")
async def native_upload_file(request: Request, file: UploadFile = File(...), session_id: Optional[str] = Form(None)):
    await _authenticate_api(request, "files")
    data = await file.read()
    fid, aid = await ds_pool.upload_file(file.filename or "upload.bin", data, file.content_type or "application/octet-stream", session_id=session_id)
    return {"ok": True, "file_id": fid, "account_id": aid, "filename": file.filename}


@app.get("/api/v1/pool/status")
async def native_pool_status(request: Request):
    await _authenticate_api(request, "pool")
    return await ds_pool.pool_summary()


@app.post("/api/v1/pool/verify-all")
async def native_pool_verify_all(request: Request):
    await _authenticate_api(request, "pool")
    return {"results": await ds_pool.verify_all_accounts()}


# ---------------------------------------------------------------------------
# OAuth 2.0 Discovery + Token Endpoint + Streamable HTTP MCP Server (/mcp)
# ---------------------------------------------------------------------------


@app.get("/.well-known/oauth-protected-resource")
async def oauth_protected_resource():
    return {
        "resource": f"{APP_ORIGIN}/mcp",
        "authorization_servers": [APP_ORIGIN],
        "bearer_methods_supported": ["header"],
    }


@app.get("/.well-known/oauth-authorization-server")
async def oauth_auth_server():
    return {
        "issuer": APP_ORIGIN,
        "token_endpoint": f"{APP_ORIGIN}/oauth/token",
        "grant_types_supported": ["client_credentials"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "scopes_supported": ["mcp", "chat", "search", "reason", "sessions", "pool"],
    }


@app.post("/oauth/token")
async def oauth_token_endpoint(request: Request):
    ctype = (request.headers.get("content-type") or "").lower()
    if "application/json" in ctype:
        body = await request.json()
    else:
        form = await request.form()
        body = dict(form)
    cid = str(body.get("client_id") or "").strip()
    csec = str(body.get("client_secret") or "").strip()
    if not cid or not csec:
        raise HTTPException(status_code=400, detail="client_id and client_secret required.")
    tok = await db_store.issue_oauth_token(cid, csec)
    if not tok:
        await db_store.add_log("MCP", "WARN", f"Failed OAuth token request for client_id={cid}.")
        raise HTTPException(status_code=401, detail="Invalid OAuth client credentials.")
    await db_store.add_log("MCP", "INFO", f"Issued OAuth 2.0 Bearer token for client_id={cid}.")
    return tok


MCP_TOOLS = [
    {
        "name": "deepseek_chat",
        "description": "Chat with DeepSeek (supports R1 DeepThink, live Web Search, multi-turn session_id, and automatic multi-account failover).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "description": "User prompt"},
                "thinking_enabled": {"type": "boolean", "default": True},
                "search_enabled": {"type": "boolean", "default": False},
                "session_id": {"type": "string", "description": "Optional existing DeepSeek session_id"},
                "parent_message_id": {"type": "integer", "description": "Optional parent message_id for follow-up"},
            },
            "required": ["prompt"],
        },
    },
    {
        "name": "deepseek_search",
        "description": "Run a live Web-Search-enabled DeepSeek research query returning answer + clickable citations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search / research question"},
                "thinking_enabled": {"type": "boolean", "default": True},
            },
            "required": ["query"],
        },
    },
    {
        "name": "deepseek_reason",
        "description": "Run DeepSeek R1 DeepThink reasoning returning both the thinking trace and final answer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "problem": {"type": "string", "description": "Complex reasoning, math, or coding problem"},
                "search_enabled": {"type": "boolean", "default": False},
            },
            "required": ["problem"],
        },
    },
    {
        "name": "deepseek_new_session",
        "description": "Create a fresh DeepSeek chat session for multi-turn conversations.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "deepseek_delete_session",
        "description": "Delete an existing DeepSeek chat session.",
        "inputSchema": {
            "type": "object",
            "properties": {"session_id": {"type": "string"}},
            "required": ["session_id"],
        },
    },
    {
        "name": "deepseek_pool_status",
        "description": "Inspect live health, cooldowns, request counts, and failover stats of the DeepSeek multi-account pool.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


@app.post("/mcp")
async def mcp_endpoint(request: Request):
    principal = await _authenticate_api(request, "mcp")
    req = await request.json()
    rpc_id = req.get("id")
    method = str(req.get("method") or "")
    params = req.get("params") or {}

    if method == "initialize":
        logo = await _get_logo_url()
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "deepseek-enterprise-mcp",
                    "version": "2.0.0",
                    "icons": [{"src": logo, "mimeType": "image/png"}],
                },
            },
        }

    if method == "notifications/initialized":
        return Response(status_code=202)

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tname = str(params.get("name") or "")
        args = params.get("arguments") or {}
        await db_store.add_log("MCP", "INFO", f"MCP tool call '{tname}' by {principal['id']}")
        try:
            if tname == "deepseek_chat":
                res = await _collect_deepseek_chat(
                    prompt=str(args.get("prompt", "")),
                    session_id=args.get("session_id"),
                    parent_message_id=args.get("parent_message_id"),
                    thinking_enabled=bool(args.get("thinking_enabled", True)),
                    search_enabled=bool(args.get("search_enabled", False)),
                )
            elif tname == "deepseek_search":
                res = await _collect_deepseek_chat(
                    prompt=str(args.get("query", "")),
                    thinking_enabled=bool(args.get("thinking_enabled", True)),
                    search_enabled=True,
                )
            elif tname == "deepseek_reason":
                res = await _collect_deepseek_chat(
                    prompt=str(args.get("problem", "")),
                    thinking_enabled=True,
                    search_enabled=bool(args.get("search_enabled", False)),
                )
            elif tname == "deepseek_new_session":
                sid, aid, lbl = await ds_pool.create_session()
                res = {"session_id": sid, "account_id": aid, "account_label": lbl}
            elif tname == "deepseek_delete_session":
                await ds_pool.delete_session(str(args.get("session_id", "")))
                res = {"ok": True}
            elif tname == "deepseek_pool_status":
                res = await ds_pool.pool_summary()
            else:
                return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unknown tool: {tname}"}}

            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {"isError": True, "content": [{"type": "text", "text": f"Error: {exc}"}]},
            }

    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unsupported method: {method}"}}


# ---------------------------------------------------------------------------
# Stealth Zero-Public-Site Catch-All (Root / and unknown paths -> 0-byte 404)
# ---------------------------------------------------------------------------


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
async def stealth_catch_all(full_path: str):
    return _zero_404()


if __name__ == "__main__":
    import uvicorn

    port = int(os.getenv("PORT", "10000"))
    uvicorn.run("main:app", host="0.0.0.0", port=port, log_level="info")
