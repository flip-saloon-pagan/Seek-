"""
Render Web Service Entrypoint (FastAPI + Telegram Bot + cron-job.org Keep-Alive)
Required ENV vars:
  - BOT_TOKEN   : Telegram Bot Token from @BotFather
  - TG_ID       : Owner Telegram User ID (supports comma-separated IDs)
  - USER_TOKEN  : DeepSeek userToken (raw token or localStorage JSON)
  - COOKIES     : DeepSeek cookies (header string or Cookie-Editor JSON)
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import Dict, Set

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from telegram import Update
from telegram.ext import Application

from bot_handlers import BOT_COMMANDS, DeepSeekBotController, register_handlers
from deepseek_client import DeepSeekClient

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("main")

# ---------------------------------------------------------------------------
# Load ENV Variables
# ---------------------------------------------------------------------------

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
TG_ID_RAW = os.getenv("TG_ID", "").strip()
USER_TOKEN = os.getenv("USER_TOKEN", "").strip()
COOKIES = os.getenv("COOKIES", "").strip()
RENDER_EXTERNAL_URL = os.getenv("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
USE_POLLING = os.getenv("USE_POLLING", "").strip().lower() in ("1", "true", "yes")


def parse_allowed_ids(raw: str) -> Set[int]:
    ids: Set[int] = set()
    for part in raw.replace(";", ",").split(","):
        part = part.strip()
        if part.lstrip("-").isdigit():
            ids.add(int(part))
    return ids


ALLOWED_IDS = parse_allowed_ids(TG_ID_RAW)
WEBHOOK_SECRET = hashlib.sha256(f"ds-tg:{BOT_TOKEN}".encode("utf-8")).hexdigest()[:28] if BOT_TOKEN else "disabled"
WEBHOOK_PATH = f"/tg-webhook/{WEBHOOK_SECRET}"

# Runtime telemetry for /ping & /status
BOOT_TIME = time.time()
CRON_STATS = {"pings": 0, "last_ping_ts": 0.0}


def get_runtime_stats() -> Dict[str, object]:
    last_ts = CRON_STATS["last_ping_ts"]
    if last_ts <= 0:
        ago = "never"
    else:
        diff = int(time.time() - last_ts)
        ago = f"{diff}s ago" if diff < 60 else f"{diff // 60}m ago"
    return {
        "uptime_sec": int(time.time() - BOOT_TIME),
        "cron_pings": CRON_STATS["pings"],
        "last_ping_ago": ago,
    }


# ---------------------------------------------------------------------------
# Initialize DeepSeek Client & Telegram Application
# ---------------------------------------------------------------------------

ds_client = DeepSeekClient(user_token=USER_TOKEN, cookies_raw=COOKIES)
controller = DeepSeekBotController(ds_client=ds_client, allowed_ids=ALLOWED_IDS, stats_provider=get_runtime_stats)
tg_app: Application | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global tg_app
    if not BOT_TOKEN:
        logger.error("BOT_TOKEN is missing! Set BOT_TOKEN in Render Environment Variables.")
        yield
        return

    tg_app = Application.builder().token(BOT_TOKEN).build()
    register_handlers(tg_app, controller)
    await tg_app.initialize()
    await tg_app.start()

    # Auto-sync Telegram slash commands on Render boot
    try:
        await tg_app.bot.set_my_commands(BOT_COMMANDS)
        logger.info("Synced %d Telegram bot commands.", len(BOT_COMMANDS))
    except Exception as exc:
        logger.warning("Could not sync bot commands: %s", exc)

    # Warm up DeepSeek PoW WASM module in background
    asyncio.create_task(ds_client.warmup())

    # Webhook mode on Render (zero 409 conflicts) OR Polling fallback for local dev
    if RENDER_EXTERNAL_URL and not USE_POLLING:
        webhook_url = f"{RENDER_EXTERNAL_URL}{WEBHOOK_PATH}"
        await tg_app.bot.set_webhook(url=webhook_url, drop_pending_updates=True)
        logger.info("Telegram Webhook active at %s/tg-webhook/<redacted>", RENDER_EXTERNAL_URL)
    else:
        await tg_app.bot.delete_webhook(drop_pending_updates=True)
        await tg_app.updater.start_polling(drop_pending_updates=True)
        logger.info("Telegram Polling mode active (no RENDER_EXTERNAL_URL detected).")

    yield

    logger.info("Shutting down bot and DeepSeek client...")
    try:
        if tg_app.updater and tg_app.updater.running:
            await tg_app.updater.stop()
        await tg_app.stop()
        await tg_app.shutdown()
    except Exception:
        pass
    await ds_client.close()


app = FastAPI(title="DeepSeek Telegram Bot", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


# ---------------------------------------------------------------------------
# Health & cron-job.org Keep-Alive Endpoints (Supports GET & HEAD)
# ---------------------------------------------------------------------------


@app.api_route("/", methods=["GET", "HEAD"])
async def root_check(request: Request):
    if request.method == "HEAD":
        return Response(status_code=200)
    return JSONResponse({"status": "ok", "service": "deepseek-tg-bot", **get_runtime_stats()})


@app.api_route("/health", methods=["GET", "HEAD"])
@app.api_route("/ping", methods=["GET", "HEAD"])
async def cron_keepalive(request: Request):
    CRON_STATS["pings"] += 1
    CRON_STATS["last_ping_ts"] = time.time()
    if request.method == "HEAD":
        return Response(status_code=200)
    return JSONResponse(
        {
            "ok": True,
            "mode": "webhook" if (RENDER_EXTERNAL_URL and not USE_POLLING) else "polling",
            "token_configured": bool(ds_client.user_token),
            "cookies_count": len(ds_client.cookies),
            **get_runtime_stats(),
        }
    )


# ---------------------------------------------------------------------------
# Telegram Webhook Receiver
# ---------------------------------------------------------------------------


@app.post(WEBHOOK_PATH)
async def telegram_webhook(request: Request):
    if tg_app is None:
        return Response(status_code=503)
    try:
        payload = await request.json()
        update = Update.de_json(payload, tg_app.bot)
        await tg_app.process_update(update)
    except Exception:
        logger.exception("Error processing Telegram webhook update")
    return Response(status_code=200)


if __name__ == "__main__":
    import uvicorn

    port = int(os.getenv("PORT", "10000"))
    uvicorn.run("main:app", host="0.0.0.0", port=port, log_level="info")
