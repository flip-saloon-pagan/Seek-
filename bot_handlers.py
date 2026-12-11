"""
Advanced Telegram Bot Handlers for DeepSeek Web API
- Strict owner-only access control via TG_ID (single or comma-separated IDs)
- Live rate-limited streaming with collapsible R1 thinking blocks & clickable search citations
- Interactive inline control panel, multi-session switching, stop generation, regenerate, export .md
- Native file/photo upload to DeepSeek + hot credential refresh (/settoken, /setcookies + .json upload)
"""

from __future__ import annotations

import asyncio
import html
import io
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from telegram import BotCommand, InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.constants import ChatAction, ParseMode
from telegram.error import BadRequest, RetryAfter, TelegramError
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from deepseek_client import DeepSeekClient, DeepSeekError

logger = logging.getLogger("bot_handlers")

TELEGRAM_MAX_LEN = 3950
STREAM_EDIT_INTERVAL = 1.25  # Seconds between live edits (safe against Telegram flood limits)


# ---------------------------------------------------------------------------
# User State & Session Models
# ---------------------------------------------------------------------------


@dataclass
class ChatThread:
    session_id: str
    title: str = "New Chat"
    parent_message_id: Optional[int] = None
    history: List[Tuple[str, str]] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)


@dataclass
class UserState:
    thinking_enabled: bool = True
    search_enabled: bool = False
    show_thinking: bool = True
    live_stream: bool = True
    active_thread_idx: int = 0
    threads: List[ChatThread] = field(default_factory=list)
    last_prompt: str = ""
    last_file_ids: List[str] = field(default_factory=list)
    generating: bool = False
    cancel_event: Optional[asyncio.Event] = None


# ---------------------------------------------------------------------------
# Markdown -> Safe Telegram HTML Converter + Smart Splitter
# ---------------------------------------------------------------------------


def md_to_tg_html(text: str) -> str:
    """Converts common DeepSeek Markdown into Telegram-safe HTML without breaking code blocks."""
    if not text:
        return ""

    placeholders: List[str] = []

    def _stash(html_snippet: str) -> str:
        idx = len(placeholders)
        placeholders.append(html_snippet)
        return f"\x00PH{idx}\x00"

    def _code_block(match: re.Match) -> str:
        lang = re.sub(r"[^a-zA-Z0-9_+-]", "", (match.group(1) or "").strip())
        code = html.escape(match.group(2).strip("\n"))
        if lang:
            return _stash(f'<pre><code class="language-{lang}">{code}</code></pre>')
        return _stash(f"<pre><code>{code}</code></pre>")

    text = re.sub(r"```([^\n`]*)\n(.*?)```", _code_block, text, flags=re.DOTALL)

    def _inline_code(match: re.Match) -> str:
        return _stash(f"<code>{html.escape(match.group(1))}</code>")

    text = re.sub(r"`([^`\n]+)`", _inline_code, text)
    text = html.escape(text)
    text = re.sub(
        r"\[([^\]]+)\]\((https?://[^\s)]+)\)",
        lambda m: f'<a href="{m.group(2)}">{m.group(1)}</a>',
        text,
    )
    text = re.sub(r"^#{1,6}\s+(.+)$", r"<b>\1</b>", text, flags=re.MULTILINE)
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text, flags=re.DOTALL)
    text = re.sub(r"__(.+?)__", r"<b>\1</b>", text, flags=re.DOTALL)
    text = re.sub(r"~~(.+?)~~", r"<s>\1</s>", text)
    text = re.sub(r"(?<!\*)\*(?!\s)([^*\n]+?)(?<!\s)\*(?!\*)", r"<i>\1</i>", text)

    for idx, snippet in enumerate(placeholders):
        text = text.replace(f"\x00PH{idx}\x00", snippet)

    return text


def split_text_chunks(text: str, limit: int = TELEGRAM_MAX_LEN) -> List[str]:
    if len(text) <= limit:
        return [text]
    chunks: List[str] = []
    remaining = text
    while len(remaining) > limit:
        cut = remaining.rfind("\n\n", 0, limit)
        if cut < limit // 3:
            cut = remaining.rfind("\n", 0, limit)
        if cut < limit // 3:
            cut = remaining.rfind(" ", 0, limit)
        if cut <= 0:
            cut = limit
        chunks.append(remaining[:cut].rstrip())
        remaining = remaining[cut:].lstrip()
    if remaining:
        chunks.append(remaining)
    return chunks


# ---------------------------------------------------------------------------
# Bot Controller
# ---------------------------------------------------------------------------


class DeepSeekBotController:
    def __init__(self, ds_client: DeepSeekClient, allowed_ids: Set[int], stats_provider=None) -> None:
        self.ds = ds_client
        self.allowed_ids = allowed_ids
        self.stats_provider = stats_provider
        self.users: Dict[int, UserState] = {}

    def _is_allowed(self, update: Update) -> bool:
        user = update.effective_user
        if not user:
            return False
        if not self.allowed_ids:
            return True
        return user.id in self.allowed_ids

    def _get_state(self, user_id: int) -> UserState:
        if user_id not in self.users:
            self.users[user_id] = UserState()
        return self.users[user_id]

    async def _ensure_thread(self, state: UserState) -> ChatThread:
        if not state.threads:
            sid = await self.ds.create_session()
            state.threads.append(ChatThread(session_id=sid, title="Chat #1"))
            state.active_thread_idx = 0
        if state.active_thread_idx >= len(state.threads):
            state.active_thread_idx = len(state.threads) - 1
        return state.threads[state.active_thread_idx]

    def _control_keyboard(self, state: UserState) -> InlineKeyboardMarkup:
        think_lbl = f"🧠 DeepThink: {'ON' if state.thinking_enabled else 'OFF'}"
        search_lbl = f"🌐 Web Search: {'ON' if state.search_enabled else 'OFF'}"
        show_t_lbl = f"👁 Show CoT: {'ON' if state.show_thinking else 'OFF'}"
        stream_lbl = f"⚡ Stream: {'ON' if state.live_stream else 'OFF'}"
        return InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton(think_lbl, callback_data="toggle:think"),
                    InlineKeyboardButton(search_lbl, callback_data="toggle:search"),
                ],
                [
                    InlineKeyboardButton(show_t_lbl, callback_data="toggle:show_think"),
                    InlineKeyboardButton(stream_lbl, callback_data="toggle:stream"),
                ],
                [
                    InlineKeyboardButton("🆕 New Chat", callback_data="action:new"),
                    InlineKeyboardButton("📚 Sessions", callback_data="action:sessions"),
                ],
                [
                    InlineKeyboardButton("📥 Export .md", callback_data="action:export"),
                    InlineKeyboardButton("📊 Auth Status", callback_data="action:status"),
                ],
            ]
        )

    def _action_keyboard(self, generating: bool = False) -> InlineKeyboardMarkup:
        if generating:
            return InlineKeyboardMarkup([[InlineKeyboardButton("⏹ Stop Generation", callback_data="action:stop")]])
        return InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton("🔄 Regenerate", callback_data="action:regen"),
                    InlineKeyboardButton("🆕 New Chat", callback_data="action:new"),
                    InlineKeyboardButton("⚙️ Menu", callback_data="action:menu"),
                ]
            ]
        )

    async def _reject_unauthorized(self, update: Update) -> None:
        uid = update.effective_user.id if update.effective_user else "unknown"
        logger.warning("Blocked unauthorized user_id=%s", uid)
        if update.message:
            await update.message.reply_text("⛔ Private Bot: Access Denied.")
        elif update.callback_query:
            await update.callback_query.answer("⛔ Access Denied", show_alert=True)

    # ---- Commands ----

    async def cmd_start(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        text = (
            "<b>DeepSeek Pro Bot Ready</b> ⚡\n\n"
            "Direct web-session engine with auto-PoW, TLS stealth, DeepThink (R1), Web Search, "
            "multi-turn memory, and native file/image analysis.\n\n"
            "• Seedha message bhejo ya photo/PDF/code file drop karo.\n"
            "• Neeche buttons se <b>DeepThink</b>, <b>Web Search</b>, aur <b>Sessions</b> control karo."
        )
        await update.message.reply_text(text, parse_mode=ParseMode.HTML, reply_markup=self._control_keyboard(state))

    async def cmd_help(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        help_text = (
            "<b>Commands</b>\n"
            "/menu — Interactive Settings Panel\n"
            "/new — Start fresh DeepSeek conversation\n"
            "/think — Toggle DeepThink (R1) reasoning\n"
            "/search — Toggle real-time Web Search\n"
            "/sessions — Switch between active chat threads\n"
            "/stop — Cancel ongoing generation\n"
            "/export — Download current chat as Markdown (.md)\n"
            "/status — Verify DeepSeek Auth, Token/Cookie diagnostics & Cron\n"
            "/settoken <code>&lt;token&gt;</code> — Hot-update USER_TOKEN (or send .json file with caption /settoken)\n"
            "/setcookies <code>&lt;cookies&gt;</code> — Hot-update COOKIES (or send .json file with caption /setcookies)"
        )
        await update.message.reply_text(help_text, parse_mode=ParseMode.HTML)

    async def cmd_menu(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        await update.message.reply_text(
            "⚙️ <b>DeepSeek Control Panel</b>",
            parse_mode=ParseMode.HTML,
            reply_markup=self._control_keyboard(state),
        )

    async def cmd_new(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        try:
            sid = await self.ds.create_session()
            idx = len(state.threads) + 1
            state.threads.append(ChatThread(session_id=sid, title=f"Chat #{idx}"))
            if len(state.threads) > 10:
                old = state.threads.pop(0)
                asyncio.create_task(self.ds.delete_session(old.session_id))
            state.active_thread_idx = len(state.threads) - 1
            await update.message.reply_text(
                f"🆕 Fresh session started: <b>{state.threads[-1].title}</b>",
                parse_mode=ParseMode.HTML,
            )
        except DeepSeekError as exc:
            await update.message.reply_text(f"❌ {exc}")

    async def cmd_think(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        state.thinking_enabled = not state.thinking_enabled
        await update.message.reply_text(
            f"🧠 DeepThink (R1) is now <b>{'ON' if state.thinking_enabled else 'OFF'}</b>",
            parse_mode=ParseMode.HTML,
        )

    async def cmd_search(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        state.search_enabled = not state.search_enabled
        await update.message.reply_text(
            f"🌐 Web Search is now <b>{'ON' if state.search_enabled else 'OFF'}</b>",
            parse_mode=ParseMode.HTML,
        )

    async def cmd_stop(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        if state.generating and state.cancel_event:
            state.cancel_event.set()
            await update.message.reply_text("⏹ Stopping current generation...")
        else:
            await update.message.reply_text("Nothing is currently generating.")

    async def cmd_sessions(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        await self._send_sessions_picker(update.effective_chat.id, context, state)

    async def _send_sessions_picker(self, chat_id: int, context: ContextTypes.DEFAULT_TYPE, state: UserState) -> None:
        if not state.threads:
            await context.bot.send_message(chat_id, "No active sessions yet. Send any message to start one!")
            return
        rows = []
        for i, th in enumerate(state.threads):
            marker = "✅ " if i == state.active_thread_idx else "💬 "
            rows.append([InlineKeyboardButton(f"{marker}{th.title} ({len(th.history)//2} turns)", callback_data=f"sess:{i}")])
        rows.append([InlineKeyboardButton("🆕 New Chat", callback_data="action:new")])
        await context.bot.send_message(
            chat_id,
            "📚 <b>Your Active Sessions</b>\nTap any thread to switch:",
            parse_mode=ParseMode.HTML,
            reply_markup=InlineKeyboardMarkup(rows),
        )

    async def cmd_export(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        await self._do_export(update.effective_chat.id, context, state)

    async def _do_export(self, chat_id: int, context: ContextTypes.DEFAULT_TYPE, state: UserState) -> None:
        if not state.threads or not state.threads[state.active_thread_idx].history:
            await context.bot.send_message(chat_id, "Current session has no messages to export.")
            return
        th = state.threads[state.active_thread_idx]
        lines = [f"# {th.title}\n"]
        for role, content in th.history:
            header = "## User" if role == "user" else "## DeepSeek"
            lines.append(f"{header}\n\n{content}\n")
        bio = io.BytesIO("\n".join(lines).encode("utf-8"))
        bio.name = f"deepseek_{th.session_id[:8]}.md"
        await context.bot.send_document(chat_id=chat_id, document=bio, caption=f"📥 Exported {th.title}")

    async def cmd_status(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        msg = await update.message.reply_text("🔍 Checking DeepSeek session & server health...")
        text = await self._build_status_text()
        await msg.edit_text(text, parse_mode=ParseMode.HTML)

    async def _build_status_text(self) -> str:
        diag = self.ds.credential_diagnostics()
        diag_lines = (
            f"🔑 <b>Token:</b> <code>{html.escape(diag['token_preview'])}</code> ({diag['token_len']} chars)\n"
            f"🍪 <b>Cookies:</b> {diag['cookies_count']} loaded "
            f"(ds_session: {'✅' if diag['has_ds_session'] else '❌'}, waf: {'✅' if diag['has_waf_token'] else '⚠️'})\n"
            f"📱 <b>Device ID:</b> <code>{html.escape(diag['device_id'])}</code>"
        )
        cron_line = ""
        if self.stats_provider:
            st = self.stats_provider()
            uptime_m = int(st.get("uptime_sec", 0) // 60)
            pings = st.get("cron_pings", 0)
            last_ping = st.get("last_ping_ago")
            cron_line = f"\n⏱ <b>Uptime:</b> {uptime_m}m | <b>Cron Pings:</b> {pings} ({last_ping})"
        try:
            info = await self.ds.verify_auth()
            return (
                "🟢 <b>DeepSeek Connection: HEALTHY</b>\n"
                f"👤 <b>Account:</b> <code>{html.escape(str(info['email']))}</code>\n"
                f"🛡 <b>TLS Profile:</b> <code>{info['impersonate']}</code>\n"
                f"⚡ <b>PoW Engine:</b> <code>{info['pow_engine']}</code> ({info['last_pow_ms']}ms)\n"
                f"📊 <b>Requests:</b> {info['requests_served']}\n"
                f"{diag_lines}"
                f"{cron_line}"
            )
        except Exception as exc:
            return (
                "🔴 <b>DeepSeek Connection: ISSUE</b>\n"
                f"⚠️ <code>{html.escape(str(exc))}</code>\n\n"
                f"{diag_lines}\n"
                "👉 Use <code>/settoken</code> or <code>/setcookies</code> (or send a .json file with that caption)."
                f"{cron_line}"
            )

    async def cmd_settoken(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        raw = " ".join(context.args).strip()
        if not raw:
            await update.message.reply_text(
                "Usage: <code>/settoken YOUR_USER_TOKEN</code>\n"
                "Or upload a <code>localStorage.json</code> file with caption <code>/settoken</code>.",
                parse_mode=ParseMode.HTML,
            )
            return
        ok = self.ds.update_token(raw)
        try:
            await update.message.delete()
        except Exception:
            pass
        if not ok:
            await context.bot.send_message(
                update.effective_chat.id,
                "❌ Could not extract <code>userToken</code> from that input. "
                "Paste the exact output of <code>JSON.parse(localStorage.getItem('userToken')).value</code>.",
                parse_mode=ParseMode.HTML,
            )
            return
        status = await self._build_status_text()
        await context.bot.send_message(
            update.effective_chat.id,
            f"✅ <b>USER_TOKEN updated in memory</b> (update Render ENV to persist across restarts).\n\n{status}",
            parse_mode=ParseMode.HTML,
        )

    async def cmd_setcookies(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        raw = " ".join(context.args).strip()
        if not raw:
            await update.message.reply_text(
                "Usage: <code>/setcookies k1=v1; k2=v2</code>\n"
                "Or upload a <code>cookies.json</code> file with caption <code>/setcookies</code>.",
                parse_mode=ParseMode.HTML,
            )
            return
        count = self.ds.update_cookies(raw)
        try:
            await update.message.delete()
        except Exception:
            pass
        if count == 0:
            await context.bot.send_message(update.effective_chat.id, "❌ No valid cookies parsed from that input.")
            return
        status = await self._build_status_text()
        await context.bot.send_message(
            update.effective_chat.id,
            f"✅ <b>COOKIES updated in memory</b> ({count} cookies loaded; update Render ENV for restarts).\n\n{status}",
            parse_mode=ParseMode.HTML,
        )

    # ---- Inline Callbacks ----

    async def on_callback(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        query = update.callback_query
        await query.answer()
        data = query.data or ""
        state = self._get_state(update.effective_user.id)

        if data.startswith("toggle:"):
            key = data.split(":", 1)[1]
            if key == "think":
                state.thinking_enabled = not state.thinking_enabled
            elif key == "search":
                state.search_enabled = not state.search_enabled
            elif key == "show_think":
                state.show_thinking = not state.show_thinking
            elif key == "stream":
                state.live_stream = not state.live_stream
            try:
                await query.edit_message_reply_markup(reply_markup=self._control_keyboard(state))
            except BadRequest:
                pass
            return

        if data.startswith("sess:"):
            idx = int(data.split(":", 1)[1])
            if 0 <= idx < len(state.threads):
                state.active_thread_idx = idx
                await query.edit_message_text(
                    f"✅ Switched to <b>{html.escape(state.threads[idx].title)}</b>",
                    parse_mode=ParseMode.HTML,
                )
            return

        if data == "action:new":
            try:
                sid = await self.ds.create_session()
                state.threads.append(ChatThread(session_id=sid, title=f"Chat #{len(state.threads)+1}"))
                state.active_thread_idx = len(state.threads) - 1
                await context.bot.send_message(
                    update.effective_chat.id,
                    f"🆕 Started <b>{state.threads[-1].title}</b>",
                    parse_mode=ParseMode.HTML,
                )
            except DeepSeekError as exc:
                await context.bot.send_message(update.effective_chat.id, f"❌ {exc}")
        elif data == "action:menu":
            await context.bot.send_message(
                update.effective_chat.id,
                "⚙️ <b>DeepSeek Control Panel</b>",
                parse_mode=ParseMode.HTML,
                reply_markup=self._control_keyboard(state),
            )
        elif data == "action:sessions":
            await self._send_sessions_picker(update.effective_chat.id, context, state)
        elif data == "action:export":
            await self._do_export(update.effective_chat.id, context, state)
        elif data == "action:status":
            txt = await self._build_status_text()
            await context.bot.send_message(update.effective_chat.id, txt, parse_mode=ParseMode.HTML)
        elif data == "action:stop":
            if state.generating and state.cancel_event:
                state.cancel_event.set()
        elif data == "action:regen":
            if state.generating:
                await context.bot.send_message(update.effective_chat.id, "⏳ Wait for current response or tap Stop first.")
                return
            if not state.last_prompt:
                await context.bot.send_message(update.effective_chat.id, "No previous prompt to regenerate.")
                return
            await self._run_generation(update.effective_chat.id, context, state, state.last_prompt, state.last_file_ids)

    # ---- Messages (Text, Photos, Documents, JSON credential files) ----

    async def on_message(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        msg = update.message
        if not msg:
            return

        caption = (msg.caption or "").strip()
        # Handle .json credential upload with /settoken or /setcookies caption
        if msg.document and caption.lower().startswith(("/settoken", "/setcookies")):
            tg_file = await context.bot.get_file(msg.document.file_id)
            raw_text = bytes(await tg_file.download_as_bytearray()).decode("utf-8", errors="ignore")
            try:
                await msg.delete()
            except Exception:
                pass
            if caption.lower().startswith("/settoken"):
                ok = self.ds.update_token(raw_text)
                if not ok:
                    await context.bot.send_message(
                        update.effective_chat.id,
                        "❌ That file did not contain a <code>userToken</code> key! "
                        "Make sure you exported <code>userToken</code> from localStorage.",
                        parse_mode=ParseMode.HTML,
                    )
                    return
                status = await self._build_status_text()
                await context.bot.send_message(update.effective_chat.id, f"✅ <b>USER_TOKEN loaded from file!</b>\n\n{status}", parse_mode=ParseMode.HTML)
            else:
                cnt = self.ds.update_cookies(raw_text)
                status = await self._build_status_text()
                await context.bot.send_message(update.effective_chat.id, f"✅ <b>{cnt} COOKIES loaded from file!</b>\n\n{status}", parse_mode=ParseMode.HTML)
            return

        state = self._get_state(update.effective_user.id)
        if state.generating:
            await msg.reply_text("⏳ Previous response still generating. Tap <b>Stop</b> or send /stop.", parse_mode=ParseMode.HTML)
            return

        prompt = (msg.text or caption).strip()
        ref_file_ids: List[str] = []

        if msg.document or msg.photo:
            status_msg = await msg.reply_text("📎 Uploading file to DeepSeek...")
            try:
                if msg.document:
                    tg_file = await context.bot.get_file(msg.document.file_id)
                    filename = msg.document.file_name or "document.bin"
                    mime = msg.document.mime_type or "application/octet-stream"
                else:
                    tg_file = await context.bot.get_file(msg.photo[-1].file_id)
                    filename = f"photo_{int(time.time())}.jpg"
                    mime = "image/jpeg"

                file_bytes = bytes(await tg_file.download_as_bytearray())
                try:
                    fid = await self.ds.upload_file(filename, file_bytes, mime)
                    ref_file_ids.append(fid)
                    await status_msg.delete()
                except Exception as upload_exc:
                    if mime.startswith("text/") or filename.endswith((".py", ".js", ".ts", ".json", ".md", ".txt", ".csv", ".html", ".css")):
                        decoded = file_bytes.decode("utf-8", errors="replace")[:35000]
                        prompt = f"[Attached file: {filename}]\n```\n{decoded}\n```\n\n{prompt or 'Analyze this file.'}"
                        await status_msg.delete()
                    else:
                        await status_msg.edit_text(f"❌ File upload failed: {upload_exc}")
                        return
            except Exception as exc:
                await status_msg.edit_text(f"❌ Could not read attachment: {exc}")
                return

        if not prompt and ref_file_ids:
            prompt = "Analyze this attached file/image in detail."
        if not prompt:
            return

        await self._run_generation(update.effective_chat.id, context, state, prompt, ref_file_ids)

    async def _run_generation(
        self,
        chat_id: int,
        context: ContextTypes.DEFAULT_TYPE,
        state: UserState,
        prompt: str,
        ref_file_ids: List[str],
    ) -> None:
        state.generating = True
        state.cancel_event = asyncio.Event()
        state.last_prompt = prompt
        state.last_file_ids = list(ref_file_ids)

        mode_badges = []
        if state.thinking_enabled:
            mode_badges.append("🧠 DeepThink")
        if state.search_enabled:
            mode_badges.append("🌐 Search")
        badge_str = " • ".join(mode_badges) or "⚡ Fast"

        placeholder = await context.bot.send_message(
            chat_id,
            f"<i>{badge_str} — Solving PoW & connecting...</i>",
            parse_mode=ParseMode.HTML,
            reply_markup=self._action_keyboard(generating=True),
        )
        await context.bot.send_chat_action(chat_id=chat_id, action=ChatAction.TYPING)

        thinking_buf: List[str] = []
        content_buf: List[str] = []
        search_refs: List[Dict[str, str]] = []
        seen_urls: Set[str] = set()
        last_edit = time.monotonic()
        last_rendered = ""

        try:
            thread = await self._ensure_thread(state)
            if thread.title.startswith("Chat #") and not thread.history:
                thread.title = prompt.replace("\n", " ")[:28].strip() or thread.title

            async for delta in self.ds.stream_chat(
                prompt=prompt,
                chat_session_id=thread.session_id,
                parent_message_id=thread.parent_message_id,
                thinking_enabled=state.thinking_enabled,
                search_enabled=state.search_enabled,
                ref_file_ids=ref_file_ids,
                cancel_event=state.cancel_event,
            ):
                if delta.kind == "meta" and delta.message_id is not None:
                    thread.parent_message_id = delta.message_id
                elif delta.kind == "thinking":
                    thinking_buf.append(delta.text)
                elif delta.kind == "content":
                    content_buf.append(delta.text)
                elif delta.kind == "search":
                    for r in delta.search_results:
                        if r["url"] not in seen_urls:
                            seen_urls.add(r["url"])
                            search_refs.append(r)
                elif delta.kind == "done" and delta.message_id is not None:
                    thread.parent_message_id = delta.message_id

                now = time.monotonic()
                if state.live_stream and (now - last_edit) >= STREAM_EDIT_INTERVAL:
                    preview = self._format_live_preview("".join(thinking_buf), "".join(content_buf), len(search_refs))
                    if preview and preview != last_rendered:
                        try:
                            await placeholder.edit_text(
                                preview,
                                parse_mode=ParseMode.HTML,
                                reply_markup=self._action_keyboard(generating=True),
                                disable_web_page_preview=True,
                            )
                            last_rendered = preview
                            last_edit = now
                        except RetryAfter as ra:
                            last_edit = now + float(ra.retry_after)
                        except TelegramError:
                            last_edit = now

            full_thinking = "".join(thinking_buf).strip()
            full_content = "".join(content_buf).strip()
            if not full_content and full_thinking:
                full_content = full_thinking
                full_thinking = ""
            if not full_content:
                full_content = "⚠️ Empty response received from DeepSeek."

            thread.history.append(("user", prompt))
            thread.history.append(("assistant", full_content))

            await self._deliver_final(placeholder, chat_id, context, state, full_thinking, full_content, search_refs)

        except DeepSeekError as exc:
            err_html = f"❌ <b>DeepSeek Error:</b>\n<code>{html.escape(str(exc))}</code>"
            if exc.auth_expired:
                err_html += "\n\n💡 Run <code>/status</code> to see exact token/cookie diagnostics, or refresh via <code>/settoken</code> / <code>/setcookies</code>."
            try:
                await placeholder.edit_text(err_html, parse_mode=ParseMode.HTML)
            except TelegramError:
                await context.bot.send_message(chat_id, str(exc))
        except Exception as exc:
            logger.exception("Unexpected error during generation")
            try:
                await placeholder.edit_text(f"❌ <b>Unexpected Error:</b> <code>{html.escape(str(exc))}</code>", parse_mode=ParseMode.HTML)
            except TelegramError:
                pass
        finally:
            state.generating = False
            state.cancel_event = None

    def _format_live_preview(self, thinking: str, content: str, search_count: int) -> str:
        parts: List[str] = []
        if search_count:
            parts.append(f"🌐 <i>Searched {search_count} sources...</i>")
        if thinking and not content:
            snippet = html.escape(thinking[-1200:])
            parts.append(f"🧠 <b>Thinking...</b>\n<blockquote>{snippet}</blockquote>")
        elif content:
            if thinking:
                parts.append(f"🧠 <i>Thought ({len(thinking)} chars)</i>")
            parts.append(html.escape(content[-2800:]) + " ▍")
        return "\n\n".join(parts)[:TELEGRAM_MAX_LEN]

    async def _deliver_final(
        self,
        placeholder,
        chat_id: int,
        context: ContextTypes.DEFAULT_TYPE,
        state: UserState,
        thinking: str,
        content: str,
        search_refs: List[Dict[str, str]],
    ) -> None:
        header_block = ""
        if thinking and state.show_thinking:
            t_escaped = html.escape(thinking[:1800] + ("..." if len(thinking) > 1800 else ""))
            header_block = f"<blockquote expandable>🧠 <b>DeepThink Reasoning</b>\n{t_escaped}</blockquote>\n\n"

        footer_block = ""
        if search_refs:
            links = [f'• <a href="{html.escape(r["url"])}">{html.escape(r["title"])}</a>' for r in search_refs[:6]]
            footer_block = "\n\n🌐 <b>Sources:</b>\n" + "\n".join(links)

        chunks = split_text_chunks(content, limit=3200)
        kb = self._action_keyboard(generating=False)

        for idx, chunk in enumerate(chunks):
            is_first = idx == 0
            is_last = idx == len(chunks) - 1
            body_html = md_to_tg_html(chunk)
            rendered = f"{header_block if is_first else ''}{body_html}{footer_block if is_last else ''}"
            if len(rendered) > 4090:
                rendered = html.escape(chunk)[:4000]

            if is_first:
                try:
                    await placeholder.edit_text(
                        rendered,
                        parse_mode=ParseMode.HTML,
                        reply_markup=kb if is_last else None,
                        disable_web_page_preview=True,
                    )
                except TelegramError:
                    await placeholder.edit_text(chunk[:4000], reply_markup=kb if is_last else None)
            else:
                try:
                    await context.bot.send_message(
                        chat_id,
                        rendered,
                        parse_mode=ParseMode.HTML,
                        reply_markup=kb if is_last else None,
                        disable_web_page_preview=True,
                    )
                except TelegramError:
                    await context.bot.send_message(chat_id, chunk[:4000], reply_markup=kb if is_last else None)


# ---------------------------------------------------------------------------
# Application Factory
# ---------------------------------------------------------------------------


BOT_COMMANDS = [
    BotCommand("start", "Launch DeepSeek Pro Bot"),
    BotCommand("menu", "Interactive Settings Panel"),
    BotCommand("new", "Start a new DeepSeek chat"),
    BotCommand("think", "Toggle DeepThink (R1) mode"),
    BotCommand("search", "Toggle Web Search mode"),
    BotCommand("sessions", "Switch active chat threads"),
    BotCommand("stop", "Stop current generation"),
    BotCommand("export", "Export current chat as .md"),
    BotCommand("status", "Check Auth, Token/Cookie & Cron status"),
    BotCommand("settoken", "Hot-update USER_TOKEN"),
    BotCommand("setcookies", "Hot-update COOKIES"),
    BotCommand("help", "Show all commands"),
]


def register_handlers(app: Application, controller: DeepSeekBotController) -> None:
    app.add_handler(CommandHandler("start", controller.cmd_start))
    app.add_handler(CommandHandler("help", controller.cmd_help))
    app.add_handler(CommandHandler("menu", controller.cmd_menu))
    app.add_handler(CommandHandler("settings", controller.cmd_menu))
    app.add_handler(CommandHandler("new", controller.cmd_new))
    app.add_handler(CommandHandler("clear", controller.cmd_new))
    app.add_handler(CommandHandler("think", controller.cmd_think))
    app.add_handler(CommandHandler("search", controller.cmd_search))
    app.add_handler(CommandHandler("stop", controller.cmd_stop))
    app.add_handler(CommandHandler("sessions", controller.cmd_sessions))
    app.add_handler(CommandHandler("export", controller.cmd_export))
    app.add_handler(CommandHandler("status", controller.cmd_status))
    app.add_handler(CommandHandler("settoken", controller.cmd_settoken))
    app.add_handler(CommandHandler("setcookies", controller.cmd_setcookies))
    app.add_handler(CallbackQueryHandler(controller.on_callback))
    app.add_handler(MessageHandler((filters.TEXT | filters.PHOTO | filters.Document.ALL) & ~filters.COMMAND, controller.on_message))
