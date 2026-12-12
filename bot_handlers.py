"""
DeepSeek Enterprise Telegram Bot Controller
- Pure DeepSeek (Zero Qwen), Owner-Locked via TG_ID
- Default OFF on boot (toggleable via /deepseek, /off, /menu)
- Ultra-polished response rendering:
  * Collapsible <blockquote expandable> DeepThink reasoning with live elapsed timer
  * Structured clickable Web Search Sources block
  * Code-block-safe Markdown -> Telegram HTML splitting
  * Live streaming + native file/image/PDF uploads to DeepSeek
  * Automatic multi-account quota failover notification
- Universal Standards:
  * /admin (60m IP-locked Dashboard link, preview-disabled)
  * /api_docs (10m IP-locked), /mcp_docs (10m IP-locked), /logs (2m IP-locked)
  * /revoke_panel (instant kill of all ephemeral links)
  * /export_db & /import_db (AES-256-GCM password-encrypted portable DB backup)
  * Auto-syncs essential commands via setMyCommands + setChatMenuButton on boot
"""

from __future__ import annotations

import asyncio
import html
import io
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from telegram import (
    BotCommand,
    BotCommandScopeAllGroupChats,
    BotCommandScopeAllPrivateChats,
    BotCommandScopeDefault,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    LinkPreviewOptions,
    MenuButtonCommands,
    Update,
)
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

from db_store import DBStore
from deepseek_pool import DeepSeekError, DeepSeekPoolManager

logger = logging.getLogger("bot_handlers")

TELEGRAM_MAX_LEN = 3950
STREAM_EDIT_INTERVAL = 1.15
NO_PREVIEW = LinkPreviewOptions(is_disabled=True)


@dataclass
class ChatThread:
    session_id: str
    title: str = "New Chat"
    account_label: str = ""
    parent_message_id: Optional[int] = None
    history: List[Tuple[str, str]] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)


@dataclass
class UserState:
    active: bool = False  # Default OFF on boot
    thinking: bool = True
    search: bool = False
    show_thinking: bool = True
    live_stream: bool = True
    threads: List[ChatThread] = field(default_factory=list)
    active_idx: int = 0
    last_prompt: str = ""
    last_file_ids: List[str] = field(default_factory=list)
    generating: bool = False
    cancel_event: Optional[asyncio.Event] = None


# ---------------------------------------------------------------------------
# Code-Block-Safe Markdown -> Telegram HTML Formatter
# ---------------------------------------------------------------------------


def md_to_tg_html(text: str) -> str:
    if not text:
        return ""
    placeholders: List[str] = []

    def _stash(snippet: str) -> str:
        idx = len(placeholders)
        placeholders.append(snippet)
        return f"\x00PH{idx}\x00"

    def _code_block(match: re.Match) -> str:
        lang = re.sub(r"[^a-zA-Z0-9_+-]", "", (match.group(1) or "").strip())
        code = html.escape(match.group(2).strip("\n"))
        if lang:
            return _stash(f'<pre><code class="language-{lang}">{code}</code></pre>')
        return _stash(f"<pre><code>{code}</code></pre>")

    text = re.sub(r"```([^\n`]*)\n(.*?)```", _code_block, text, flags=re.DOTALL)
    text = re.sub(r"`([^`\n]+)`", lambda m: _stash(f"<code>{html.escape(m.group(1))}</code>"), text)
    text = html.escape(text)
    text = re.sub(r"\[([^\]]+)\]\((https?://[^\s)]+)\)", lambda m: f'<a href="{m.group(2)}">{m.group(1)}</a>', text)
    text = re.sub(r"^#{1,6}\s+(.+)$", r"\n<b>\1</b>", text, flags=re.MULTILINE)
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text, flags=re.DOTALL)
    text = re.sub(r"__(.+?)__", r"<b>\1</b>", text, flags=re.DOTALL)
    text = re.sub(r"~~(.+?)~~", r"<s>\1</s>", text)
    text = re.sub(r"(?<!\*)\*(?!\s)([^*\n]+?)(?<!\s)\*(?!\*)", r"<i>\1</i>", text)
    text = re.sub(r"^[\-\*]\s+", "• ", text, flags=re.MULTILINE)
    for idx, snippet in enumerate(placeholders):
        text = text.replace(f"\x00PH{idx}\x00", snippet)
    return text.strip()


def split_markdown_safe(text: str, limit: int = 3100) -> List[str]:
    """Splits long Markdown text cleanly while preserving fenced code blocks."""
    if len(text) <= limit:
        return [text]
    chunks: List[str] = []
    rem = text
    while len(rem) > limit:
        cut = rem.rfind("\n\n", 0, limit)
        if cut < limit // 3:
            cut = rem.rfind("\n", 0, limit)
        if cut < limit // 3:
            cut = rem.rfind(" ", 0, limit)
        if cut <= 0:
            cut = limit
        part = rem[:cut].rstrip()
        rem = rem[cut:].lstrip()
        # If part has an unclosed ``` fence, close it and reopen in next chunk
        fences = re.findall(r"```([a-zA-Z0-9_+-]*)", part)
        if len(fences) % 2 == 1:
            lang = fences[-1]
            part += "\n```"
            rem = f"```{lang}\n" + rem
        chunks.append(part)
    if rem:
        chunks.append(rem)
    return chunks


# ---------------------------------------------------------------------------
# DeepSeek Enterprise Telegram Controller
# ---------------------------------------------------------------------------


class DeepSeekBotController:
    def __init__(
        self,
        pool: DeepSeekPoolManager,
        db: DBStore,
        allowed_ids: Set[int],
        app_origin: str,
        stats_provider=None,
    ) -> None:
        self.pool = pool
        self.db = db
        self.allowed_ids = allowed_ids
        self.app_origin = app_origin.rstrip("/")
        self.stats_provider = stats_provider
        self.users: Dict[int, UserState] = {}

    def _is_allowed(self, update: Update) -> bool:
        user = update.effective_user
        if not user:
            return False
        return (not self.allowed_ids) or (user.id in self.allowed_ids)

    def _get_state(self, user_id: int) -> UserState:
        if user_id not in self.users:
            self.users[user_id] = UserState()
        return self.users[user_id]

    async def _reject(self, update: Update) -> None:
        if update.message:
            await update.message.reply_text("⛔ Private DeepSeek Enterprise Bot: Access Denied.")
        elif update.callback_query:
            await update.callback_query.answer("⛔ Access Denied", show_alert=True)

    # ---- Keyboards ----

    def _control_keyboard(self, state: UserState) -> InlineKeyboardMarkup:
        power_btn = InlineKeyboardButton(
            "🟢 DeepSeek Chat: ON (Tap to OFF)" if state.active else "⚫ DeepSeek Chat: OFF (Tap to ON)",
            callback_data="power:toggle",
        )
        rows = [
            [power_btn],
            [
                InlineKeyboardButton(f"🧠 DeepThink: {'ON' if state.thinking else 'OFF'}", callback_data="toggle:think"),
                InlineKeyboardButton(f"🌐 Search: {'ON' if state.search else 'OFF'}", callback_data="toggle:search"),
            ],
            [
                InlineKeyboardButton(f"👁 Show CoT: {'ON' if state.show_thinking else 'OFF'}", callback_data="toggle:cot"),
                InlineKeyboardButton(f"⚡ Stream: {'ON' if state.live_stream else 'OFF'}", callback_data="toggle:stream"),
            ],
            [
                InlineKeyboardButton("🆕 New Chat", callback_data="action:new"),
                InlineKeyboardButton("📚 Sessions", callback_data="action:sessions"),
            ],
            [
                InlineKeyboardButton("🛡 Admin Panel (60m)", callback_data="action:admin"),
                InlineKeyboardButton("📊 Pool Status", callback_data="action:status"),
            ],
            [
                InlineKeyboardButton("📥 Export Chat .md", callback_data="action:export"),
            ],
        ]
        return InlineKeyboardMarkup(rows)

    def _reply_action_keyboard(self, state: UserState, generating: bool = False) -> InlineKeyboardMarkup:
        if generating:
            return InlineKeyboardMarkup([[InlineKeyboardButton("⏹ Stop Generation", callback_data="action:stop")]])
        return InlineKeyboardMarkup([
            [
                InlineKeyboardButton("🔄 Regenerate", callback_data="action:regen"),
                InlineKeyboardButton(f"🧠 {'ON' if state.thinking else 'OFF'}", callback_data="toggle:think"),
                InlineKeyboardButton(f"🌐 {'ON' if state.search else 'OFF'}", callback_data="toggle:search"),
            ],
            [
                InlineKeyboardButton("🆕 New Chat", callback_data="action:new"),
                InlineKeyboardButton("⚙️ Menu", callback_data="action:menu"),
            ],
        ])

    async def _ensure_thread(self, state: UserState) -> ChatThread:
        if not state.threads:
            sid, _, label = await self.pool.create_session()
            state.threads.append(ChatThread(session_id=sid, title="Chat #1", account_label=label))
            state.active_idx = 0
        state.active_idx = min(state.active_idx, len(state.threads) - 1)
        return state.threads[state.active_idx]

    # ---- Ephemeral Link Helpers ----

    async def _send_ephemeral_link(self, chat_id: int, context: ContextTypes.DEFAULT_TYPE, kind: str, path_prefix: str, ttl_min: int, title: str) -> None:
        token = await self.db.create_ephemeral_link(kind=kind, ttl_minutes=ttl_min)
        url = f"{self.app_origin}/{path_prefix}/{token}"
        await self.db.add_log("AUTH", "INFO", f"Issued {ttl_min}m IP-locked {kind} ephemeral link via Telegram.")
        text = (
            f"🔐 <b>{html.escape(title)}</b>\n\n"
            f"<code>{html.escape(url)}</code>\n\n"
            f"⏱ <b>Expiry:</b> {ttl_min} minutes\n"
            f"🔒 <b>IP-Locked:</b> Locks to your first browser IP automatically\n"
            f"🛡 <b>Bot Shield:</b> Link-preview crawlers blocked (0-byte 404)"
        )
        await context.bot.send_message(
            chat_id=chat_id,
            text=text,
            parse_mode=ParseMode.HTML,
            link_preview_options=NO_PREVIEW,
        )

    # ---- Commands ----

    async def cmd_start(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        state = self._get_state(update.effective_user.id)
        summary = await self.pool.pool_summary()
        power = "🟢 <b>ON</b>" if state.active else "⚫ <b>OFF</b> (Default on boot)"
        text = (
            "⚡ <b>DeepSeek Enterprise Platform</b>\n\n"
            f"• <b>TG Chat:</b> {power}\n"
            f"• <b>Account Pool:</b> {summary['healthy']}/{summary['total']} Healthy (Auto-Failover Ready)\n"
            f"• <b>Admin Panel:</b> Send /admin for 60m IP-locked dashboard\n"
            f"• <b>API & MCP:</b> /api_docs | /mcp_docs | /logs"
        )
        await update.message.reply_text(text, parse_mode=ParseMode.HTML, reply_markup=self._control_keyboard(state))

    async def cmd_menu(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        state = self._get_state(update.effective_user.id)
        await update.message.reply_text(
            f"⚙️ <b>DeepSeek Control Panel</b>\nStatus: {'🟢 ON' if state.active else '⚫ OFF'}",
            parse_mode=ParseMode.HTML,
            reply_markup=self._control_keyboard(state),
        )

    async def cmd_deepseek(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        state = self._get_state(update.effective_user.id)
        state.active = True
        await update.message.reply_text("🟢 <b>DeepSeek Chat: ON</b> — Send any prompt, code, image, or PDF!", parse_mode=ParseMode.HTML, reply_markup=self._control_keyboard(state))

    async def cmd_off(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        state = self._get_state(update.effective_user.id)
        state.active = False
        await update.message.reply_text("⚫ <b>DeepSeek Chat: OFF</b>", parse_mode=ParseMode.HTML, reply_markup=self._control_keyboard(state))

    async def cmd_admin(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        await self._send_ephemeral_link(update.effective_chat.id, context, "panel", "panel", 60, "Admin Dashboard (60m IP-Locked)")

    async def cmd_api_docs(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        await self._send_ephemeral_link(update.effective_chat.id, context, "api_docs", "Rest-api", 10, "REST API Documentation (10m IP-Locked)")

    async def cmd_mcp_docs(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        await self._send_ephemeral_link(update.effective_chat.id, context, "mcp_docs", "mcp-docs", 10, "MCP OAuth 2.0 Docs (10m IP-Locked)")

    async def cmd_logs(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        await self._send_ephemeral_link(update.effective_chat.id, context, "logs", "logs", 2, "Live Deep Audit Logs (2m IP-Locked)")

    async def cmd_revoke_panel(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        cnt = await self.db.revoke_ephemeral_links()
        await self.db.add_log("SECURITY", "WARN", f"Revoked {cnt} active ephemeral panel/docs/logs links via Telegram.")
        await update.message.reply_text(f"🔒 Revoked <b>{cnt}</b> active ephemeral link(s).", parse_mode=ParseMode.HTML)

    async def cmd_status(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        state = self._get_state(update.effective_user.id)
        txt = await self._build_status_text(state)
        await update.message.reply_text(txt, parse_mode=ParseMode.HTML)

    async def _build_status_text(self, state: UserState) -> str:
        s = await self.pool.pool_summary()
        now = time.time()
        lines = [
            f"⚡ <b>DeepSeek Enterprise Status</b>",
            f"• TG Chat: {'🟢 ON' if state.active else '⚫ OFF'} | DeepThink: {'ON' if state.thinking else 'OFF'} | Search: {'ON' if state.search else 'OFF'}",
            f"• Pool: <b>{s['healthy']}</b> Healthy | <b>{s['cooldown']}</b> Cooldown | <b>{s['errors']}</b> Error | <b>{s['total']}</b> Total",
            f"• Total Reqs: <b>{s['total_requests']}</b> | Seamless Failovers: <b>{s['total_failovers']}</b>",
            "",
        ]
        if not s["accounts"]:
            lines.append("⚠️ No DeepSeek accounts yet. Run /admin to add Hosting URL or direct accounts!")
        else:
            for a in s["accounts"][:15]:
                if not a["enabled"]:
                    icon = "⚪"
                    st_lbl = "disabled"
                elif a["cooldown_until"] > now:
                    icon = "🟡"
                    st_lbl = f"cooldown ({int((a['cooldown_until']-now)//60)+1}m)"
                elif a["status"] == "healthy":
                    icon = "🟢"
                    st_lbl = "healthy"
                else:
                    icon = "🔴"
                    st_lbl = a["status"]
                src = "🔗" if a["source_type"] == "hosting" else "📋"
                lines.append(
                    f"{icon} {src} <b>{html.escape(a['label'])}</b> (<code>{html.escape(a['account_email'] or 'unverified')}</code>) — {st_lbl} | reqs: {a['total_requests']}"
                )
        if self.stats_provider:
            st = self.stats_provider()
            lines.append(f"\n⏱ <b>Uptime:</b> {int(st.get('uptime_sec', 0)//60)}m | <b>Cron Pings:</b> {st.get('cron_pings', 0)} ({st.get('last_ping_ago')})")
        return "\n".join(lines)

    async def cmd_verify_all(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        msg = await update.message.reply_text("🔍 Live-verifying all DeepSeek accounts (and syncing Hosting URLs)...")
        results = await self.pool.verify_all_accounts()
        if not results:
            await msg.edit_text("⚠️ Pool is empty. Use /admin to add accounts.")
            return
        lines = ["<b>🔍 Live Pool Verification Results</b>\n"]
        for r in results:
            if r.get("ok"):
                lines.append(f"🟢 <b>{html.escape(r['label'])}</b> ({html.escape(r['account'])}) — {r['latency_ms']}ms")
            else:
                lines.append(f"🔴 <b>{html.escape(r['label'])}</b> — <code>{html.escape(str(r.get('error', 'failed'))[:120])}</code>")
        await msg.edit_text("\n".join(lines), parse_mode=ParseMode.HTML)

    async def cmd_new(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        state = self._get_state(update.effective_user.id)
        await self._create_new_chat(update.effective_chat.id, context, state)

    async def _create_new_chat(self, chat_id: int, context: ContextTypes.DEFAULT_TYPE, state: UserState) -> None:
        try:
            sid, _, label = await self.pool.create_session()
            state.threads.append(ChatThread(session_id=sid, title=f"Chat #{len(state.threads)+1}", account_label=label))
            if len(state.threads) > 12:
                old = state.threads.pop(0)
                asyncio.create_task(self.pool.delete_session(old.session_id))
            state.active_idx = len(state.threads) - 1
            await context.bot.send_message(
                chat_id,
                f"🆕 Fresh session: <b>{state.threads[-1].title}</b> (Account: <code>{html.escape(label)}</code>)",
                parse_mode=ParseMode.HTML,
            )
        except Exception as exc:
            await context.bot.send_message(chat_id, f"❌ {exc}")

    async def cmd_think(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        state = self._get_state(update.effective_user.id)
        state.thinking = not state.thinking
        await update.message.reply_text(f"🧠 DeepThink: <b>{'ON' if state.thinking else 'OFF'}</b>", parse_mode=ParseMode.HTML)

    async def cmd_search(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        state = self._get_state(update.effective_user.id)
        state.search = not state.search
        await update.message.reply_text(f"🌐 Web Search: <b>{'ON' if state.search else 'OFF'}</b>", parse_mode=ParseMode.HTML)

    async def cmd_stop(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        state = self._get_state(update.effective_user.id)
        if state.generating and state.cancel_event:
            state.cancel_event.set()
            await update.message.reply_text("⏹ Stopping generation...")
        else:
            await update.message.reply_text("Nothing is currently generating.")

    async def cmd_sessions(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        state = self._get_state(update.effective_user.id)
        await self._send_sessions_picker(update.effective_chat.id, context, state)

    async def _send_sessions_picker(self, chat_id: int, context: ContextTypes.DEFAULT_TYPE, state: UserState) -> None:
        if not state.threads:
            await context.bot.send_message(chat_id, "No active sessions yet. Turn ON /deepseek and send a message!")
            return
        rows = []
        for i, th in enumerate(state.threads):
            marker = "✅ " if i == state.active_idx else "💬 "
            rows.append([InlineKeyboardButton(f"{marker}{th.title} ({len(th.history)//2} turns)", callback_data=f"sess:{i}")])
        rows.append([InlineKeyboardButton("🆕 New Chat", callback_data="action:new")])
        await context.bot.send_message(chat_id, "📚 <b>DeepSeek Sessions</b>", parse_mode=ParseMode.HTML, reply_markup=InlineKeyboardMarkup(rows))

    async def cmd_export(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        state = self._get_state(update.effective_user.id)
        await self._do_export_chat(update.effective_chat.id, context, state)

    async def _do_export_chat(self, chat_id: int, context: ContextTypes.DEFAULT_TYPE, state: UserState) -> None:
        if not state.threads or not state.threads[state.active_idx].history:
            await context.bot.send_message(chat_id, "Current session has no messages to export.")
            return
        th = state.threads[state.active_idx]
        lines = [f"# {th.title} (DeepSeek)\n"]
        for role, content in th.history:
            lines.append(f"## {'User' if role == 'user' else 'DeepSeek'}\n\n{content}\n")
        bio = io.BytesIO("\n".join(lines).encode("utf-8"))
        bio.name = f"deepseek_{int(time.time())}.md"
        await context.bot.send_document(chat_id=chat_id, document=bio, caption=f"📥 Exported {th.title}")

    # ---- AES-256-GCM DB Export / Import via Telegram ----

    async def cmd_export_db(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        pwd = " ".join(context.args).strip()
        try:
            await update.message.delete()
        except Exception:
            pass
        if len(pwd) < 6:
            await context.bot.send_message(update.effective_chat.id, "Usage: <code>/export_db &lt;min_6_char_password&gt;</code>", parse_mode=ParseMode.HTML)
            return
        env = await self.db.export_backup(pwd)
        bio = io.BytesIO(json.dumps(env, indent=2).encode("utf-8"))
        bio.name = f"deepseek_backup_{int(time.time())}.enc.json"
        await self.db.add_log("SYSTEM", "INFO", "Encrypted AES-256-GCM DB backup exported via Telegram.")
        await context.bot.send_document(
            chat_id=update.effective_chat.id,
            document=bio,
            caption="🔐 <b>AES-256-GCM Encrypted DB Backup</b>\nKeep your password safe — needed for /import_db or Dashboard Import.",
            parse_mode=ParseMode.HTML,
        )

    # ---- Callbacks ----

    async def on_callback(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        query = update.callback_query
        await query.answer()
        data = query.data or ""
        state = self._get_state(update.effective_user.id)

        if data == "power:toggle":
            state.active = not state.active
            try:
                await query.edit_message_text(
                    f"⚙️ <b>DeepSeek Control Panel</b>\nStatus: {'🟢 ON' if state.active else '⚫ OFF'}",
                    parse_mode=ParseMode.HTML,
                    reply_markup=self._control_keyboard(state),
                )
            except BadRequest:
                pass
            return

        if data.startswith("toggle:"):
            k = data.split(":", 1)[1]
            if k == "think":
                state.thinking = not state.thinking
            elif k == "search":
                state.search = not state.search
            elif k == "cot":
                state.show_thinking = not state.show_thinking
            elif k == "stream":
                state.live_stream = not state.live_stream
            try:
                await query.edit_message_reply_markup(reply_markup=self._control_keyboard(state))
            except BadRequest:
                pass
            return

        if data.startswith("sess:"):
            idx = int(data.split(":", 1)[1])
            if 0 <= idx < len(state.threads):
                state.active_idx = idx
                await query.edit_message_text(f"✅ Active thread: <b>{html.escape(state.threads[idx].title)}</b>", parse_mode=ParseMode.HTML)
            return

        if data == "action:new":
            await self._create_new_chat(update.effective_chat.id, context, state)
        elif data == "action:menu":
            await context.bot.send_message(
                update.effective_chat.id,
                f"⚙️ <b>DeepSeek Control Panel</b>\nStatus: {'🟢 ON' if state.active else '⚫ OFF'}",
                parse_mode=ParseMode.HTML,
                reply_markup=self._control_keyboard(state),
            )
        elif data == "action:sessions":
            await self._send_sessions_picker(update.effective_chat.id, context, state)
        elif data == "action:export":
            await self._do_export_chat(update.effective_chat.id, context, state)
        elif data == "action:status":
            txt = await self._build_status_text(state)
            await context.bot.send_message(update.effective_chat.id, txt, parse_mode=ParseMode.HTML)
        elif data == "action:admin":
            await self._send_ephemeral_link(update.effective_chat.id, context, "panel", "panel", 60, "Admin Dashboard (60m IP-Locked)")
        elif data == "action:stop":
            if state.generating and state.cancel_event:
                state.cancel_event.set()
        elif data == "action:regen":
            if state.generating:
                await context.bot.send_message(update.effective_chat.id, "⏳ Wait or tap Stop first.")
                return
            if not state.active:
                await context.bot.send_message(update.effective_chat.id, "⚫ DeepSeek Chat is OFF. Tap /deepseek first.")
                return
            if state.last_prompt:
                await self._run_generation(update.effective_chat.id, context, state, state.last_prompt, state.last_file_ids)

    # ---- Messages & Attachments ----

    async def on_message(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject(update)
        msg = update.message
        if not msg:
            return

        caption = (msg.caption or "").strip()

        # Encrypted DB import via document with caption "/import_db <password>"
        if msg.document and caption.lower().startswith("/import_db"):
            parts = caption.split(None, 1)
            pwd = parts[1].strip() if len(parts) > 1 else ""
            try:
                await msg.delete()
            except Exception:
                pass
            if not pwd:
                await context.bot.send_message(update.effective_chat.id, "Upload backup `.enc.json` with caption: <code>/import_db &lt;password&gt;</code>", parse_mode=ParseMode.HTML)
                return
            tg_file = await context.bot.get_file(msg.document.file_id)
            raw_bytes = bytes(await tg_file.download_as_bytearray())
            try:
                env = json.loads(raw_bytes.decode("utf-8"))
                counts = await self.db.import_backup(env, pwd)
                await self.pool.close_all()
                await self.db.add_log("SYSTEM", "INFO", f"Encrypted DB backup imported via Telegram: {counts}")
                await context.bot.send_message(
                    update.effective_chat.id,
                    f"✅ <b>DB Restored!</b> Accounts: {counts['accounts']} | Keys: {counts['api_keys']} | MCP Clients: {counts['oauth_clients']}",
                    parse_mode=ParseMode.HTML,
                )
            except Exception as exc:
                await context.bot.send_message(update.effective_chat.id, f"❌ Import failed (wrong password or corrupt file): <code>{html.escape(str(exc))}</code>", parse_mode=ParseMode.HTML)
            return

        state = self._get_state(update.effective_user.id)
        if not state.active:
            await msg.reply_text(
                "⚫ <b>DeepSeek Chat abhi OFF hai.</b>\nNeeche se ON karo ya /deepseek bhejo:",
                parse_mode=ParseMode.HTML,
                reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("🟢 Turn ON DeepSeek", callback_data="power:toggle")]]),
            )
            return

        if state.generating:
            await msg.reply_text("⏳ Response generating... tap <b>Stop</b> or send /stop.", parse_mode=ParseMode.HTML)
            return

        prompt = (msg.text or caption).strip()
        ref_file_ids: List[str] = []

        if msg.document or msg.photo:
            status_msg = await msg.reply_text("📎 Uploading attachment to DeepSeek...")
            try:
                if msg.document:
                    tg_file = await context.bot.get_file(msg.document.file_id)
                    filename = msg.document.file_name or "file.bin"
                    mime = msg.document.mime_type or "application/octet-stream"
                else:
                    tg_file = await context.bot.get_file(msg.photo[-1].file_id)
                    filename = f"photo_{int(time.time())}.jpg"
                    mime = "image/jpeg"

                file_bytes = bytes(await tg_file.download_as_bytearray())
                try:
                    th = await self._ensure_thread(state)
                    fid, _ = await self.pool.upload_file(filename, file_bytes, mime, session_id=th.session_id)
                    ref_file_ids.append(fid)
                    await status_msg.delete()
                except Exception:
                    if mime.startswith("text/") or filename.endswith((".py", ".js", ".ts", ".json", ".md", ".txt", ".csv", ".html")):
                        decoded = file_bytes.decode("utf-8", errors="replace")[:35000]
                        prompt = f"[File: {filename}]\n```\n{decoded}\n```\n\n{prompt or 'Analyze this file.'}"
                        await status_msg.delete()
                    else:
                        await status_msg.edit_text("❌ DeepSeek native file upload failed.")
                        return
            except Exception as exc:
                await status_msg.edit_text(f"❌ Attachment error: {exc}")
                return

        if not prompt and ref_file_ids:
            prompt = "Analyze this attached file/image in detail."
        if not prompt:
            return

        await self._run_generation(update.effective_chat.id, context, state, prompt, ref_file_ids)

    # ---- Premium Streaming & Response Renderer ----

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

        t_start = time.perf_counter()
        think_start: Optional[float] = None
        think_dur: float = 0.0
        account_used = ""
        failover_note = ""

        placeholder = await context.bot.send_message(
            chat_id=chat_id,
            text="⚡ <i>Connecting to DeepSeek pool...</i>",
            parse_mode=ParseMode.HTML,
            reply_markup=self._reply_action_keyboard(state, generating=True),
        )

        try:
            await context.bot.send_chat_action(chat_id=chat_id, action=ChatAction.TYPING)
            th = await self._ensure_thread(state)
            if th.title.startswith("Chat #") and prompt:
                th.title = (prompt[:28] + "…") if len(prompt) > 28 else prompt

            thinking_buf: List[str] = []
            content_buf: List[str] = []
            search_refs: List[Dict[str, str]] = []
            seen_urls: Set[str] = set()
            last_edit = 0.0
            last_rendered = ""

            async for delta in self.pool.stream_chat(
                prompt=prompt,
                session_id=th.session_id,
                parent_message_id=th.parent_message_id,
                thinking_enabled=state.thinking,
                search_enabled=state.search,
                ref_file_ids=ref_file_ids,
                cancel_event=state.cancel_event,
            ):
                if delta.session_id:
                    th.session_id = delta.session_id
                if delta.account_label:
                    account_used = delta.account_label
                    th.account_label = delta.account_label

                if delta.kind == "failover":
                    failover_note = f"🔄 {delta.text}"
                elif delta.kind == "meta" and delta.message_id is not None:
                    th.parent_message_id = delta.message_id
                elif delta.kind == "thinking":
                    if think_start is None:
                        think_start = time.perf_counter()
                    thinking_buf.append(delta.text)
                elif delta.kind == "content":
                    if think_start is not None and think_dur == 0.0:
                        think_dur = time.perf_counter() - think_start
                    content_buf.append(delta.text)
                elif delta.kind == "search":
                    for ref in delta.search_results:
                        if ref["url"] not in seen_urls:
                            seen_urls.add(ref["url"])
                            search_refs.append(ref)
                elif delta.kind == "done" and delta.message_id is not None:
                    th.parent_message_id = delta.message_id

                now = time.monotonic()
                if state.live_stream and (now - last_edit) >= STREAM_EDIT_INTERVAL:
                    preview = self._render_stream_preview(
                        "".join(thinking_buf),
                        "".join(content_buf),
                        len(search_refs),
                        state.show_thinking,
                        time.perf_counter() - t_start,
                        failover_note,
                    )
                    if preview and preview != last_rendered:
                        try:
                            await placeholder.edit_text(
                                preview,
                                parse_mode=ParseMode.HTML,
                                reply_markup=self._reply_action_keyboard(state, generating=True),
                                link_preview_options=NO_PREVIEW,
                            )
                            last_rendered = preview
                            last_edit = now
                        except RetryAfter as ra:
                            await asyncio.sleep(float(ra.retry_after) + 0.3)
                        except TelegramError:
                            pass

            full_think = "".join(thinking_buf).strip()
            full_content = "".join(content_buf).strip()
            total_sec = time.perf_counter() - t_start
            if think_start is not None and think_dur == 0.0:
                think_dur = total_sec

            if not full_content and not full_think:
                full_content = "⚠️ Empty response received from DeepSeek."

            th.history.append(("user", prompt))
            th.history.append(("assistant", full_content or full_think))

            await self._send_final(
                chat_id=chat_id,
                context=context,
                placeholder=placeholder,
                state=state,
                thinking=full_think,
                content=full_content,
                search_refs=search_refs,
                think_dur=think_dur,
                total_sec=total_sec,
                account_used=account_used,
                failover_note=failover_note,
            )

        except DeepSeekError as exc:
            await placeholder.edit_text(
                f"❌ <b>DeepSeek Error:</b>\n<code>{html.escape(str(exc))}</code>\n\n💡 Check /status or open /admin to verify accounts.",
                parse_mode=ParseMode.HTML,
            )
        except Exception as exc:
            logger.exception("Generation error")
            await placeholder.edit_text(f"❌ Unexpected error: <code>{html.escape(str(exc))}</code>", parse_mode=ParseMode.HTML)
        finally:
            state.generating = False
            state.cancel_event = None

    @staticmethod
    def _render_stream_preview(thinking: str, content: str, sources_cnt: int, show_cot: bool, elapsed: float, failover_note: str) -> str:
        parts = []
        if failover_note:
            parts.append(f"<i>{html.escape(failover_note)}</i>")
        if sources_cnt:
            parts.append(f"🌐 <i>Reading {sources_cnt} web source(s)...</i>")
        if thinking and show_cot:
            snip = thinking[-750:] if len(thinking) > 750 else thinking
            parts.append(f"🧠 <b>DeepThink ({elapsed:.1f}s)</b>\n<blockquote>{html.escape(snip)}</blockquote>")
        elif thinking and not content:
            parts.append(f"🧠 <i>DeepThink reasoning... ({elapsed:.1f}s)</i>")
        if content:
            body = content[-2600:] if len(content) > 2600 else content
            parts.append(md_to_tg_html(body) + " ▍")
        return "\n\n".join(parts)[:TELEGRAM_MAX_LEN]

    async def _send_final(
        self,
        chat_id: int,
        context: ContextTypes.DEFAULT_TYPE,
        placeholder,
        state: UserState,
        thinking: str,
        content: str,
        search_refs: List[Dict[str, str]],
        think_dur: float,
        total_sec: float,
        account_used: str,
        failover_note: str,
    ) -> None:
        header_parts: List[str] = []
        if failover_note:
            header_parts.append(f"<i>{html.escape(failover_note)}</i>")
        if thinking and state.show_thinking:
            t_trim = thinking if len(thinking) <= 1300 else (thinking[:1300] + "\n… [trimmed]")
            header_parts.append(f"<blockquote expandable>🧠 <b>DeepThink ({think_dur:.1f}s)</b>\n{html.escape(t_trim)}</blockquote>")

        header = ("\n".join(header_parts) + "\n\n") if header_parts else ""

        footer_parts: List[str] = []
        if search_refs:
            ref_lines = ["🌐 <b>Sources:</b>"]
            for i, ref in enumerate(search_refs[:8], 1):
                ref_lines.append(f"  {i}. <a href=\"{html.escape(ref['url'])}\">{html.escape(ref['title'])}</a>")
            footer_parts.append("\n".join(ref_lines))

        modes = []
        if state.thinking:
            modes.append("🧠 R1")
        if state.search:
            modes.append("🌐 Search")
        mode_str = " + ".join(modes) if modes else "⚡ Fast"
        acc_tag = f"<code>{html.escape(account_used)}</code>" if account_used else "Pool"
        footer_parts.append(f"<i>⚡ {acc_tag} • {mode_str} • ⏱ {total_sec:.1f}s</i>")
        footer = "\n\n" + "\n\n".join(footer_parts)

        chunks = split_markdown_safe(content, limit=2900)
        for idx, ch in enumerate(chunks):
            rendered = md_to_tg_html(ch)
            is_first = idx == 0
            is_last = idx == len(chunks) - 1
            msg_text = (header if is_first else "") + rendered + (footer if is_last else "")
            kb = self._reply_action_keyboard(state, generating=False) if is_last else None

            if is_first:
                try:
                    await placeholder.edit_text(msg_text[:TELEGRAM_MAX_LEN], parse_mode=ParseMode.HTML, reply_markup=kb, link_preview_options=NO_PREVIEW)
                except TelegramError:
                    await placeholder.edit_text((ch + f"\n\n[{total_sec:.1f}s]")[:TELEGRAM_MAX_LEN], reply_markup=kb, link_preview_options=NO_PREVIEW)
            else:
                try:
                    await context.bot.send_message(chat_id, msg_text[:TELEGRAM_MAX_LEN], parse_mode=ParseMode.HTML, reply_markup=kb, link_preview_options=NO_PREVIEW)
                except TelegramError:
                    await context.bot.send_message(chat_id, ch[:TELEGRAM_MAX_LEN], reply_markup=kb, link_preview_options=NO_PREVIEW)


# ---------------------------------------------------------------------------
# Registration + Auto-Sync Essential Bot Commands on Boot
# ---------------------------------------------------------------------------


ESSENTIAL_COMMANDS = [
    BotCommand("admin", "Open 60m IP-Locked Admin Dashboard"),
    BotCommand("deepseek", "Turn ON DeepSeek Chat"),
    BotCommand("off", "Turn OFF DeepSeek Chat"),
    BotCommand("menu", "DeepSeek Control Panel"),
    BotCommand("new", "Start fresh DeepSeek session"),
    BotCommand("think", "Toggle R1 DeepThink"),
    BotCommand("search", "Toggle Web Search"),
    BotCommand("status", "Check DeepSeek Pool health"),
    BotCommand("verify_all", "Live-verify all pool accounts"),
    BotCommand("api_docs", "10m IP-Locked REST API Docs"),
    BotCommand("mcp_docs", "10m IP-Locked MCP OAuth Docs"),
    BotCommand("logs", "2m IP-Locked Deep Audit Logs"),
    BotCommand("revoke_panel", "Revoke all active panel links"),
    BotCommand("export_db", "Export AES-256-GCM DB backup"),
    BotCommand("sessions", "Switch chat sessions"),
    BotCommand("stop", "Stop active generation"),
]


async def sync_bot_commands(app: Application) -> None:
    try:
        for scope in (BotCommandScopeDefault(), BotCommandScopeAllPrivateChats(), BotCommandScopeAllGroupChats()):
            await app.bot.set_my_commands(ESSENTIAL_COMMANDS, scope=scope)
        await app.bot.set_chat_menu_button(menu_button=MenuButtonCommands())
        logger.info("Auto-synced %d Telegram bot commands across all scopes.", len(ESSENTIAL_COMMANDS))
    except Exception as exc:
        logger.warning("Failed to auto-sync Telegram commands: %s", exc)


def register_handlers(app: Application, ctrl: DeepSeekBotController) -> None:
    app.add_handler(CommandHandler("start", ctrl.cmd_start))
    app.add_handler(CommandHandler("menu", ctrl.cmd_menu))
    app.add_handler(CommandHandler("deepseek", ctrl.cmd_deepseek))
    app.add_handler(CommandHandler("off", ctrl.cmd_off))
    app.add_handler(CommandHandler("admin", ctrl.cmd_admin))
    app.add_handler(CommandHandler("api_docs", ctrl.cmd_api_docs))
    app.add_handler(CommandHandler("mcp_docs", ctrl.cmd_mcp_docs))
    app.add_handler(CommandHandler("logs", ctrl.cmd_logs))
    app.add_handler(CommandHandler("revoke_panel", ctrl.cmd_revoke_panel))
    app.add_handler(CommandHandler("status", ctrl.cmd_status))
    app.add_handler(CommandHandler("verify_all", ctrl.cmd_verify_all))
    app.add_handler(CommandHandler("new", ctrl.cmd_new))
    app.add_handler(CommandHandler("think", ctrl.cmd_think))
    app.add_handler(CommandHandler("search", ctrl.cmd_search))
    app.add_handler(CommandHandler("stop", ctrl.cmd_stop))
    app.add_handler(CommandHandler("sessions", ctrl.cmd_sessions))
    app.add_handler(CommandHandler("export", ctrl.cmd_export))
    app.add_handler(CommandHandler("export_db", ctrl.cmd_export_db))
    app.add_handler(CallbackQueryHandler(ctrl.on_callback))
    app.add_handler(MessageHandler((filters.TEXT | filters.Document.ALL | filters.PHOTO) & ~filters.COMMAND, ctrl.on_message))

    async def _on_error(update, context):
        logger.exception("Telegram handler error: %s", context.error)
        try:
            await ctrl.db.add_log("SYSTEM", "ERROR", f"Telegram error: {context.error}")
        except Exception:
            pass

    app.add_error_handler(_on_error)
