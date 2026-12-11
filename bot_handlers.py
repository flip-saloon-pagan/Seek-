"""
Unified Dual-AI Telegram Bot Handlers (DeepSeek + Qwen Chat)
- DEFAULT OFF ON BOOT: Both DeepSeek and Qwen start OFF until explicitly turned ON
- STRICT MUTUAL EXCLUSION: Only ONE provider (DeepSeek OR Qwen) can be ON at any time
  * Turning DeepSeek ON automatically turns Qwen OFF
  * Turning Qwen ON automatically turns DeepSeek OFF
  * /off turns both OFF
- Full live streaming, collapsible reasoning, clickable citations, multi-sessions, export .md,
  file uploads, and hot credential updates (/settoken, /setcookies, /setqwen + .json upload)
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

from ai_clients import AIProviderError, DeepSeekClient, QwenClient

logger = logging.getLogger("bot_handlers")

TELEGRAM_MAX_LEN = 3950
STREAM_EDIT_INTERVAL = 1.25


# ---------------------------------------------------------------------------
# Per-User State (Starts with BOTH AIs OFF!)
# ---------------------------------------------------------------------------


@dataclass
class ChatThread:
    provider: str  # "deepseek" | "qwen"
    session_id: str
    title: str = "New Chat"
    parent_message_id: Optional[object] = None  # int for DeepSeek, str for Qwen
    history: List[Tuple[str, str]] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)


@dataclass
class UserState:
    # CRITICAL: None on startup -> BOTH DeepSeek & Qwen are OFF by default!
    active_provider: Optional[str] = None  # None | "deepseek" | "qwen"

    # DeepSeek toggles
    ds_thinking: bool = True
    ds_search: bool = False

    # Qwen toggles
    qwen_thinking: bool = True
    qwen_search: bool = False
    qwen_model_idx: int = 0

    # Shared UI toggles
    show_thinking: bool = True
    live_stream: bool = True

    # Separate session pools per provider
    ds_threads: List[ChatThread] = field(default_factory=list)
    ds_active_idx: int = 0
    qwen_threads: List[ChatThread] = field(default_factory=list)
    qwen_active_idx: int = 0

    last_prompt: str = ""
    last_file_ids: List[str] = field(default_factory=list)
    generating: bool = False
    cancel_event: Optional[asyncio.Event] = None


# ---------------------------------------------------------------------------
# Markdown -> Safe Telegram HTML Converter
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
    text = re.sub(r"^#{1,6}\s+(.+)$", r"<b>\1</b>", text, flags=re.MULTILINE)
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text, flags=re.DOTALL)
    text = re.sub(r"__(.+?)__", r"<b>\1</b>", text, flags=re.DOTALL)
    text = re.sub(r"~~(.+?)~~", r"<s>\1</s>", text)
    text = re.sub(r"(?<!\*)\*(?!\s)([^*\n]+?)(?<!\s)\*(?!\*)", r"<i>\1</i>", text)
    for idx, snippet in enumerate(placeholders):
        text = text.replace(f"\x00PH{idx}\x00", snippet)
    return text


def split_text_chunks(text: str, limit: int = 3200) -> List[str]:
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
        chunks.append(rem[:cut].rstrip())
        rem = rem[cut:].lstrip()
    if rem:
        chunks.append(rem)
    return chunks


# ---------------------------------------------------------------------------
# Dual-AI Bot Controller
# ---------------------------------------------------------------------------


class DualAIBotController:
    def __init__(
        self,
        ds_client: DeepSeekClient,
        qwen_client: QwenClient,
        allowed_ids: Set[int],
        stats_provider=None,
    ) -> None:
        self.ds = ds_client
        self.qwen = qwen_client
        self.allowed_ids = allowed_ids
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

    def _current_qwen_model(self, state: UserState) -> str:
        models = self.qwen.available_models or ["qwen3.5-plus"]
        return models[state.qwen_model_idx % len(models)]

    async def _reject_unauthorized(self, update: Update) -> None:
        if update.message:
            await update.message.reply_text("⛔ Private Bot: Access Denied.")
        elif update.callback_query:
            await update.callback_query.answer("⛔ Access Denied", show_alert=True)

    # ---- Mutual Exclusion Switcher ----

    def _set_provider(self, state: UserState, provider: Optional[str]) -> str:
        state.active_provider = provider
        if provider == "deepseek":
            return "🟢 <b>DeepSeek: ON</b>  |  ⚫ <b>Qwen: OFF</b>"
        if provider == "qwen":
            return "⚫ <b>DeepSeek: OFF</b>  |  🟢 <b>Qwen: ON</b>"
        return "🔴 <b>DeepSeek: OFF</b>  |  🔴 <b>Qwen: OFF</b>"

    def _power_status_line(self, state: UserState) -> str:
        if state.active_provider == "deepseek":
            return "🟢 <b>Active AI: DeepSeek</b> (Qwen OFF)"
        if state.active_provider == "qwen":
            return f"🟢 <b>Active AI: Qwen</b> (<code>{html.escape(self._current_qwen_model(state))}</code> | DeepSeek OFF)"
        return "⚪ <b>Active AI: NONE</b> (Both DeepSeek & Qwen are OFF)"

    # ---- Keyboards ----

    def _control_keyboard(self, state: UserState) -> InlineKeyboardMarkup:
        ds_btn = InlineKeyboardButton(
            "🟢 DeepSeek: ON" if state.active_provider == "deepseek" else "⚫ DeepSeek: OFF",
            callback_data="power:deepseek",
        )
        qwen_btn = InlineKeyboardButton(
            "🟢 Qwen: ON" if state.active_provider == "qwen" else "⚫ Qwen: OFF",
            callback_data="power:qwen",
        )
        rows = [[ds_btn, qwen_btn]]

        if state.active_provider is not None:
            rows.append([InlineKeyboardButton("🔴 Turn Both OFF", callback_data="power:off")])

        if state.active_provider == "deepseek":
            rows.append([
                InlineKeyboardButton(f"🧠 DeepThink: {'ON' if state.ds_thinking else 'OFF'}", callback_data="toggle:ds_think"),
                InlineKeyboardButton(f"🌐 Search: {'ON' if state.ds_search else 'OFF'}", callback_data="toggle:ds_search"),
            ])
            rows.append([
                InlineKeyboardButton(f"👁 Show CoT: {'ON' if state.show_thinking else 'OFF'}", callback_data="toggle:show_think"),
                InlineKeyboardButton(f"⚡ Stream: {'ON' if state.live_stream else 'OFF'}", callback_data="toggle:stream"),
            ])
        elif state.active_provider == "qwen":
            rows.append([
                InlineKeyboardButton(f"🧠 Thinking: {'ON' if state.qwen_thinking else 'OFF'}", callback_data="toggle:qwen_think"),
                InlineKeyboardButton(f"🌐 Search: {'ON' if state.qwen_search else 'OFF'}", callback_data="toggle:qwen_search"),
            ])
            rows.append([
                InlineKeyboardButton(f"🤖 {self._current_qwen_model(state)}", callback_data="toggle:qwen_model"),
                InlineKeyboardButton(f"⚡ Stream: {'ON' if state.live_stream else 'OFF'}", callback_data="toggle:stream"),
            ])

        rows.append([
            InlineKeyboardButton("🆕 New Chat", callback_data="action:new"),
            InlineKeyboardButton("📚 Sessions", callback_data="action:sessions"),
        ])
        rows.append([
            InlineKeyboardButton("📥 Export .md", callback_data="action:export"),
            InlineKeyboardButton("📊 Auth Status", callback_data="action:status"),
        ])
        return InlineKeyboardMarkup(rows)

    def _quick_power_keyboard(self) -> InlineKeyboardMarkup:
        return InlineKeyboardMarkup([
            [
                InlineKeyboardButton("🟢 Turn ON DeepSeek", callback_data="power:deepseek"),
                InlineKeyboardButton("🟢 Turn ON Qwen", callback_data="power:qwen"),
            ]
        ])

    def _action_keyboard(self, generating: bool = False) -> InlineKeyboardMarkup:
        if generating:
            return InlineKeyboardMarkup([[InlineKeyboardButton("⏹ Stop Generation", callback_data="action:stop")]])
        return InlineKeyboardMarkup([
            [
                InlineKeyboardButton("🔄 Regenerate", callback_data="action:regen"),
                InlineKeyboardButton("🆕 New Chat", callback_data="action:new"),
                InlineKeyboardButton("⚙️ Menu", callback_data="action:menu"),
            ]
        ])

    # ---- Session Helpers ----

    def _active_threads_list(self, state: UserState) -> Tuple[List[ChatThread], int]:
        if state.active_provider == "qwen":
            return state.qwen_threads, state.qwen_active_idx
        return state.ds_threads, state.ds_active_idx

    async def _ensure_thread(self, state: UserState) -> ChatThread:
        if state.active_provider == "deepseek":
            if not state.ds_threads:
                sid = await self.ds.create_session()
                state.ds_threads.append(ChatThread(provider="deepseek", session_id=sid, title="DS Chat #1"))
                state.ds_active_idx = 0
            state.ds_active_idx = min(state.ds_active_idx, len(state.ds_threads) - 1)
            return state.ds_threads[state.ds_active_idx]
        else:
            if not state.qwen_threads:
                await self.qwen.discover_models()
                cid = await self.qwen.create_session(self._current_qwen_model(state))
                state.qwen_threads.append(ChatThread(provider="qwen", session_id=cid, title="Qwen Chat #1"))
                state.qwen_active_idx = 0
            state.qwen_active_idx = min(state.qwen_active_idx, len(state.qwen_threads) - 1)
            return state.qwen_threads[state.qwen_active_idx]

    # ---- Commands ----

    async def cmd_start(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        text = (
            "<b>Dual-AI Bot Ready (DeepSeek + Qwen)</b> ⚡\n\n"
            f"{self._power_status_line(state)}\n\n"
            "• Boot pe dono AIs <b>OFF</b> rehte hain.\n"
            "• Neeche se <b>DeepSeek</b> ya <b>Qwen</b> mein se koi <b>ek</b> ON karo (doosra automatically OFF ho jaayega).\n"
            "• Qwen cookies live set karne ke liye <code>/setqwen</code> ya J2TEAM <code>.json</code> file bhejo."
        )
        await update.message.reply_text(text, parse_mode=ParseMode.HTML, reply_markup=self._control_keyboard(state))

    async def cmd_help(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        text = (
            "<b>Commands</b>\n"
            "/menu — Power Switch & Settings Panel\n"
            "/deepseek — Turn ON DeepSeek (turns Qwen OFF)\n"
            "/qwen — Turn ON Qwen (turns DeepSeek OFF)\n"
            "/off — Turn BOTH AIs OFF\n"
            "/new — Start fresh chat in active AI\n"
            "/think — Toggle Thinking mode for active AI\n"
            "/search — Toggle Web Search for active AI\n"
            "/sessions — Switch chat threads\n"
            "/stop — Stop current generation\n"
            "/export — Export active chat as .md\n"
            "/status — Check DeepSeek + Qwen Auth & Cron status\n"
            "/settoken — Hot-update DeepSeek USER_TOKEN (or upload .json)\n"
            "/setcookies — Hot-update DeepSeek COOKIES (or upload .json)\n"
            "/setqwen — Hot-update QWEN_COOKIES (or upload J2TEAM .json)"
        )
        await update.message.reply_text(text, parse_mode=ParseMode.HTML)

    async def cmd_menu(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        await update.message.reply_text(
            f"⚙️ <b>Dual-AI Control Panel</b>\n{self._power_status_line(state)}",
            parse_mode=ParseMode.HTML,
            reply_markup=self._control_keyboard(state),
        )

    async def cmd_deepseek(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        banner = self._set_provider(state, "deepseek")
        await update.message.reply_text(banner, parse_mode=ParseMode.HTML, reply_markup=self._control_keyboard(state))

    async def cmd_qwen(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        banner = self._set_provider(state, "qwen")
        await update.message.reply_text(banner, parse_mode=ParseMode.HTML, reply_markup=self._control_keyboard(state))

    async def cmd_off(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        banner = self._set_provider(state, None)
        await update.message.reply_text(banner, parse_mode=ParseMode.HTML, reply_markup=self._control_keyboard(state))

    async def cmd_new(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        if state.active_provider is None:
            await update.message.reply_text("⚪ Both AIs are OFF. Pehle koi ek ON karo:", reply_markup=self._quick_power_keyboard())
            return
        await self._create_new_chat(update.effective_chat.id, context, state)

    async def _create_new_chat(self, chat_id: int, context: ContextTypes.DEFAULT_TYPE, state: UserState) -> None:
        try:
            if state.active_provider == "deepseek":
                sid = await self.ds.create_session()
                state.ds_threads.append(ChatThread(provider="deepseek", session_id=sid, title=f"DS Chat #{len(state.ds_threads)+1}"))
                if len(state.ds_threads) > 10:
                    old = state.ds_threads.pop(0)
                    asyncio.create_task(self.ds.delete_session(old.session_id))
                state.ds_active_idx = len(state.ds_threads) - 1
                await context.bot.send_message(chat_id, f"🆕 Fresh DeepSeek session: <b>{state.ds_threads[-1].title}</b>", parse_mode=ParseMode.HTML)
            elif state.active_provider == "qwen":
                await self.qwen.discover_models()
                cid = await self.qwen.create_session(self._current_qwen_model(state))
                state.qwen_threads.append(ChatThread(provider="qwen", session_id=cid, title=f"Qwen Chat #{len(state.qwen_threads)+1}"))
                if len(state.qwen_threads) > 10:
                    state.qwen_threads.pop(0)
                state.qwen_active_idx = len(state.qwen_threads) - 1
                await context.bot.send_message(chat_id, f"🆕 Fresh Qwen session: <b>{state.qwen_threads[-1].title}</b>", parse_mode=ParseMode.HTML)
        except AIProviderError as exc:
            await context.bot.send_message(chat_id, f"❌ {exc}")

    async def cmd_think(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        if state.active_provider == "qwen":
            state.qwen_thinking = not state.qwen_thinking
            await update.message.reply_text(f"🧠 Qwen Thinking: <b>{'ON' if state.qwen_thinking else 'OFF'}</b>", parse_mode=ParseMode.HTML)
        else:
            state.ds_thinking = not state.ds_thinking
            await update.message.reply_text(f"🧠 DeepSeek DeepThink: <b>{'ON' if state.ds_thinking else 'OFF'}</b>", parse_mode=ParseMode.HTML)

    async def cmd_search(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        if state.active_provider == "qwen":
            state.qwen_search = not state.qwen_search
            await update.message.reply_text(f"🌐 Qwen Web Search: <b>{'ON' if state.qwen_search else 'OFF'}</b>", parse_mode=ParseMode.HTML)
        else:
            state.ds_search = not state.ds_search
            await update.message.reply_text(f"🌐 DeepSeek Web Search: <b>{'ON' if state.ds_search else 'OFF'}</b>", parse_mode=ParseMode.HTML)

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
        if state.active_provider is None:
            await context.bot.send_message(chat_id, "⚪ Turn ON DeepSeek or Qwen first.", reply_markup=self._quick_power_keyboard())
            return
        threads, active_idx = self._active_threads_list(state)
        if not threads:
            await context.bot.send_message(chat_id, f"No active {state.active_provider.title()} sessions yet.")
            return
        rows = []
        for i, th in enumerate(threads):
            marker = "✅ " if i == active_idx else "💬 "
            rows.append([InlineKeyboardButton(f"{marker}{th.title} ({len(th.history)//2} turns)", callback_data=f"sess:{state.active_provider}:{i}")])
        rows.append([InlineKeyboardButton("🆕 New Chat", callback_data="action:new")])
        await context.bot.send_message(
            chat_id,
            f"📚 <b>{state.active_provider.title()} Sessions</b>",
            parse_mode=ParseMode.HTML,
            reply_markup=InlineKeyboardMarkup(rows),
        )

    async def cmd_export(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        await self._do_export(update.effective_chat.id, context, state)

    async def _do_export(self, chat_id: int, context: ContextTypes.DEFAULT_TYPE, state: UserState) -> None:
        if state.active_provider is None:
            await context.bot.send_message(chat_id, "⚪ Turn ON an AI first to export its active chat.")
            return
        threads, active_idx = self._active_threads_list(state)
        if not threads or not threads[active_idx].history:
            await context.bot.send_message(chat_id, "Current session has no messages to export.")
            return
        th = threads[active_idx]
        lines = [f"# {th.title} ({th.provider.title()})\n"]
        for role, content in th.history:
            lines.append(f"## {'User' if role == 'user' else th.provider.title()}\n\n{content}\n")
        bio = io.BytesIO("\n".join(lines).encode("utf-8"))
        bio.name = f"{th.provider}_{int(time.time())}.md"
        await context.bot.send_document(chat_id=chat_id, document=bio, caption=f"📥 Exported {th.title}")

    async def cmd_status(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        state = self._get_state(update.effective_user.id)
        msg = await update.message.reply_text("🔍 Checking DeepSeek & Qwen health...")
        text = await self._build_status_text(state)
        await msg.edit_text(text, parse_mode=ParseMode.HTML)

    async def _build_status_text(self, state: UserState) -> str:
        lines = [self._power_status_line(state), ""]

        ds_d = self.ds.diagnostics()
        try:
            ds_info = await self.ds.verify_auth()
            lines.append(
                f"🟢 <b>DeepSeek:</b> HEALTHY (<code>{html.escape(str(ds_info['account']))}</code>)\n"
                f"   Token: <code>{html.escape(ds_d['token_preview'])}</code> | Cookies: {ds_d['cookies_count']} | PoW: {ds_d['pow_engine']} ({ds_d['last_pow_ms']}ms)"
            )
        except Exception as exc:
            lines.append(
                f"🔴 <b>DeepSeek:</b> <code>{html.escape(str(exc))}</code>\n"
                f"   Token: <code>{html.escape(ds_d['token_preview'])}</code> | Cookies: {ds_d['cookies_count']}"
            )

        qw_d = self.qwen.diagnostics()
        try:
            qw_info = await self.qwen.verify_auth()
            lines.append(
                f"🟢 <b>Qwen:</b> HEALTHY (<code>{html.escape(str(qw_info['account']))}</code>)\n"
                f"   Token: <code>{html.escape(qw_d['token_preview'])}</code> | Cookies: {qw_d['cookies_count']} | Model: <code>{html.escape(self._current_qwen_model(state))}</code>"
            )
        except Exception as exc:
            lines.append(
                f"🔴 <b>Qwen:</b> <code>{html.escape(str(exc))}</code>\n"
                f"   Token: <code>{html.escape(qw_d['token_preview'])}</code> | Cookies: {qw_d['cookies_count']}"
            )

        if self.stats_provider:
            st = self.stats_provider()
            lines.append(
                f"\n⏱ <b>Uptime:</b> {int(st.get('uptime_sec', 0)//60)}m | "
                f"<b>Cron Pings:</b> {st.get('cron_pings', 0)} ({st.get('last_ping_ago')})"
            )
        return "\n".join(lines)

    # ---- Hot Credential Updates (Text OR .json File Upload) ----

    async def cmd_settoken(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        raw = " ".join(context.args).strip()
        if not raw:
            await update.message.reply_text("Usage: <code>/settoken USER_TOKEN</code> (or upload .json with caption /settoken)", parse_mode=ParseMode.HTML)
            return
        ok = self.ds.update_token(raw)
        try:
            await update.message.delete()
        except Exception:
            pass
        await context.bot.send_message(
            update.effective_chat.id,
            "✅ DeepSeek <b>USER_TOKEN</b> updated in memory." if ok else "❌ Could not extract userToken.",
            parse_mode=ParseMode.HTML,
        )

    async def cmd_setcookies(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        raw = " ".join(context.args).strip()
        if not raw:
            await update.message.reply_text("Usage: <code>/setcookies COOKIES</code> (or upload J2TEAM .json with caption /setcookies)", parse_mode=ParseMode.HTML)
            return
        cnt = self.ds.update_cookies(raw)
        try:
            await update.message.delete()
        except Exception:
            pass
        await context.bot.send_message(
            update.effective_chat.id,
            f"✅ DeepSeek <b>COOKIES</b> updated ({cnt} cookies)." if cnt else "❌ No valid cookies found.",
            parse_mode=ParseMode.HTML,
        )

    async def cmd_setqwentoken(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        raw = " ".join(context.args).strip()
        if not raw:
            await update.message.reply_text(
                "Usage: <code>/setqwentoken QWEN_USER_TOKEN</code>\n"
                "Ya <code>qwen_storage.json</code> upload karo caption <code>/setqwentoken</code> ke saath!",
                parse_mode=ParseMode.HTML,
            )
            return
        ok = self.qwen.update_token(raw)
        try:
            await update.message.delete()
        except Exception:
            pass
        if not ok:
            await context.bot.send_message(update.effective_chat.id, "❌ Could not extract Qwen token from that input.")
            return
        state = self._get_state(update.effective_user.id)
        status = await self._build_status_text(state)
        await context.bot.send_message(
            update.effective_chat.id,
            f"✅ <b>QWEN_USER_TOKEN</b> updated in memory.\n\n{status}",
            parse_mode=ParseMode.HTML,
        )

    async def cmd_setqwen(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        raw = " ".join(context.args).strip()
        if not raw:
            await update.message.reply_text(
                "Usage: <code>/setqwen QWEN_COOKIES</code>\n"
                "Ya J2TEAM se exported <code>qwen_cookies.json</code> file bhejo caption <code>/setqwen</code> ke saath!",
                parse_mode=ParseMode.HTML,
            )
            return
        cnt = self.qwen.update_cookies(raw)
        try:
            await update.message.delete()
        except Exception:
            pass
        if not cnt:
            await context.bot.send_message(update.effective_chat.id, "❌ No valid Qwen cookies/token parsed.")
            return
        state = self._get_state(update.effective_user.id)
        status = await self._build_status_text(state)
        await context.bot.send_message(
            update.effective_chat.id,
            f"✅ <b>QWEN_COOKIES</b> updated ({cnt} cookies loaded).\n\n{status}",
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

        if data.startswith("power:"):
            target = data.split(":", 1)[1]
            if target == "off" or target == state.active_provider:
                banner = self._set_provider(state, None)
            else:
                banner = self._set_provider(state, target)
            try:
                await query.edit_message_text(
                    f"⚙️ <b>Dual-AI Control Panel</b>\n{banner}",
                    parse_mode=ParseMode.HTML,
                    reply_markup=self._control_keyboard(state),
                )
            except BadRequest:
                pass
            return

        if data.startswith("toggle:"):
            key = data.split(":", 1)[1]
            if key == "ds_think":
                state.ds_thinking = not state.ds_thinking
            elif key == "ds_search":
                state.ds_search = not state.ds_search
            elif key == "qwen_think":
                state.qwen_thinking = not state.qwen_thinking
            elif key == "qwen_search":
                state.qwen_search = not state.qwen_search
            elif key == "qwen_model":
                await self.qwen.discover_models()
                state.qwen_model_idx = (state.qwen_model_idx + 1) % max(1, len(self.qwen.available_models))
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
            _, prov, idx_str = data.split(":", 2)
            idx = int(idx_str)
            if prov == "deepseek" and 0 <= idx < len(state.ds_threads):
                state.ds_active_idx = idx
                await query.edit_message_text(f"✅ Active DeepSeek thread: <b>{html.escape(state.ds_threads[idx].title)}</b>", parse_mode=ParseMode.HTML)
            elif prov == "qwen" and 0 <= idx < len(state.qwen_threads):
                state.qwen_active_idx = idx
                await query.edit_message_text(f"✅ Active Qwen thread: <b>{html.escape(state.qwen_threads[idx].title)}</b>", parse_mode=ParseMode.HTML)
            return

        if data == "action:new":
            if state.active_provider is None:
                await context.bot.send_message(update.effective_chat.id, "⚪ Turn ON DeepSeek or Qwen first.", reply_markup=self._quick_power_keyboard())
            else:
                await self._create_new_chat(update.effective_chat.id, context, state)
        elif data == "action:menu":
            await context.bot.send_message(
                update.effective_chat.id,
                f"⚙️ <b>Dual-AI Control Panel</b>\n{self._power_status_line(state)}",
                parse_mode=ParseMode.HTML,
                reply_markup=self._control_keyboard(state),
            )
        elif data == "action:sessions":
            await self._send_sessions_picker(update.effective_chat.id, context, state)
        elif data == "action:export":
            await self._do_export(update.effective_chat.id, context, state)
        elif data == "action:status":
            txt = await self._build_status_text(state)
            await context.bot.send_message(update.effective_chat.id, txt, parse_mode=ParseMode.HTML)
        elif data == "action:stop":
            if state.generating and state.cancel_event:
                state.cancel_event.set()
        elif data == "action:regen":
            if state.generating:
                await context.bot.send_message(update.effective_chat.id, "⏳ Wait or tap Stop first.")
                return
            if state.active_provider is None:
                await context.bot.send_message(update.effective_chat.id, "⚪ Both AIs are OFF.", reply_markup=self._quick_power_keyboard())
                return
            if state.last_prompt:
                await self._run_generation(update.effective_chat.id, context, state, state.last_prompt, state.last_file_ids)

    # ---- Messages ----

    async def on_message(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self._is_allowed(update):
            return await self._reject_unauthorized(update)
        msg = update.message
        if not msg:
            return

        caption = (msg.caption or "").strip()
        if msg.document and caption.lower().startswith(("/settoken", "/setcookies", "/setqwen", "/setqwentoken")):
            tg_file = await context.bot.get_file(msg.document.file_id)
            raw_text = bytes(await tg_file.download_as_bytearray()).decode("utf-8", errors="ignore")
            try:
                await msg.delete()
            except Exception:
                pass
            cmd = caption.lower().split()[0]
            state = self._get_state(update.effective_user.id)
            if cmd == "/settoken":
                ok = self.ds.update_token(raw_text)
                reply = "✅ DeepSeek USER_TOKEN loaded from file!" if ok else "❌ userToken not found in file."
            elif cmd == "/setcookies":
                cnt = self.ds.update_cookies(raw_text)
                reply = f"✅ {cnt} DeepSeek cookies loaded from file!" if cnt else "❌ No cookies found in file."
            elif cmd == "/setqwentoken":
                ok = self.qwen.update_token(raw_text)
                if ok:
                    st_txt = await self._build_status_text(state)
                    await context.bot.send_message(update.effective_chat.id, f"✅ QWEN_USER_TOKEN loaded from file!\n\n{st_txt}", parse_mode=ParseMode.HTML)
                    return
                reply = "❌ 'token' not found in that JSON file."
            else:
                cnt = self.qwen.update_cookies(raw_text)
                if cnt:
                    st_txt = await self._build_status_text(state)
                    await context.bot.send_message(update.effective_chat.id, f"✅ {cnt} Qwen cookies loaded!\n\n{st_txt}", parse_mode=ParseMode.HTML)
                    return
                reply = "❌ No Qwen cookies found in file."
            await context.bot.send_message(update.effective_chat.id, reply)
            return

        state = self._get_state(update.effective_user.id)

        # CRITICAL: Default OFF guard!
        if state.active_provider is None:
            await msg.reply_text(
                "⚪ <b>Dono AIs abhi OFF hain.</b>\nKisi ek ko ON karo (ek time pe sirf ek hi ON hoga):",
                parse_mode=ParseMode.HTML,
                reply_markup=self._quick_power_keyboard(),
            )
            return

        if state.generating:
            await msg.reply_text("⏳ Previous response generating. Tap <b>Stop</b> or send /stop.", parse_mode=ParseMode.HTML)
            return

        prompt = (msg.text or caption).strip()
        ref_file_ids: List[str] = []

        if msg.document or msg.photo:
            status_msg = await msg.reply_text("📎 Processing attachment...")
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
                if state.active_provider == "deepseek":
                    try:
                        fid = await self.ds.upload_file(filename, file_bytes, mime)
                        ref_file_ids.append(fid)
                        await status_msg.delete()
                    except Exception:
                        if mime.startswith("text/") or filename.endswith((".py", ".js", ".ts", ".json", ".md", ".txt", ".csv", ".html")):
                            decoded = file_bytes.decode("utf-8", errors="replace")[:35000]
                            prompt = f"[File: {filename}]\n```\n{decoded}\n```\n\n{prompt or 'Analyze this file.'}"
                            await status_msg.delete()
                        else:
                            await status_msg.edit_text("❌ DeepSeek file upload failed.")
                            return
                else:
                    if mime.startswith("text/") or filename.endswith((".py", ".js", ".ts", ".json", ".md", ".txt", ".csv", ".html")):
                        decoded = file_bytes.decode("utf-8", errors="replace")[:30000]
                        prompt = f"[File: {filename}]\n```\n{decoded}\n```\n\n{prompt or 'Analyze this file.'}"
                        await status_msg.delete()
                    else:
                        await status_msg.edit_text("ℹ️ Images/PDFs native upload DeepSeek mode mein supported hai. Text/code files dono pe chalengi.")
                        return
            except Exception as exc:
                await status_msg.edit_text(f"❌ Attachment error: {exc}")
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
        provider = state.active_provider
        state.generating = True
        state.cancel_event = asyncio.Event()
        state.last_prompt = prompt
        state.last_file_ids = list(ref_file_ids)

        if provider == "deepseek":
            badges = ["DeepSeek"]
            if state.ds_thinking:
                badges.append("🧠 R1")
            if state.ds_search:
                badges.append("🌐 Search")
            init_text = f"<i>{' • '.join(badges)} — Solving PoW & connecting...</i>"
        else:
            badges = [f"Qwen ({self._current_qwen_model(state)})"]
            if state.qwen_thinking:
                badges.append("🧠 Think")
            if state.qwen_search:
                badges.append("🌐 Search")
            init_text = f"<i>{' • '.join(badges)} — Connecting...</i>"

        placeholder = await context.bot.send_message(
            chat_id,
            init_text,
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
            if not thread.history:
                thread.title = prompt.replace("\n", " ")[:28].strip() or thread.title

            if provider == "deepseek":
                stream = self.ds.stream_chat(
                    prompt=prompt,
                    chat_session_id=thread.session_id,
                    parent_message_id=int(thread.parent_message_id) if thread.parent_message_id is not None else None,
                    thinking_enabled=state.ds_thinking,
                    search_enabled=state.ds_search,
                    ref_file_ids=ref_file_ids,
                    cancel_event=state.cancel_event,
                )
            else:
                stream = self.qwen.stream_chat(
                    prompt=prompt,
                    chat_id=thread.session_id,
                    model=self._current_qwen_model(state),
                    parent_id=str(thread.parent_message_id) if thread.parent_message_id else None,
                    thinking_enabled=state.qwen_thinking,
                    search_enabled=state.qwen_search,
                    cancel_event=state.cancel_event,
                )

            async for delta in stream:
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
                full_content, full_thinking = full_thinking, ""
            if not full_content:
                full_content = f"⚠️ Empty response received from {provider.title()}."

            thread.history.append(("user", prompt))
            thread.history.append(("assistant", full_content))
            await self._deliver_final(placeholder, chat_id, context, state, full_thinking, full_content, search_refs)

        except AIProviderError as exc:
            hint = "/settoken / /setcookies" if provider == "deepseek" else "/setqwen"
            err_html = f"❌ <b>{provider.title()} Error:</b>\n<code>{html.escape(str(exc))}</code>"
            if exc.auth_expired:
                err_html += f"\n\n💡 Check <code>/status</code> or refresh via <code>{hint}</code>."
            try:
                await placeholder.edit_text(err_html, parse_mode=ParseMode.HTML)
            except TelegramError:
                await context.bot.send_message(chat_id, str(exc))
        except Exception as exc:
            logger.exception("Generation error")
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
            parts.append(f"🧠 <b>Thinking...</b>\n<blockquote>{html.escape(thinking[-1200:])}</blockquote>")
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
            t_esc = html.escape(thinking[:1800] + ("..." if len(thinking) > 1800 else ""))
            header_block = f"<blockquote expandable>🧠 <b>Reasoning</b>\n{t_esc}</blockquote>\n\n"

        footer_block = ""
        if search_refs:
            links = [f'• <a href="{html.escape(r["url"])}">{html.escape(r["title"])}</a>' for r in search_refs[:6]]
            footer_block = "\n\n🌐 <b>Sources:</b>\n" + "\n".join(links)

        chunks = split_text_chunks(content, limit=3200)
        kb = self._action_keyboard(generating=False)

        for idx, chunk in enumerate(chunks):
            is_first, is_last = idx == 0, idx == len(chunks) - 1
            rendered = f"{header_block if is_first else ''}{md_to_tg_html(chunk)}{footer_block if is_last else ''}"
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
# Bot Commands & Registration
# ---------------------------------------------------------------------------

BOT_COMMANDS = [
    BotCommand("start", "Launch Dual-AI Bot (Default OFF)"),
    BotCommand("menu", "Power Switch & AI Settings"),
    BotCommand("deepseek", "Turn ON DeepSeek (Qwen OFF)"),
    BotCommand("qwen", "Turn ON Qwen (DeepSeek OFF)"),
    BotCommand("off", "Turn BOTH AIs OFF"),
    BotCommand("new", "Start fresh chat in active AI"),
    BotCommand("think", "Toggle Thinking mode"),
    BotCommand("search", "Toggle Web Search"),
    BotCommand("sessions", "Switch chat threads"),
    BotCommand("stop", "Stop current generation"),
    BotCommand("export", "Export active chat as .md"),
    BotCommand("status", "Check DeepSeek + Qwen Auth & Cron"),
    BotCommand("settoken", "Hot-update DeepSeek USER_TOKEN"),
    BotCommand("setcookies", "Hot-update DeepSeek COOKIES"),
    BotCommand("setqwentoken", "Hot-update QWEN_USER_TOKEN (or upload .json)"),
    BotCommand("setqwen", "Hot-update QWEN_COOKIES (or upload .json)"),
    BotCommand("help", "Show all commands"),
]


def register_handlers(app: Application, controller: DualAIBotController) -> None:
    app.add_handler(CommandHandler("start", controller.cmd_start))
    app.add_handler(CommandHandler("help", controller.cmd_help))
    app.add_handler(CommandHandler("menu", controller.cmd_menu))
    app.add_handler(CommandHandler("settings", controller.cmd_menu))
    app.add_handler(CommandHandler("deepseek", controller.cmd_deepseek))
    app.add_handler(CommandHandler("qwen", controller.cmd_qwen))
    app.add_handler(CommandHandler("off", controller.cmd_off))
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
    app.add_handler(CommandHandler("setqwentoken", controller.cmd_setqwentoken))
    app.add_handler(CommandHandler("setqwen", controller.cmd_setqwen))
    app.add_handler(CallbackQueryHandler(controller.on_callback))
    app.add_handler(MessageHandler((filters.TEXT | filters.PHOTO | filters.Document.ALL) & ~filters.COMMAND, controller.on_message))
