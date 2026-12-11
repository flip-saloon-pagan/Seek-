"""
DeepSeek Web API Stealth Client (Unofficial)
- Uses curl_cffi with Chrome TLS/HTTP2 impersonation to avoid Cloudflare/WAF challenges
- Ultra-flexible credential parsers:
    * USER_TOKEN: raw token, Bearer token, {"value":"..."} JSON, OR full localStorage export JSON
    * COOKIES: header string, Cookie-Editor JSON array, OR {"url":"...","cookies":[...]} wrapper JSON
- Auto-extracts real browser device_id ("deepseek-device-id:chat") when present in localStorage JSON
- Dual-engine DeepSeekHashV1 PoW solver: native WASM (wasmtime) + pure-Python Keccak-f[1600] fallback
- Full SSE streaming parser (Thinking/R1 + Response + Web Search citations + Stop Stream + File Upload)
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import struct
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncGenerator, Dict, List, Optional, Tuple

from curl_cffi.requests import AsyncSession

logger = logging.getLogger("deepseek_client")

DEEPSEEK_ORIGIN = "https://chat.deepseek.com"
DEEPSEEK_API_BASE = f"{DEEPSEEK_ORIGIN}/api/v0"
DEFAULT_WASM_URL = "https://fe-static.deepseek.com/chat/static/sha3_wasm_bg.7b9ca65ddd.wasm"
WASM_CACHE_PATH = Path("/tmp/sha3_wasm_bg.wasm")
IMPERSONATE_PROFILES = ("chrome131", "chrome124", "chrome120", "chrome")

# ---------------------------------------------------------------------------
# Credential Parsers (Supports ALL browser export formats)
# ---------------------------------------------------------------------------


def extract_device_id(raw_token_input: str) -> Optional[str]:
    """Extracts 'deepseek-device-id:chat' if user pasted a full localStorage JSON export."""
    raw = (raw_token_input or "").strip()
    if not raw or "deepseek-device-id" not in raw:
        return None
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            ls = parsed.get("localStorage") if isinstance(parsed.get("localStorage"), dict) else parsed
            did = ls.get("deepseek-device-id:chat") or ls.get("device_id")
            if isinstance(did, str) and len(did) >= 8:
                return did.strip()
    except Exception:
        pass
    m = re.search(r'"deepseek-device-id:chat"\s*:\s*"([^"]+)"', raw)
    return m.group(1).strip() if m else None


def parse_user_token(raw: str) -> str:
    """
    Extracts the real DeepSeek Bearer token from ANY of these formats:
      1. Raw token string:                  "abc123..."
      2. With Bearer prefix:                "Bearer abc123..."
      3. localStorage item JSON:            {"value":"abc123...","__version":"0"}
      4. Full localStorage dump JSON:       {"origin":"...","localStorage":{"userToken":"{\\"value\\":\\"abc123...\\"}"}}
      5. Truncated localStorage dump text:  regex fallback for "userToken"
    """
    raw = (raw or "").strip()
    if not raw:
        return ""
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()

    # Handle JSON objects (including full localStorage exports)
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                # Format 4: Full localStorage dump {"origin": ..., "localStorage": {...}}
                if isinstance(parsed.get("localStorage"), dict):
                    ls = parsed["localStorage"]
                    for key in ("userToken", "user_token", "token", "authToken"):
                        if ls.get(key):
                            return parse_user_token(str(ls[key]))
                    # Full localStorage dump pasted, but userToken key is missing!
                    return ""
                # Format 3: {"value": "...", "__version": "0"} or {"userToken": "..."}
                for key in ("userToken", "user_token", "value", "token"):
                    val = parsed.get(key)
                    if val is not None:
                        if isinstance(val, dict):
                            return parse_user_token(json.dumps(val))
                        return parse_user_token(str(val))
                return ""
        except json.JSONDecodeError:
            # Truncated JSON fallback: try regex extraction of userToken
            m = re.search(r'"userToken"\s*:\s*"((?:\\.|[^"\\])+)"', raw)
            if m:
                try:
                    inner = json.loads(f'"{m.group(1)}"')
                    return parse_user_token(inner)
                except Exception:
                    pass
            m_val = re.search(r'"value"\s*:\s*"([A-Za-z0-9+/=._-]{16,})"', raw)
            if m_val:
                return m_val.group(1).strip()
            return ""

    # Handle quoted JSON string e.g. "\"{\\\"value\\\":\\\"...\\\"}\""
    if (raw.startswith('"') and raw.endswith('"')) or (raw.startswith("'") and raw.endswith("'")):
        try:
            unwrapped = json.loads(raw)
            if isinstance(unwrapped, str) and unwrapped != raw:
                return parse_user_token(unwrapped)
        except Exception:
            raw = raw.strip("\"'")

    # Reject accidental full JSON blobs or whitespace-filled junk
    if raw.startswith("{") or raw.startswith("[") or len(raw) > 2048:
        return ""
    return raw


def parse_cookies(raw: str) -> Dict[str, str]:
    """
    Extracts cookies from ANY of these formats:
      1. Standard Cookie header string:     "ds_session_id=abc; aws-waf-token=xyz"
      2. Cookie-Editor JSON array:          [{"name":"ds_session_id","value":"abc"}, ...]
      3. Wrapped Cookie export object:      {"url":"https://chat.deepseek.com","cookies":[{...}, ...]}
      4. Flat JSON key-value dict:          {"ds_session_id":"abc", "aws-waf-token":"xyz"}
    """
    raw = (raw or "").strip()
    if not raw:
        return {}

    if raw.startswith("[") or raw.startswith("{"):
        try:
            data = json.loads(raw)
            # Format 3: {"url": "...", "cookies": [...]}
            if isinstance(data, dict) and isinstance(data.get("cookies"), list):
                data = data["cookies"]

            if isinstance(data, list):
                out: Dict[str, str] = {}
                # Sort so hostOnly=True (exact chat.deepseek.com) overrides wildcard domain cookies
                sorted_items = sorted(
                    [x for x in data if isinstance(x, dict) and x.get("name")],
                    key=lambda x: (1 if x.get("hostOnly") else 0),
                )
                for item in sorted_items:
                    name = str(item["name"]).strip()
                    val = str(item.get("value", "")).strip()
                    if name:
                        out[name] = val
                return out

            if isinstance(data, dict):
                return {
                    str(k).strip(): str(v).strip()
                    for k, v in data.items()
                    if not isinstance(v, (dict, list)) and str(k).lower() not in ("url", "origin", "exportedat")
                }
        except Exception:
            pass

    out = {}
    for part in raw.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if k:
            out[k] = v.strip()
    return out


# ---------------------------------------------------------------------------
# Pure-Python DeepSeekHashV1 Fallback (Keccak-f[1600] skipping round 0)
# ---------------------------------------------------------------------------

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]

_MASK64 = 0xFFFFFFFFFFFFFFFF


def _rol64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak_f1600_ds(state: List[int]) -> None:
    """DeepSeekHashV1 permutation: Keccak-f[1600] executing rounds 1..23 (skipping round 0)."""
    for rnd in range(1, 24):
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            state[i] ^= d[i % 5]

        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(state[x + 5 * y], _ROT[x][y])

        for x in range(5):
            for y in range(5):
                idx = x + 5 * y
                state[idx] = b[idx] ^ ((~b[((x + 1) % 5) + 5 * y] & _MASK64) & b[((x + 2) % 5) + 5 * y])

        state[0] ^= _RC[rnd]


def deepseek_hash_v1(data: bytes) -> bytes:
    """Pure-Python DeepSeekHashV1 (SHA3-256 with Keccak-f rounds 1..23)."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x06)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off : off + rate]
        for i in range(rate // 8):
            lane = struct.unpack_from("<Q", block, i * 8)[0]
            state[i] ^= lane
        _keccak_f1600_ds(state)

    out = bytearray()
    for i in range(4):
        out.extend(struct.pack("<Q", state[i]))
    return bytes(out)


def _solve_pow_python(challenge_hex: str, prefix: str, difficulty: int) -> int:
    target = bytes.fromhex(challenge_hex)
    prefix_bytes = prefix.encode("utf-8")
    for nonce in range(int(difficulty)):
        if deepseek_hash_v1(prefix_bytes + str(nonce).encode("ascii")) == target:
            return nonce
    raise RuntimeError("Pure-Python PoW solver exhausted difficulty without finding answer.")


# ---------------------------------------------------------------------------
# WASM PoW Solver (Primary - Ultra Fast ~30-100ms)
# ---------------------------------------------------------------------------


class DeepSeekPoWSolver:
    """Solves DeepSeekHashV1 using official sha3_wasm_bg.wasm via wasmtime, with pure-Python fallback."""

    def __init__(self) -> None:
        self._wasm_bytes: Optional[bytes] = None
        self._lock = asyncio.Lock()

    async def ensure_wasm(self, session: AsyncSession) -> Optional[bytes]:
        if self._wasm_bytes:
            return self._wasm_bytes
        async with self._lock:
            if self._wasm_bytes:
                return self._wasm_bytes
            if WASM_CACHE_PATH.exists() and WASM_CACHE_PATH.stat().st_size > 10_000:
                self._wasm_bytes = WASM_CACHE_PATH.read_bytes()
                return self._wasm_bytes

            urls_to_try = [os.getenv("DEEPSEEK_WASM_URL", "").strip() or DEFAULT_WASM_URL]
            for url in urls_to_try:
                try:
                    resp = await session.get(url, timeout=20)
                    if resp.status_code == 200 and resp.content[:4] == b"\x00asm":
                        self._wasm_bytes = resp.content
                        WASM_CACHE_PATH.write_bytes(self._wasm_bytes)
                        logger.info("Loaded DeepSeek PoW WASM (%d bytes) from %s", len(self._wasm_bytes), url)
                        return self._wasm_bytes
                except Exception as exc:
                    logger.warning("Failed fetching WASM from %s: %s", url, exc)

            try:
                home = await session.get(DEEPSEEK_ORIGIN, timeout=15)
                match = re.search(r"https://fe-static\.deepseek\.com/[^\s\"']+sha3_wasm_bg[^\"']+\.wasm", home.text)
                if match:
                    discovered = match.group(0)
                    resp = await session.get(discovered, timeout=20)
                    if resp.status_code == 200 and resp.content[:4] == b"\x00asm":
                        self._wasm_bytes = resp.content
                        WASM_CACHE_PATH.write_bytes(self._wasm_bytes)
                        logger.info("Auto-discovered DeepSeek PoW WASM from %s", discovered)
                        return self._wasm_bytes
            except Exception as exc:
                logger.warning("WASM auto-discovery failed: %s", exc)
            return None

    def _solve_wasm_sync(self, wasm_bytes: bytes, challenge: str, prefix: str, difficulty: float) -> int:
        from wasmtime import Linker, Module, Store

        store = Store()
        linker = Linker(store.engine)
        module = Module(store.engine, wasm_bytes)
        instance = linker.instantiate(store, module)
        exports = instance.exports(store)

        memory = exports["memory"]
        add_to_stack = exports["__wbindgen_add_to_stack_pointer"]
        alloc = exports["__wbindgen_export_0"]
        wasm_solve = exports["wasm_solve"]

        ch_bytes = challenge.encode("utf-8")
        pre_bytes = prefix.encode("utf-8")

        ch_ptr = alloc(store, len(ch_bytes), 1)
        memory.write(store, ch_bytes, ch_ptr)

        pre_ptr = alloc(store, len(pre_bytes), 1)
        memory.write(store, pre_bytes, pre_ptr)

        retptr = add_to_stack(store, -16)
        try:
            wasm_solve(store, retptr, ch_ptr, len(ch_bytes), pre_ptr, len(pre_bytes), float(difficulty))
            raw = bytes(memory.read(store, retptr, retptr + 16))
            status = struct.unpack_from("<i", raw, 0)[0]
            value = struct.unpack_from("<d", raw, 8)[0]
            if status == 0:
                raise RuntimeError("WASM wasm_solve returned status=0 (no solution)")
            return int(value)
        finally:
            add_to_stack(store, 16)

    async def solve(self, session: AsyncSession, challenge_data: Dict[str, Any]) -> Tuple[int, str]:
        algorithm = challenge_data.get("algorithm", "")
        if algorithm != "DeepSeekHashV1":
            raise RuntimeError(f"Unsupported PoW algorithm: {algorithm}")

        challenge = str(challenge_data["challenge"])
        salt = str(challenge_data["salt"])
        expire_at = challenge_data["expire_at"]
        difficulty = int(challenge_data.get("difficulty", 144000))
        prefix = f"{salt}_{expire_at}_"

        wasm_bytes = await self.ensure_wasm(session)
        if wasm_bytes:
            try:
                ans = await asyncio.to_thread(self._solve_wasm_sync, wasm_bytes, challenge, prefix, float(difficulty))
                return ans, "wasm"
            except Exception as exc:
                logger.warning("WASM solver error (%s), falling back to pure-Python solver", exc)

        ans = await asyncio.to_thread(_solve_pow_python, challenge, prefix, difficulty)
        return ans, "python"


# ---------------------------------------------------------------------------
# SSE Event Types
# ---------------------------------------------------------------------------


@dataclass
class StreamDelta:
    kind: str  # "thinking" | "content" | "search" | "meta" | "done" | "error"
    text: str = ""
    message_id: Optional[int] = None
    search_results: List[Dict[str, str]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# DeepSeek Stealth Web Client
# ---------------------------------------------------------------------------


class DeepSeekError(Exception):
    def __init__(self, message: str, code: Optional[int] = None, auth_expired: bool = False):
        super().__init__(message)
        self.code = code
        self.auth_expired = auth_expired


class DeepSeekClient:
    """Async stealth client for chat.deepseek.com/api/v0."""

    def __init__(self, user_token: str, cookies_raw: str) -> None:
        self.user_token: str = parse_user_token(user_token)
        self.cookies: Dict[str, str] = parse_cookies(cookies_raw)
        self.device_id: str = extract_device_id(user_token) or str(uuid.uuid4())
        self.pow_solver = DeepSeekPoWSolver()
        self._session: Optional[AsyncSession] = None
        self._impersonate: str = IMPERSONATE_PROFILES[0]
        self._req_count: int = 0
        self._last_pow_ms: int = 0
        self._last_pow_engine: str = "uninitialized"

    def credential_diagnostics(self) -> Dict[str, Any]:
        tok = self.user_token
        return {
            "token_ok": bool(tok),
            "token_len": len(tok),
            "token_preview": f"{tok[:6]}...{tok[-4:]}" if len(tok) > 12 else ("(missing)" if not tok else "***"),
            "cookies_count": len(self.cookies),
            "has_ds_session": "ds_session_id" in self.cookies,
            "has_waf_token": "aws-waf-token" in self.cookies or "cf_clearance" in self.cookies,
            "device_id": self.device_id[:13] + "...",
        }

    async def _get_session(self) -> AsyncSession:
        if self._session is not None:
            return self._session
        for profile in IMPERSONATE_PROFILES:
            try:
                self._session = AsyncSession(impersonate=profile, timeout=120)
                self._impersonate = profile
                logger.info("Initialized curl_cffi AsyncSession with impersonate=%s", profile)
                return self._session
            except Exception:
                continue
        self._session = AsyncSession(timeout=120)
        self._impersonate = "default"
        return self._session

    async def close(self) -> None:
        if self._session is not None:
            try:
                await self._session.close()
            except Exception:
                pass
            self._session = None

    def update_token(self, new_token: str) -> bool:
        did = extract_device_id(new_token)
        if did:
            self.device_id = did
        parsed = parse_user_token(new_token)
        if parsed:
            self.user_token = parsed
            return True
        return False

    def update_cookies(self, new_cookies: str) -> int:
        parsed = parse_cookies(new_cookies)
        if parsed:
            self.cookies = parsed
        return len(parsed)

    def _cookie_header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items() if k and v is not None)

    def _absorb_set_cookies(self, resp: Any) -> None:
        try:
            for k, v in resp.cookies.items():
                if k and v:
                    self.cookies[k] = v
        except Exception:
            pass

    def _base_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = {
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Origin": DEEPSEEK_ORIGIN,
            "Referer": f"{DEEPSEEK_ORIGIN}/",
            "X-App-Version": "20241129.1",
            "X-Client-Locale": "en_US",
            "X-Client-Platform": "web",
            "X-Client-Version": "1.0.0-always",
            "X-Client-Bundle-Id": "com.deepseek.chat",
            "X-Device-Id": self.device_id,
        }
        if self.user_token:
            headers["Authorization"] = f"Bearer {self.user_token}"
        cookie_str = self._cookie_header()
        if cookie_str:
            headers["Cookie"] = cookie_str
        if extra:
            headers.update(extra)
        return headers

    def _check_http_errors(self, status_code: int, text: str) -> None:
        if status_code in (401, 403):
            if "cloudflare" in text.lower() or "just a moment" in text.lower() or "waf" in text.lower():
                raise DeepSeekError(
                    "Cloudflare/WAF challenge triggered. Refresh COOKIES (include aws-waf-token / cf_clearance).",
                    code=status_code,
                    auth_expired=True,
                )
            raise DeepSeekError(
                "DeepSeek Auth expired (401/403). Update USER_TOKEN / COOKIES via /settoken or Render ENV.",
                code=status_code,
                auth_expired=True,
            )
        if status_code == 202:
            raise DeepSeekError(
                "AWS WAF 202 challenge detected. Refresh COOKIES from a logged-in browser session.",
                code=202,
                auth_expired=True,
            )
        if status_code == 429:
            raise DeepSeekError("DeepSeek rate limit (429). Wait a few seconds and retry.", code=429)
        if status_code >= 500:
            raise DeepSeekError(f"DeepSeek server busy (HTTP {status_code}). Try again shortly.", code=status_code)

    async def _post_json(
        self,
        path: str,
        payload: Dict[str, Any],
        extra_headers: Optional[Dict[str, str]] = None,
        retries: int = 2,
    ) -> Dict[str, Any]:
        if not self.user_token:
            raise DeepSeekError(
                "USER_TOKEN missing or could not be extracted! "
                "Paste ONLY the userToken value (from localStorage.getItem('userToken')) into USER_TOKEN.",
                code=40003,
                auth_expired=True,
            )
        session = await self._get_session()
        url = f"{DEEPSEEK_API_BASE}{path}"
        headers = self._base_headers({"Content-Type": "application/json", **(extra_headers or {})})

        last_err: Optional[Exception] = None
        for attempt in range(retries + 1):
            try:
                resp = await session.post(url, headers=headers, json=payload, timeout=45)
                self._absorb_set_cookies(resp)
                self._check_http_errors(resp.status_code, resp.text)
                data = resp.json()
                code = data.get("code")
                if code not in (0, None):
                    msg = data.get("msg") or f"API error code {code}"
                    is_auth = code in (40001, 40002, 40003, 10001) or "token" in msg.lower() or "login" in msg.lower()
                    raise DeepSeekError(f"DeepSeek API error ({code}): {msg}", code=code, auth_expired=is_auth)
                inner_data = data.get("data") or {}
                biz_code = inner_data.get("biz_code") if isinstance(inner_data, dict) else None
                if biz_code not in (0, None):
                    biz_msg = inner_data.get("biz_msg") or f"biz_code {biz_code}"
                    is_auth = biz_code in (40001, 40002, 40003, 10001) or "token" in biz_msg.lower() or "login" in biz_msg.lower()
                    raise DeepSeekError(f"DeepSeek API error ({biz_code}): {biz_msg}", code=biz_code, auth_expired=is_auth)
                return data
            except DeepSeekError as exc:
                if exc.auth_expired or attempt >= retries:
                    raise
                last_err = exc
            except Exception as exc:
                if attempt >= retries:
                    raise DeepSeekError(f"Network error calling {path}: {exc}") from exc
                last_err = exc
            await asyncio.sleep(1.2 * (attempt + 1))
        raise DeepSeekError(f"Failed calling {path}: {last_err}")

    async def warmup(self) -> None:
        session = await self._get_session()
        await self.pow_solver.ensure_wasm(session)

    async def verify_auth(self) -> Dict[str, Any]:
        """Verify USER_TOKEN + COOKIES via /api/v0/users/current."""
        if not self.user_token:
            raise DeepSeekError(
                "USER_TOKEN is empty or 'userToken' key was missing from the pasted localStorage JSON. "
                "Copy ONLY JSON.parse(localStorage.getItem('userToken')).value!",
                code=40003,
                auth_expired=True,
            )
        session = await self._get_session()
        resp = await session.get(
            f"{DEEPSEEK_API_BASE}/users/current",
            headers=self._base_headers(),
            timeout=20,
        )
        self._absorb_set_cookies(resp)
        self._check_http_errors(resp.status_code, resp.text)
        data = resp.json()
        biz = (data.get("data") or {}).get("biz_data") or data.get("data") or {}
        if data.get("code") not in (0, None):
            raise DeepSeekError(data.get("msg", "Auth check failed"), code=data.get("code"), auth_expired=True)
        return {
            "ok": True,
            "email": biz.get("email") or biz.get("mobile_number") or "Verified Account",
            "id_prefix": str(biz.get("id", ""))[:8],
            "impersonate": self._impersonate,
            "pow_engine": self._last_pow_engine,
            "last_pow_ms": self._last_pow_ms,
            "requests_served": self._req_count,
            "diag": self.credential_diagnostics(),
        }

    async def create_session(self) -> str:
        """Creates a new DeepSeek web chat session and returns chat_session_id."""
        data = await self._post_json("/chat_session/create", {"character_id": None})
        biz = (data.get("data") or {}).get("biz_data") or data.get("data") or {}
        chat_sess = biz.get("chat_session") if isinstance(biz.get("chat_session"), dict) else {}
        session_id = (
            chat_sess.get("id")
            or chat_sess.get("chat_session_id")
            or biz.get("id")
            or biz.get("chat_session_id")
        )
        if not session_id:
            raise DeepSeekError(f"Could not extract chat_session_id from response: {data}")
        return str(session_id)

    async def delete_session(self, chat_session_id: str) -> None:
        try:
            await self._post_json("/chat_session/delete", {"chat_session_id": chat_session_id}, retries=0)
        except Exception as exc:
            logger.debug("Ignoring delete_session error: %s", exc)

    async def stop_stream(self, chat_session_id: str, message_id: Optional[int] = None) -> None:
        try:
            payload: Dict[str, Any] = {"chat_session_id": chat_session_id}
            if message_id is not None:
                payload["message_id"] = message_id
            await self._post_json("/chat/stop_stream", payload, retries=0)
        except Exception as exc:
            logger.debug("Ignoring stop_stream error: %s", exc)

    async def _build_pow_header(self, target_path: str) -> str:
        data = await self._post_json("/chat/create_pow_challenge", {"target_path": target_path})
        biz = (data.get("data") or {}).get("biz_data") or data.get("data") or {}
        challenge_obj = biz.get("challenge") or biz
        if not isinstance(challenge_obj, dict) or "challenge" not in challenge_obj:
            raise DeepSeekError(f"Unexpected PoW challenge payload: {data}")

        session = await self._get_session()
        t0 = time.perf_counter()
        answer, engine = await self.pow_solver.solve(session, challenge_obj)
        self._last_pow_ms = int((time.perf_counter() - t0) * 1000)
        self._last_pow_engine = engine
        logger.info("Solved DeepSeek PoW (%s) in %dms -> answer=%d", engine, self._last_pow_ms, answer)

        pow_resp = {
            "algorithm": challenge_obj["algorithm"],
            "challenge": challenge_obj["challenge"],
            "salt": challenge_obj["salt"],
            "answer": int(answer),
            "signature": challenge_obj["signature"],
            "target_path": challenge_obj.get("target_path", target_path),
        }
        return base64.b64encode(json.dumps(pow_resp, separators=(",", ":")).encode("utf-8")).decode("ascii")

    async def upload_file(self, filename: str, file_bytes: bytes, mime_type: str = "application/octet-stream") -> str:
        """Uploads a file/image to DeepSeek and polls until parsed; returns file_id."""
        target_path = "/api/v0/file/upload_file"
        pow_header = await self._build_pow_header(target_path)
        session = await self._get_session()

        headers = self._base_headers(
            {
                "x-ds-pow-response": pow_header,
                "x-file-size": str(len(file_bytes)),
            }
        )
        from curl_cffi import CurlMime

        mp = CurlMime()
        mp.addpart(name="file", filename=filename, content_type=mime_type, data=file_bytes)
        try:
            resp = await session.post(f"{DEEPSEEK_API_BASE}/file/upload_file", headers=headers, multipart=mp, timeout=60)
        finally:
            mp.close()

        self._absorb_set_cookies(resp)
        self._check_http_errors(resp.status_code, resp.text)
        data = resp.json()
        biz = (data.get("data") or {}).get("biz_data") or data.get("data") or {}
        file_obj = biz.get("file") if isinstance(biz.get("file"), dict) else {}
        file_id = file_obj.get("id") or biz.get("id")
        if not file_id:
            raise DeepSeekError(f"File upload failed: {data.get('msg', data)}")

        for _ in range(15):
            status_resp = await session.get(
                f"{DEEPSEEK_API_BASE}/file/fetch_files",
                params={"file_ids": str(file_id)},
                headers=self._base_headers(),
                timeout=20,
            )
            if status_resp.status_code == 200:
                sdata = status_resp.json()
                files_list = ((sdata.get("data") or {}).get("biz_data") or {}).get("files") or []
                if files_list:
                    st = str(files_list[0].get("status", "")).upper()
                    if st in ("SUCCESS", "PARSED", "DONE"):
                        return str(file_id)
                    if st in ("FAILED", "ERROR"):
                        raise DeepSeekError(f"DeepSeek could not parse file '{filename}' (status={st}).")
            await asyncio.sleep(1.5)
        return str(file_id)

    async def stream_chat(
        self,
        prompt: str,
        chat_session_id: str,
        parent_message_id: Optional[int] = None,
        thinking_enabled: bool = True,
        search_enabled: bool = False,
        ref_file_ids: Optional[List[str]] = None,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> AsyncGenerator[StreamDelta, None]:
        """Streams DeepSeek completion tokens via SSE with full THINK/RESPONSE/SEARCH parsing."""
        if not self.user_token:
            raise DeepSeekError(
                "USER_TOKEN is empty or 'userToken' was not found in the JSON you pasted. "
                "Set USER_TOKEN to the exact value of localStorage.getItem('userToken').",
                code=40003,
                auth_expired=True,
            )

        target_path = "/api/v0/chat/completion"
        pow_header = await self._build_pow_header(target_path)
        self._req_count += 1

        payload: Dict[str, Any] = {
            "chat_session_id": chat_session_id,
            "parent_message_id": parent_message_id,
            "model_type": "default",
            "prompt": prompt,
            "ref_file_ids": ref_file_ids or [],
            "thinking_enabled": bool(thinking_enabled),
            "search_enabled": bool(search_enabled),
            "preempt": False,
        }

        headers = self._base_headers(
            {
                "Content-Type": "application/json",
                "Accept": "text/event-stream",
                "x-ds-pow-response": pow_header,
            }
        )

        session = await self._get_session()
        resp = await session.post(
            f"{DEEPSEEK_API_BASE}/chat/completion",
            headers=headers,
            json=payload,
            stream=True,
            timeout=180,
        )
        try:
            self._absorb_set_cookies(resp)
            if resp.status_code != 200:
                body_bytes = await resp.acontent()
                self._check_http_errors(resp.status_code, body_bytes.decode("utf-8", errors="ignore"))
                raise DeepSeekError(f"Completion HTTP {resp.status_code}: {body_bytes[:300]!r}", code=resp.status_code)

            active_fragment_type = "RESPONSE"
            current_msg_id: Optional[int] = None
            buffer = ""

            async for chunk in resp.aiter_content():
                if cancel_event and cancel_event.is_set():
                    await self.stop_stream(chat_session_id, current_msg_id)
                    yield StreamDelta(kind="done", message_id=current_msg_id)
                    return

                if not chunk:
                    continue
                buffer += chunk.decode("utf-8", errors="replace")
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line = line.strip()
                    if not line or line.startswith(":"):
                        continue
                    if line.startswith("event:"):
                        ev = line[6:].strip()
                        if ev == "close":
                            yield StreamDelta(kind="done", message_id=current_msg_id)
                            return
                        continue
                    if not line.startswith("data:"):
                        continue

                    raw_data = line[5:].strip()
                    if not raw_data or raw_data == "[DONE]":
                        continue
                    try:
                        evt = json.loads(raw_data)
                    except json.JSONDecodeError:
                        continue

                    if "response_message_id" in evt:
                        current_msg_id = evt["response_message_id"]
                        yield StreamDelta(kind="meta", message_id=current_msg_id)

                    ops = self._extract_ops(evt)
                    for path_str, op_str, val in ops:
                        if path_str == "response" and isinstance(val, dict):
                            if val.get("message_id") is not None:
                                current_msg_id = int(val["message_id"])
                                yield StreamDelta(kind="meta", message_id=current_msg_id)
                            for frag in val.get("fragments") or []:
                                ftype = str(frag.get("type", "")).upper()
                                if ftype:
                                    active_fragment_type = ftype
                                content = frag.get("content") or ""
                                if content:
                                    kind = "thinking" if ftype == "THINK" else "content"
                                    yield StreamDelta(kind=kind, text=str(content))
                                if frag.get("results"):
                                    yield StreamDelta(kind="search", search_results=self._clean_search(frag["results"]))

                        elif path_str == "response/fragments" and isinstance(val, list):
                            for frag in val:
                                if not isinstance(frag, dict):
                                    continue
                                ftype = str(frag.get("type", "")).upper()
                                if ftype:
                                    active_fragment_type = ftype
                                content = frag.get("content") or ""
                                if content:
                                    kind = "thinking" if ftype == "THINK" else "content"
                                    yield StreamDelta(kind=kind, text=str(content))
                                if frag.get("results"):
                                    yield StreamDelta(kind="search", search_results=self._clean_search(frag["results"]))

                        elif path_str.endswith("/content") and isinstance(val, str):
                            if "thinking_content" in path_str or active_fragment_type == "THINK":
                                yield StreamDelta(kind="thinking", text=val)
                            else:
                                yield StreamDelta(kind="content", text=val)

                        elif path_str == "response/thinking_content" and isinstance(val, str):
                            yield StreamDelta(kind="thinking", text=val)

                        elif path_str == "response/content" and isinstance(val, str):
                            yield StreamDelta(kind="content", text=val)

                        elif path_str.endswith("/results") and isinstance(val, list):
                            yield StreamDelta(kind="search", search_results=self._clean_search(val))

                        elif path_str == "response/status" and str(val).upper() == "FINISHED":
                            yield StreamDelta(kind="done", message_id=current_msg_id)
                            return

                        elif path_str == "" and isinstance(val, str):
                            kind = "thinking" if active_fragment_type == "THINK" else "content"
                            yield StreamDelta(kind=kind, text=val)

                    if "choices" in evt and isinstance(evt["choices"], list):
                        for ch in evt["choices"]:
                            delta = ch.get("delta") or {}
                            if delta.get("reasoning_content"):
                                yield StreamDelta(kind="thinking", text=str(delta["reasoning_content"]))
                            if delta.get("content"):
                                yield StreamDelta(kind="content", text=str(delta["content"]))

            yield StreamDelta(kind="done", message_id=current_msg_id)
        finally:
            await resp.aclose()

    @staticmethod
    def _extract_ops(evt: Dict[str, Any]) -> List[Tuple[str, str, Any]]:
        if not isinstance(evt, dict):
            return []
        v = evt.get("v")
        p = evt.get("p")
        o = evt.get("o", "")
        if o == "BATCH" and isinstance(v, list):
            out: List[Tuple[str, str, Any]] = []
            for item in v:
                if isinstance(item, dict):
                    out.append((str(item.get("p", "")), str(item.get("o", "")), item.get("v")))
            return out
        if p is not None or "v" in evt:
            if isinstance(v, dict) and "response" in v and p is None:
                return [("response", "SET", v["response"])]
            return [(str(p or ""), str(o or ""), v)]
        return []

    @staticmethod
    def _clean_search(results: List[Any]) -> List[Dict[str, str]]:
        cleaned: List[Dict[str, str]] = []
        for item in results:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "").strip()
            title = str(item.get("title") or item.get("site_name") or url).strip()
            if url:
                cleaned.append({"title": title[:80], "url": url})
        return cleaned
