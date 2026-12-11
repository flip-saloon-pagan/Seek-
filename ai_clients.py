"""
Unified Stealth AI Clients: DeepSeek Web API + Qwen Chat Web API (chat.qwen.ai)
- Zero idle/startup calls (clients initialize lazily only when turned ON by user)
- Supports J2TEAM Cookies JSON ({"url": "...", "cookies": [...]}), Cookie-Editor JSON array,
  raw Cookie header strings, localStorage JSON dumps, and raw session/JWT tokens
- DeepSeek: curl_cffi Chrome TLS + WASM/Python DeepSeekHashV1 PoW + R1 DeepThink + Search + File Upload
- Qwen Chat: curl_cffi Chrome TLS + auto JWT token extraction from QWEN_COOKIES + auto model discovery
  + v2 chat sessions + Thinking phase + Web Search citations + multi-turn parent_id chaining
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

logger = logging.getLogger("ai_clients")

IMPERSONATE_PROFILES = ("chrome131", "chrome124", "chrome120", "chrome")

# DeepSeek constants
DEEPSEEK_ORIGIN = "https://chat.deepseek.com"
DEEPSEEK_API_BASE = f"{DEEPSEEK_ORIGIN}/api/v0"
DEFAULT_WASM_URL = "https://fe-static.deepseek.com/chat/static/sha3_wasm_bg.7b9ca65ddd.wasm"
WASM_CACHE_PATH = Path("/tmp/sha3_wasm_bg.wasm")

# Qwen Chat constants
QWEN_ORIGIN = "https://chat.qwen.ai"
QWEN_API_BASE = f"{QWEN_ORIGIN}/api"
QWEN_DEFAULT_MODELS = ("qwen3.5-plus", "qwen3.5-flash", "qwen3-max", "qwen-max-latest")

# ---------------------------------------------------------------------------
# Shared Errors & Stream Delta
# ---------------------------------------------------------------------------


class AIProviderError(Exception):
    def __init__(self, message: str, code: Optional[int] = None, auth_expired: bool = False):
        super().__init__(message)
        self.code = code
        self.auth_expired = auth_expired


@dataclass
class StreamDelta:
    kind: str  # "thinking" | "content" | "search" | "meta" | "done"
    text: str = ""
    message_id: Optional[Any] = None
    extra_meta: Dict[str, Any] = field(default_factory=dict)
    search_results: List[Dict[str, str]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Universal Credential Parsers (J2TEAM, Cookie-Editor, localStorage, Raw)
# ---------------------------------------------------------------------------


def extract_device_id(raw_token_input: str) -> Optional[str]:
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
    raw = (raw or "").strip()
    if not raw:
        return ""
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()

    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                if isinstance(parsed.get("localStorage"), dict):
                    ls = parsed["localStorage"]
                    for key in ("userToken", "user_token", "token", "authToken"):
                        if ls.get(key):
                            return parse_user_token(str(ls[key]))
                    return ""
                for key in ("userToken", "user_token", "value", "token"):
                    val = parsed.get(key)
                    if val is not None:
                        if isinstance(val, dict):
                            return parse_user_token(json.dumps(val))
                        return parse_user_token(str(val))
                return ""
        except json.JSONDecodeError:
            m = re.search(r'"userToken"\s*:\s*"((?:\\.|[^"\\])+)"', raw)
            if m:
                try:
                    return parse_user_token(json.loads(f'"{m.group(1)}"'))
                except Exception:
                    pass
            m_val = re.search(r'"value"\s*:\s*"([A-Za-z0-9+/=._-]{16,})"', raw)
            if m_val:
                return m_val.group(1).strip()
            return ""

    if (raw.startswith('"') and raw.endswith('"')) or (raw.startswith("'") and raw.endswith("'")):
        try:
            unwrapped = json.loads(raw)
            if isinstance(unwrapped, str) and unwrapped != raw:
                return parse_user_token(unwrapped)
        except Exception:
            raw = raw.strip("\"'")

    if raw.startswith("{") or raw.startswith("[") or len(raw) > 2048:
        return ""
    return raw


def parse_cookies(raw: str, raw_token_cookie_name: Optional[str] = None) -> Dict[str, str]:
    """
    Supports:
      - J2TEAM Cookies JSON: {"url": "...", "cookies": [{...}, ...]}
      - Cookie-Editor JSON array: [{...}, ...]
      - Flat JSON object: {"name": "value", ...}
      - Cookie header string: "k1=v1; k2=v2"
      - Raw single token string (mapped to raw_token_cookie_name)
    """
    raw = (raw or "").strip()
    if not raw:
        return {}

    if raw.startswith("[") or raw.startswith("{"):
        try:
            data = json.loads(raw)
            if isinstance(data, dict) and isinstance(data.get("cookies"), list):
                data = data["cookies"]

            if isinstance(data, list):
                out: Dict[str, str] = {}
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

    if "=" not in raw and ";" not in raw and raw_token_cookie_name and len(raw) > 20:
        return {raw_token_cookie_name: raw}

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
# DeepSeekHashV1 PoW Solver (WASM primary + Pure-Python Keccak fallback)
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
    for rnd in range(1, 24):
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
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
            state[i] ^= struct.unpack_from("<Q", block, i * 8)[0]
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
    raise RuntimeError("Pure-Python PoW solver exhausted difficulty.")


class DeepSeekPoWSolver:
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

            url = os.getenv("DEEPSEEK_WASM_URL", "").strip() or DEFAULT_WASM_URL
            try:
                resp = await session.get(url, timeout=20)
                if resp.status_code == 200 and resp.content[:4] == b"\x00asm":
                    self._wasm_bytes = resp.content
                    WASM_CACHE_PATH.write_bytes(self._wasm_bytes)
                    return self._wasm_bytes
            except Exception as exc:
                logger.warning("WASM fetch failed: %s", exc)

            try:
                home = await session.get(DEEPSEEK_ORIGIN, timeout=15)
                match = re.search(r"https://fe-static\.deepseek\.com/[^\s\"']+sha3_wasm_bg[^\"']+\.wasm", home.text)
                if match:
                    resp = await session.get(match.group(0), timeout=20)
                    if resp.status_code == 200 and resp.content[:4] == b"\x00asm":
                        self._wasm_bytes = resp.content
                        WASM_CACHE_PATH.write_bytes(self._wasm_bytes)
                        return self._wasm_bytes
            except Exception:
                pass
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
                raise RuntimeError("WASM solver returned status=0")
            return int(value)
        finally:
            add_to_stack(store, 16)

    async def solve(self, session: AsyncSession, challenge_data: Dict[str, Any]) -> Tuple[int, str]:
        if challenge_data.get("algorithm") != "DeepSeekHashV1":
            raise RuntimeError(f"Unsupported PoW algorithm: {challenge_data.get('algorithm')}")
        challenge = str(challenge_data["challenge"])
        prefix = f"{challenge_data['salt']}_{challenge_data['expire_at']}_"
        difficulty = int(challenge_data.get("difficulty", 144000))

        wasm_bytes = await self.ensure_wasm(session)
        if wasm_bytes:
            try:
                ans = await asyncio.to_thread(self._solve_wasm_sync, wasm_bytes, challenge, prefix, float(difficulty))
                return ans, "wasm"
            except Exception as exc:
                logger.warning("WASM solver fallback to python: %s", exc)
        ans = await asyncio.to_thread(_solve_pow_python, challenge, prefix, difficulty)
        return ans, "python"


# ---------------------------------------------------------------------------
# 1. DeepSeek Stealth Web Client
# ---------------------------------------------------------------------------


class DeepSeekClient:
    def __init__(self, user_token: str, cookies_raw: str) -> None:
        self.user_token: str = parse_user_token(user_token)
        self.cookies: Dict[str, str] = parse_cookies(cookies_raw)
        self.device_id: str = extract_device_id(user_token) or str(uuid.uuid4())
        self.pow_solver = DeepSeekPoWSolver()
        self._session: Optional[AsyncSession] = None
        self._impersonate: str = IMPERSONATE_PROFILES[0]
        self._req_count: int = 0
        self._last_pow_ms: int = 0
        self._last_pow_engine: str = "idle"

    def diagnostics(self) -> Dict[str, Any]:
        tok = self.user_token
        return {
            "configured": bool(tok),
            "token_preview": f"{tok[:6]}...{tok[-4:]}" if len(tok) > 12 else ("(missing)" if not tok else "***"),
            "token_len": len(tok),
            "cookies_count": len(self.cookies),
            "has_ds_session": "ds_session_id" in self.cookies,
            "has_waf": "aws-waf-token" in self.cookies or "cf_clearance" in self.cookies,
            "device_id": self.device_id[:13] + "...",
            "pow_engine": self._last_pow_engine,
            "last_pow_ms": self._last_pow_ms,
            "requests": self._req_count,
        }

    async def _get_session(self) -> AsyncSession:
        if self._session is not None:
            return self._session
        for profile in IMPERSONATE_PROFILES:
            try:
                self._session = AsyncSession(impersonate=profile, timeout=120)
                self._impersonate = profile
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

    def update_token(self, raw: str) -> bool:
        did = extract_device_id(raw)
        if did:
            self.device_id = did
        parsed = parse_user_token(raw)
        if parsed:
            self.user_token = parsed
            return True
        return False

    def update_cookies(self, raw: str) -> int:
        parsed = parse_cookies(raw)
        if parsed:
            self.cookies = parsed
        return len(parsed)

    def _absorb_cookies(self, resp: Any) -> None:
        try:
            for k, v in resp.cookies.items():
                if k and v:
                    self.cookies[k] = v
        except Exception:
            pass

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        h = {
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
            h["Authorization"] = f"Bearer {self.user_token}"
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items() if k and v is not None)
        if extra:
            h.update(extra)
        return h

    def _check_http(self, code: int, text: str) -> None:
        if code in (401, 403):
            if "cloudflare" in text.lower() or "waf" in text.lower():
                raise AIProviderError("DeepSeek WAF/Cloudflare challenge. Refresh COOKIES.", code=code, auth_expired=True)
            raise AIProviderError("DeepSeek Auth expired (401/403). Refresh via /settoken or /setcookies.", code=code, auth_expired=True)
        if code == 202:
            raise AIProviderError("DeepSeek AWS WAF 202 challenge. Refresh COOKIES.", code=202, auth_expired=True)
        if code == 429:
            raise AIProviderError("DeepSeek rate limit (429). Wait a moment and retry.", code=429)
        if code >= 500:
            raise AIProviderError(f"DeepSeek server busy (HTTP {code}).", code=code)

    async def _post_json(self, path: str, payload: Dict[str, Any], extra_headers: Optional[Dict[str, str]] = None, retries: int = 2) -> Dict[str, Any]:
        if not self.user_token:
            raise AIProviderError("DeepSeek USER_TOKEN missing. Set via Render ENV or /settoken.", code=40003, auth_expired=True)
        session = await self._get_session()
        url = f"{DEEPSEEK_API_BASE}{path}"
        headers = self._headers({"Content-Type": "application/json", **(extra_headers or {})})
        last_err: Optional[Exception] = None
        for attempt in range(retries + 1):
            try:
                resp = await session.post(url, headers=headers, json=payload, timeout=45)
                self._absorb_cookies(resp)
                self._check_http(resp.status_code, resp.text)
                data = resp.json()
                code = data.get("code")
                if code not in (0, None):
                    msg = data.get("msg") or f"API error {code}"
                    is_auth = code in (40001, 40002, 40003, 10001) or "token" in msg.lower()
                    raise AIProviderError(f"DeepSeek error ({code}): {msg}", code=code, auth_expired=is_auth)
                inner = data.get("data") or {}
                biz_code = inner.get("biz_code") if isinstance(inner, dict) else None
                if biz_code not in (0, None):
                    biz_msg = inner.get("biz_msg") or f"biz_code {biz_code}"
                    is_auth = biz_code in (40001, 40002, 40003, 10001) or "token" in biz_msg.lower()
                    raise AIProviderError(f"DeepSeek error ({biz_code}): {biz_msg}", code=biz_code, auth_expired=is_auth)
                return data
            except AIProviderError as exc:
                if exc.auth_expired or attempt >= retries:
                    raise
                last_err = exc
            except Exception as exc:
                if attempt >= retries:
                    raise AIProviderError(f"DeepSeek network error: {exc}") from exc
                last_err = exc
            await asyncio.sleep(1.2 * (attempt + 1))
        raise AIProviderError(f"DeepSeek request failed: {last_err}")

    async def verify_auth(self) -> Dict[str, Any]:
        if not self.user_token:
            raise AIProviderError("USER_TOKEN not configured.", auth_expired=True)
        session = await self._get_session()
        resp = await session.get(f"{DEEPSEEK_API_BASE}/users/current", headers=self._headers(), timeout=20)
        self._absorb_cookies(resp)
        self._check_http(resp.status_code, resp.text)
        data = resp.json()
        if data.get("code") not in (0, None):
            raise AIProviderError(data.get("msg", "Auth failed"), code=data.get("code"), auth_expired=True)
        biz = (data.get("data") or {}).get("biz_data") or data.get("data") or {}
        return {"ok": True, "account": biz.get("email") or biz.get("mobile_number") or "Verified", "impersonate": self._impersonate}

    async def create_session(self) -> str:
        data = await self._post_json("/chat_session/create", {"character_id": None})
        biz = (data.get("data") or {}).get("biz_data") or data.get("data") or {}
        chat_sess = biz.get("chat_session") if isinstance(biz.get("chat_session"), dict) else {}
        sid = chat_sess.get("id") or chat_sess.get("chat_session_id") or biz.get("id") or biz.get("chat_session_id")
        if not sid:
            raise AIProviderError(f"Could not extract chat_session_id: {data}")
        return str(sid)

    async def delete_session(self, session_id: str) -> None:
        try:
            await self._post_json("/chat_session/delete", {"chat_session_id": session_id}, retries=0)
        except Exception:
            pass

    async def stop_stream(self, session_id: str, message_id: Optional[int] = None) -> None:
        try:
            payload: Dict[str, Any] = {"chat_session_id": session_id}
            if message_id is not None:
                payload["message_id"] = message_id
            await self._post_json("/chat/stop_stream", payload, retries=0)
        except Exception:
            pass

    async def _build_pow_header(self, target_path: str) -> str:
        data = await self._post_json("/chat/create_pow_challenge", {"target_path": target_path})
        biz = (data.get("data") or {}).get("biz_data") or data.get("data") or {}
        ch = biz.get("challenge") or biz
        if not isinstance(ch, dict) or "challenge" not in ch:
            raise AIProviderError(f"Unexpected PoW challenge: {data}")
        session = await self._get_session()
        t0 = time.perf_counter()
        ans, eng = await self.pow_solver.solve(session, ch)
        self._last_pow_ms = int((time.perf_counter() - t0) * 1000)
        self._last_pow_engine = eng
        pow_resp = {
            "algorithm": ch["algorithm"],
            "challenge": ch["challenge"],
            "salt": ch["salt"],
            "answer": int(ans),
            "signature": ch["signature"],
            "target_path": ch.get("target_path", target_path),
        }
        return base64.b64encode(json.dumps(pow_resp, separators=(",", ":")).encode("utf-8")).decode("ascii")

    async def upload_file(self, filename: str, file_bytes: bytes, mime_type: str = "application/octet-stream") -> str:
        pow_header = await self._build_pow_header("/api/v0/file/upload_file")
        session = await self._get_session()
        from curl_cffi import CurlMime

        mp = CurlMime()
        mp.addpart(name="file", filename=filename, content_type=mime_type, data=file_bytes)
        try:
            resp = await session.post(
                f"{DEEPSEEK_API_BASE}/file/upload_file",
                headers=self._headers({"x-ds-pow-response": pow_header, "x-file-size": str(len(file_bytes))}),
                multipart=mp,
                timeout=60,
            )
        finally:
            mp.close()

        self._absorb_cookies(resp)
        self._check_http(resp.status_code, resp.text)
        data = resp.json()
        biz = (data.get("data") or {}).get("biz_data") or data.get("data") or {}
        fobj = biz.get("file") if isinstance(biz.get("file"), dict) else {}
        file_id = fobj.get("id") or biz.get("id")
        if not file_id:
            raise AIProviderError(f"DeepSeek file upload failed: {data.get('msg', data)}")

        for _ in range(15):
            sr = await session.get(f"{DEEPSEEK_API_BASE}/file/fetch_files", params={"file_ids": str(file_id)}, headers=self._headers(), timeout=20)
            if sr.status_code == 200:
                files_list = ((sr.json().get("data") or {}).get("biz_data") or {}).get("files") or []
                if files_list:
                    st = str(files_list[0].get("status", "")).upper()
                    if st in ("SUCCESS", "PARSED", "DONE"):
                        return str(file_id)
                    if st in ("FAILED", "ERROR"):
                        raise AIProviderError(f"DeepSeek failed to parse '{filename}'.")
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
        pow_header = await self._build_pow_header("/api/v0/chat/completion")
        self._req_count += 1
        payload = {
            "chat_session_id": chat_session_id,
            "parent_message_id": parent_message_id,
            "model_type": "default",
            "prompt": prompt,
            "ref_file_ids": ref_file_ids or [],
            "thinking_enabled": bool(thinking_enabled),
            "search_enabled": bool(search_enabled),
            "preempt": False,
        }
        headers = self._headers({"Content-Type": "application/json", "Accept": "text/event-stream", "x-ds-pow-response": pow_header})
        session = await self._get_session()
        resp = await session.post(f"{DEEPSEEK_API_BASE}/chat/completion", headers=headers, json=payload, stream=True, timeout=180)
        try:
            self._absorb_cookies(resp)
            if resp.status_code != 200:
                body = (await resp.acontent()).decode("utf-8", errors="ignore")
                self._check_http(resp.status_code, body)
                raise AIProviderError(f"DeepSeek HTTP {resp.status_code}: {body[:250]}", code=resp.status_code)

            active_ftype = "RESPONSE"
            current_msg_id: Optional[int] = None
            buf = ""

            async for chunk in resp.aiter_content():
                if cancel_event and cancel_event.is_set():
                    await self.stop_stream(chat_session_id, current_msg_id)
                    yield StreamDelta(kind="done", message_id=current_msg_id)
                    return
                if not chunk:
                    continue
                buf += chunk.decode("utf-8", errors="replace")
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    line = line.strip()
                    if not line or line.startswith(":"):
                        continue
                    if line.startswith("event:"):
                        if line[6:].strip() == "close":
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

                    for p_str, _, val in self._extract_ops(evt):
                        if p_str == "response" and isinstance(val, dict):
                            if val.get("message_id") is not None:
                                current_msg_id = int(val["message_id"])
                                yield StreamDelta(kind="meta", message_id=current_msg_id)
                            for frag in val.get("fragments") or []:
                                ft = str(frag.get("type", "")).upper()
                                if ft:
                                    active_ftype = ft
                                if frag.get("content"):
                                    yield StreamDelta(kind="thinking" if ft == "THINK" else "content", text=str(frag["content"]))
                                if frag.get("results"):
                                    yield StreamDelta(kind="search", search_results=self._clean_search(frag["results"]))
                        elif p_str == "response/fragments" and isinstance(val, list):
                            for frag in val:
                                if not isinstance(frag, dict):
                                    continue
                                ft = str(frag.get("type", "")).upper()
                                if ft:
                                    active_ftype = ft
                                if frag.get("content"):
                                    yield StreamDelta(kind="thinking" if ft == "THINK" else "content", text=str(frag["content"]))
                                if frag.get("results"):
                                    yield StreamDelta(kind="search", search_results=self._clean_search(frag["results"]))
                        elif p_str.endswith("/content") and isinstance(val, str):
                            kind = "thinking" if ("thinking_content" in p_str or active_ftype == "THINK") else "content"
                            yield StreamDelta(kind=kind, text=val)
                        elif p_str == "response/thinking_content" and isinstance(val, str):
                            yield StreamDelta(kind="thinking", text=val)
                        elif p_str == "response/content" and isinstance(val, str):
                            yield StreamDelta(kind="content", text=val)
                        elif p_str.endswith("/results") and isinstance(val, list):
                            yield StreamDelta(kind="search", search_results=self._clean_search(val))
                        elif p_str == "response/status" and str(val).upper() == "FINISHED":
                            yield StreamDelta(kind="done", message_id=current_msg_id)
                            return
                        elif p_str == "" and isinstance(val, str):
                            yield StreamDelta(kind="thinking" if active_ftype == "THINK" else "content", text=val)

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
        v, p, o = evt.get("v"), evt.get("p"), evt.get("o", "")
        if o == "BATCH" and isinstance(v, list):
            return [(str(i.get("p", "")), str(i.get("o", "")), i.get("v")) for i in v if isinstance(i, dict)]
        if p is not None or "v" in evt:
            if isinstance(v, dict) and "response" in v and p is None:
                return [("response", "SET", v["response"])]
            return [(str(p or ""), str(o or ""), v)]
        return []

    @staticmethod
    def _clean_search(results: List[Any]) -> List[Dict[str, str]]:
        out: List[Dict[str, str]] = []
        for item in results:
            if isinstance(item, dict) and item.get("url"):
                out.append({"title": str(item.get("title") or item.get("site_name") or item["url"])[:80], "url": str(item["url"])})
        return out


# ---------------------------------------------------------------------------
# 2. Qwen Chat Stealth Web Client (chat.qwen.ai v2 API)
# ---------------------------------------------------------------------------


class QwenClient:
    def __init__(self, user_token: str = "", cookies_raw: str = "") -> None:
        self.user_token: str = parse_user_token(user_token)
        self.cookies: Dict[str, str] = parse_cookies(cookies_raw, raw_token_cookie_name="token")
        self._session: Optional[AsyncSession] = None
        self._impersonate: str = IMPERSONATE_PROFILES[0]
        self._req_count: int = 0
        self.available_models: List[str] = list(QWEN_DEFAULT_MODELS)
        self._models_discovered: bool = False

    def _auth_token(self) -> str:
        return (
            self.user_token
            or self.cookies.get("token")
            or self.cookies.get("access_token")
            or self.cookies.get("login_tongyi_ticket")
            or ""
        )

    def diagnostics(self) -> Dict[str, Any]:
        tok = self._auth_token()
        return {
            "configured": bool(tok),
            "token_preview": f"{tok[:6]}...{tok[-4:]}" if len(tok) > 12 else ("(missing)" if not tok else "***"),
            "cookies_count": len(self.cookies),
            "has_token": bool(tok),
            "requests": self._req_count,
            "models_count": len(self.available_models),
        }

    def update_token(self, raw: str) -> bool:
        parsed = parse_user_token(raw)
        if parsed:
            self.user_token = parsed
            self._models_discovered = False
            return True
        return False

    def update_cookies(self, raw: str) -> int:
        # Also allow pasting a localStorage JSON dump into /setqwen cleanly
        tok = parse_user_token(raw)
        if tok and raw.strip().startswith("{") and '"localStorage"' in raw:
            self.user_token = tok
            self._models_discovered = False
            return 1
        parsed = parse_cookies(raw, raw_token_cookie_name="token")
        if parsed:
            self.cookies = parsed
            self._models_discovered = False
        return len(parsed)

    async def _get_session(self) -> AsyncSession:
        if self._session is not None:
            return self._session
        for profile in IMPERSONATE_PROFILES:
            try:
                self._session = AsyncSession(impersonate=profile, timeout=120)
                self._impersonate = profile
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

    def _absorb_cookies(self, resp: Any) -> None:
        try:
            for k, v in resp.cookies.items():
                if k and v:
                    self.cookies[k] = v
        except Exception:
            pass

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        h = {
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Origin": QWEN_ORIGIN,
            "Referer": f"{QWEN_ORIGIN}/",
            "X-Request-Id": str(uuid.uuid4()),
            "Source": "web",
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
        }
        tok = self._auth_token()
        if tok:
            h["Authorization"] = f"Bearer {tok}"
        cookie_map = dict(self.cookies)
        if tok and "token" not in cookie_map:
            cookie_map["token"] = tok
        if cookie_map:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookie_map.items() if k and v is not None)
        if extra:
            h.update(extra)
        return h

    def _check_http(self, code: int, text: str) -> None:
        if code in (401, 403):
            if "rgv587" in text.lower() or "baxia" in text.lower() or "captcha" in text.lower():
                raise AIProviderError("Qwen WAF/Captcha triggered. Refresh QWEN_COOKIES via /setqwen.", code=code, auth_expired=True)
            raise AIProviderError(f"Qwen Auth expired/blocked (HTTP {code}). Refresh via /setqwen.", code=code, auth_expired=True)
        if code == 429:
            raise AIProviderError("Qwen rate limit (429). Wait a few seconds and retry.", code=429)
        if code >= 500:
            raise AIProviderError(f"Qwen server busy (HTTP {code}).", code=code)

    async def discover_models(self) -> List[str]:
        if self._models_discovered:
            return self.available_models
        try:
            session = await self._get_session()
            resp = await session.get(f"{QWEN_API_BASE}/models", headers=self._headers(), timeout=20)
            self._absorb_cookies(resp)
            if resp.status_code == 200:
                data = resp.json()
                raw_list = data.get("data") if isinstance(data, dict) else data
                if isinstance(raw_list, list):
                    found = []
                    for item in raw_list:
                        if isinstance(item, dict) and item.get("id"):
                            mid = str(item["id"])
                            if any(k in mid.lower() for k in ("qwen", "qwq")) and "image" not in mid.lower():
                                found.append(mid)
                    if found:
                        self.available_models = found[:8]
                        self._models_discovered = True
        except Exception as exc:
            logger.debug("Qwen model discovery skipped: %s", exc)
        return self.available_models

    async def verify_auth(self) -> Dict[str, Any]:
        if not self._auth_token():
            raise AIProviderError(
                "QWEN_USER_TOKEN missing (and no 'token' cookie in QWEN_COOKIES). Set QWEN_USER_TOKEN in Render ENV or send /setqwentoken.",
                auth_expired=True,
            )
        session = await self._get_session()
        resp = await session.get(f"{QWEN_API_BASE}/v1/auths/", headers=self._headers(), timeout=20)
        self._absorb_cookies(resp)
        self._check_http(resp.status_code, resp.text)
        data = resp.json()
        if not isinstance(data, dict) or not (data.get("id") or data.get("email") or data.get("name")):
            raise AIProviderError(f"Qwen session invalid: {str(data)[:160]}", auth_expired=True)
        await self.discover_models()
        return {
            "ok": True,
            "account": data.get("email") or data.get("name") or "Verified Qwen",
            "impersonate": self._impersonate,
            "default_model": self.available_models[0],
        }

    async def create_session(self, model: str) -> str:
        if not self._auth_token():
            raise AIProviderError("QWEN_USER_TOKEN missing! Set QWEN_USER_TOKEN in Render ENV or send /setqwentoken (or upload qwen_storage.json).", auth_expired=True)
        session = await self._get_session()
        payload = {
            "title": "New Chat",
            "models": [model],
            "chat_mode": "normal",
            "chat_type": "t2t",
            "timestamp": int(time.time() * 1000),
        }
        resp = await session.post(
            f"{QWEN_API_BASE}/v2/chats/new",
            headers=self._headers({"Content-Type": "application/json"}),
            json=payload,
            timeout=30,
        )
        self._absorb_cookies(resp)
        self._check_http(resp.status_code, resp.text)
        data = resp.json()
        cid = (data.get("data") or {}).get("id") or data.get("id")
        if not cid:
            raise AIProviderError(f"Could not create Qwen chat session: {data}")
        return str(cid)

    async def stream_chat(
        self,
        prompt: str,
        chat_id: str,
        model: str,
        parent_id: Optional[str] = None,
        thinking_enabled: bool = True,
        search_enabled: bool = False,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> AsyncGenerator[StreamDelta, None]:
        if not self._auth_token():
            raise AIProviderError("QWEN_USER_TOKEN missing! Set QWEN_USER_TOKEN in Render ENV or send /setqwentoken (or upload qwen_storage.json).", auth_expired=True)

        self._req_count += 1
        now_sec = int(time.time())
        chat_type = "search" if search_enabled else "t2t"
        msg_fid = str(uuid.uuid4())

        payload: Dict[str, Any] = {
            "stream": True,
            "version": "2.1",
            "incremental_output": True,
            "chat_id": chat_id,
            "chat_mode": "normal",
            "model": model,
            "parent_id": parent_id,
            "messages": [
                {
                    "fid": msg_fid,
                    "parentId": parent_id,
                    "childrenIds": [],
                    "role": "user",
                    "content": prompt,
                    "user_action": "chat",
                    "files": [],
                    "timestamp": now_sec,
                    "models": [model],
                    "chat_type": chat_type,
                    "sub_chat_type": chat_type,
                    "feature_config": {
                        "thinking_enabled": bool(thinking_enabled),
                        "output_schema": "phase",
                    },
                    "extra": {},
                    "parent_id": parent_id,
                }
            ],
            "timestamp": now_sec,
        }

        headers = self._headers({"Content-Type": "application/json", "Accept": "text/event-stream"})
        session = await self._get_session()
        resp = await session.post(
            f"{QWEN_API_BASE}/v2/chat/completions",
            params={"chat_id": chat_id},
            headers=headers,
            json=payload,
            stream=True,
            timeout=180,
        )
        try:
            self._absorb_cookies(resp)
            if resp.status_code != 200:
                body = (await resp.acontent()).decode("utf-8", errors="ignore")
                self._check_http(resp.status_code, body)
                raise AIProviderError(f"Qwen HTTP {resp.status_code}: {body[:250]}", code=resp.status_code)

            buf = ""
            response_id: Optional[str] = parent_id

            async for chunk in resp.aiter_content():
                if cancel_event and cancel_event.is_set():
                    yield StreamDelta(kind="done", message_id=response_id)
                    return
                if not chunk:
                    continue
                buf += chunk.decode("utf-8", errors="replace")
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    line = line.strip()
                    if not line or line.startswith(":"):
                        continue
                    if not line.startswith("data:"):
                        continue
                    raw = line[5:].strip()
                    if not raw or raw == "[DONE]":
                        continue
                    try:
                        evt = json.loads(raw)
                    except json.JSONDecodeError:
                        continue

                    if not isinstance(evt, dict):
                        continue

                    # Error inside SSE stream
                    if evt.get("error"):
                        err_obj = evt["error"]
                        err_msg = err_obj.get("message", str(err_obj)) if isinstance(err_obj, dict) else str(err_obj)
                        raise AIProviderError(f"Qwen stream error: {err_msg}")

                    # Capture response_id for multi-turn parent_id chaining
                    created = evt.get("response.created")
                    if isinstance(created, dict) and created.get("response_id"):
                        response_id = str(created["response_id"])
                        yield StreamDelta(kind="meta", message_id=response_id)

                    choices = evt.get("choices")
                    if isinstance(choices, list):
                        for ch in choices:
                            if not isinstance(ch, dict):
                                continue
                            delta = ch.get("delta") or {}
                            phase = str(delta.get("phase") or "").lower()
                            content = delta.get("content") or ""
                            reasoning = delta.get("reasoning_content") or ""
                            extra = delta.get("extra") or {}

                            if isinstance(extra, dict) and isinstance(extra.get("web_search_info"), list):
                                refs = []
                                for item in extra["web_search_info"]:
                                    if isinstance(item, dict) and item.get("url"):
                                        refs.append({"title": str(item.get("title") or item["url"])[:80], "url": str(item["url"])})
                                if refs:
                                    yield StreamDelta(kind="search", search_results=refs)

                            if reasoning:
                                yield StreamDelta(kind="thinking", text=str(reasoning))
                            if content:
                                if phase == "think":
                                    yield StreamDelta(kind="thinking", text=str(content))
                                elif phase != "web_search":
                                    yield StreamDelta(kind="content", text=str(content))

                            if ch.get("finish_reason") == "stop" and phase == "answer":
                                yield StreamDelta(kind="done", message_id=response_id)
                                return

            yield StreamDelta(kind="done", message_id=response_id)
        finally:
            await resp.aclose()
