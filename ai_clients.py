"""
Unified Stealth AI Clients: DeepSeek Web API + Perplexity Web API
- Zero idle/startup calls (clients initialize lazily only when turned ON by user)
- Supports J2TEAM Cookies JSON ({"url": "...", "cookies": [...]}), Cookie-Editor JSON array,
  raw Cookie header strings, localStorage JSON dumps, and raw session tokens
- DeepSeek: curl_cffi Chrome TLS + WASM/Python DeepSeekHashV1 PoW + R1 DeepThink + Search + File Upload
- Perplexity: curl_cffi Chrome TLS + __Secure-next-auth.session-token + Auto/Pro/Deep Research + Citations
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

# Perplexity constants
PPLX_ORIGIN = "https://www.perplexity.ai"
PPLX_ASK_URL = f"{PPLX_ORIGIN}/rest/sse/perplexity_ask"
PPLX_SESSION_URL = f"{PPLX_ORIGIN}/api/auth/session"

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
      - Raw single session token (if raw_token_cookie_name is given and input has no '=' or JSON)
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
# 2. Perplexity Stealth Web Client (Cookie-Based)
# ---------------------------------------------------------------------------

PPLX_MODES = {
    "auto": ("concise", "turbo", "⚡ Auto"),
    "pro": ("copilot", "pplx_pro", "🧠 Pro Search"),
    "research": ("deep_research", "pplx_alpha", "🔬 Deep Research"),
}

PPLX_SOURCES = {
    "web": (["web"], "🌐 Web"),
    "academic": (["scholar"], "🎓 Academic"),
    "social": (["social"], "💬 Social"),
}


class PerplexityClient:
    def __init__(self, cookies_raw: str) -> None:
        self.cookies: Dict[str, str] = parse_cookies(cookies_raw, raw_token_cookie_name="__Secure-next-auth.session-token")
        self._session: Optional[AsyncSession] = None
        self._impersonate: str = IMPERSONATE_PROFILES[0]
        self._req_count: int = 0

    def _session_token(self) -> str:
        return (
            self.cookies.get("__Secure-next-auth.session-token")
            or self.cookies.get("next-auth.session-token")
            or ""
        )

    def diagnostics(self) -> Dict[str, Any]:
        st = self._session_token()
        return {
            "configured": bool(st),
            "token_preview": f"{st[:6]}...{st[-4:]}" if len(st) > 12 else ("(missing)" if not st else "***"),
            "cookies_count": len(self.cookies),
            "has_session_cookie": bool(st),
            "has_cf": "cf_clearance" in self.cookies or "__cf_bm" in self.cookies,
            "requests": self._req_count,
        }

    def update_cookies(self, raw: str) -> int:
        parsed = parse_cookies(raw, raw_token_cookie_name="__Secure-next-auth.session-token")
        if parsed:
            self.cookies = parsed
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
            "Origin": PPLX_ORIGIN,
            "Referer": f"{PPLX_ORIGIN}/",
        }
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items() if k and v is not None)
        if extra:
            h.update(extra)
        return h

    async def verify_auth(self) -> Dict[str, Any]:
        if not self._session_token():
            raise AIProviderError(
                "PERPLEXITY_COOKIES missing '__Secure-next-auth.session-token'. Export from perplexity.ai via J2TEAM Cookies.",
                auth_expired=True,
            )
        session = await self._get_session()
        resp = await session.get(PPLX_SESSION_URL, headers=self._headers({"Accept": "application/json"}), timeout=20)
        self._absorb_cookies(resp)
        if resp.status_code in (401, 403):
            raise AIProviderError(
                f"Perplexity blocked/expired (HTTP {resp.status_code}). Refresh PERPLEXITY_COOKIES via /setpplx.",
                code=resp.status_code,
                auth_expired=True,
            )
        if resp.status_code != 200:
            raise AIProviderError(f"Perplexity session check HTTP {resp.status_code}", code=resp.status_code)
        try:
            data = resp.json()
        except Exception:
            raise AIProviderError("Perplexity returned non-JSON (Cloudflare challenge). Refresh PERPLEXITY_COOKIES.", auth_expired=True)
        user = data.get("user") if isinstance(data, dict) else None
        if not user:
            raise AIProviderError("Perplexity session expired (not logged in). Re-export PERPLEXITY_COOKIES.", auth_expired=True)
        return {
            "ok": True,
            "account": user.get("email") or user.get("name") or "Verified Account",
            "impersonate": self._impersonate,
        }

    async def stream_ask(
        self,
        prompt: str,
        mode_key: str = "auto",
        source_key: str = "web",
        last_backend_uuid: Optional[str] = None,
        read_write_token: str = "",
        cancel_event: Optional[asyncio.Event] = None,
    ) -> AsyncGenerator[StreamDelta, None]:
        if not self._session_token():
            raise AIProviderError("PERPLEXITY_COOKIES not set. Add it in Render ENV or send /setpplx.", auth_expired=True)

        mode_val, model_pref, _ = PPLX_MODES.get(mode_key, PPLX_MODES["auto"])
        sources_list, _ = PPLX_SOURCES.get(source_key, PPLX_SOURCES["web"])
        self._req_count += 1

        visitor_id = self.cookies.get("pplx.visitor-id") or str(uuid.uuid4())
        payload: Dict[str, Any] = {
            "params": {
                "attachments": [],
                "language": "en-US",
                "timezone": "Asia/Kolkata",
                "search_focus": "internet",
                "sources": sources_list,
                "search_recency_filter": None,
                "frontend_uuid": str(uuid.uuid4()),
                "mode": mode_val,
                "model_preference": model_pref,
                "is_related_query": False,
                "is_sponsored": False,
                "visitor_id": visitor_id,
                "frontend_context_uuid": str(uuid.uuid4()),
                "prompt_source": "user",
                "query_source": "followup" if last_backend_uuid else "home",
                "last_backend_uuid": last_backend_uuid,
                "read_write_token": read_write_token or "",
                "is_incognito": False,
                "use_schematized_api": True,
                "send_back_text_in_streaming_api": False,
                "supported_block_use_cases": [
                    "answer_modes", "media_items", "knowledge_cards", "inline_entity_cards",
                    "place_widgets", "finance_widgets", "search_result_widgets", "clarification_responses",
                    "inline_images", "inline_assets", "diff_blocks", "canvas_mode",
                ],
                "version": "2.18",
            },
            "query_str": prompt,
        }

        headers = self._headers(
            {
                "Content-Type": "application/json",
                "Accept": "text/event-stream",
                "x-request-id": str(uuid.uuid4()),
            }
        )
        session = await self._get_session()
        resp = await session.post(PPLX_ASK_URL, headers=headers, json=payload, stream=True, timeout=180)
        try:
            self._absorb_cookies(resp)
            if resp.status_code in (401, 403):
                raise AIProviderError(
                    f"Perplexity auth/Cloudflare blocked (HTTP {resp.status_code}). Refresh PERPLEXITY_COOKIES via /setpplx.",
                    code=resp.status_code,
                    auth_expired=True,
                )
            if resp.status_code == 429:
                raise AIProviderError("Perplexity rate limit or Pro query limit reached (429).", code=429)
            if resp.status_code != 200:
                body = (await resp.acontent()).decode("utf-8", errors="ignore")
                raise AIProviderError(f"Perplexity HTTP {resp.status_code}: {body[:250]}", code=resp.status_code)

            buf = ""
            emitted_answer = ""
            emitted_thinking = ""
            backend_uuid: Optional[str] = last_backend_uuid
            rw_token: str = read_write_token

            async for chunk in resp.aiter_content():
                if cancel_event and cancel_event.is_set():
                    yield StreamDelta(kind="done", message_id=backend_uuid, extra_meta={"read_write_token": rw_token})
                    return
                if not chunk:
                    continue
                buf += chunk.decode("utf-8", errors="replace")
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    line = line.strip()
                    if not line or not line.startswith("data:"):
                        continue
                    raw = line[5:].strip()
                    if not raw or raw == "[DONE]":
                        continue
                    try:
                        evt = json.loads(raw)
                    except json.JSONDecodeError:
                        continue

                    if evt.get("backend_uuid"):
                        backend_uuid = str(evt["backend_uuid"])
                    if evt.get("read_write_token"):
                        rw_token = str(evt["read_write_token"])
                    if backend_uuid:
                        yield StreamDelta(kind="meta", message_id=backend_uuid, extra_meta={"read_write_token": rw_token})

                    # Parse new schematized `blocks` format
                    ans_text, think_text, refs = self._extract_event_content(evt)
                    if refs:
                        yield StreamDelta(kind="search", search_results=refs)
                    if think_text and len(think_text) > len(emitted_thinking):
                        delta_t = think_text[len(emitted_thinking) :] if think_text.startswith(emitted_thinking) else think_text
                        emitted_thinking = think_text
                        if delta_t:
                            yield StreamDelta(kind="thinking", text=delta_t)
                    if ans_text and len(ans_text) > len(emitted_answer):
                        delta_a = ans_text[len(emitted_answer) :] if ans_text.startswith(emitted_answer) else ans_text
                        emitted_answer = ans_text
                        if delta_a:
                            yield StreamDelta(kind="content", text=delta_a)

                    if evt.get("final_sse_message") or evt.get("status") == "COMPLETED":
                        yield StreamDelta(kind="done", message_id=backend_uuid, extra_meta={"read_write_token": rw_token})
                        return

            yield StreamDelta(kind="done", message_id=backend_uuid, extra_meta={"read_write_token": rw_token})
        finally:
            await resp.aclose()

    @staticmethod
    def _extract_event_content(evt: Dict[str, Any]) -> Tuple[str, str, List[Dict[str, str]]]:
        answer = ""
        thinking = ""
        refs: List[Dict[str, str]] = []

        # 1. Schematized blocks array
        blocks = evt.get("blocks")
        if isinstance(blocks, list):
            for blk in blocks:
                if not isinstance(blk, dict):
                    continue
                md_blk = blk.get("markdown_block")
                if isinstance(md_blk, dict):
                    if isinstance(md_blk.get("answer"), str) and md_blk["answer"]:
                        answer = md_blk["answer"]
                    elif isinstance(md_blk.get("chunks"), list) and md_blk["chunks"]:
                        answer = "".join(str(c) for c in md_blk["chunks"])
                plan_blk = blk.get("plan_block") or blk.get("reasoning_block")
                if isinstance(plan_blk, dict):
                    steps = plan_blk.get("steps") or []
                    if isinstance(steps, list):
                        thinking = "\n".join(str(s.get("thought") or s.get("description") or "") for s in steps if isinstance(s, dict)).strip()
                web_blk = blk.get("web_result_block")
                if isinstance(web_blk, dict) and isinstance(web_blk.get("web_results"), list):
                    for r in web_blk["web_results"]:
                        if isinstance(r, dict) and r.get("url"):
                            refs.append({"title": str(r.get("name") or r.get("title") or r["url"])[:80], "url": str(r["url"])})

        # 2. Legacy `text` JSON payload fallback
        if not answer and isinstance(evt.get("text"), str):
            try:
                inner = json.loads(evt["text"])
                if isinstance(inner, dict):
                    if isinstance(inner.get("answer"), str):
                        answer = inner["answer"]
                    elif isinstance(inner.get("chunks"), list):
                        answer = "".join(str(c) for c in inner["chunks"])
                    for r in inner.get("web_results") or []:
                        if isinstance(r, dict) and r.get("url"):
                            refs.append({"title": str(r.get("name") or r.get("title") or r["url"])[:80], "url": str(r["url"])})
                elif isinstance(inner, list):
                    for step in inner:
                        if isinstance(step, dict) and step.get("step_type") == "FINAL":
                            content = step.get("content") or {}
                            if isinstance(content.get("answer"), str):
                                try:
                                    a_json = json.loads(content["answer"])
                                    answer = a_json.get("answer", "")
                                except Exception:
                                    answer = content["answer"]
            except Exception:
                pass

        return answer, thinking, refs
