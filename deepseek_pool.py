"""
DeepSeek Enterprise Multi-Account Stealth Pool Manager
- Unlimited DeepSeek accounts in PostgreSQL (AES-256-GCM encrypted at rest)
- Hosting /c/<token> Domain-Locked Login Files fetcher (Origin + X-App-Domain headers)
- Supports Netscape cookies.txt, J2TEAM JSON, Cookie-Editor JSON, raw Cookie headers,
  localStorage JSON, JS setItem() snippets, and raw Bearer/userToken strings
- Live DeepSeek verification on add (/api/v0/users/current) with latency & masked email
- Smart priority + round-robin load balancing + automatic quota/429/401 failover & cooldown
- Chrome 131 curl_cffi TLS + WASM/Pure-Python DeepSeekHashV1 PoW + R1 DeepThink + Search + File Upload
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
from typing import Any, AsyncGenerator, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from curl_cffi.requests import AsyncSession

from db_store import DBStore

logger = logging.getLogger("deepseek_pool")

IMPERSONATE_PROFILES = ("chrome131", "chrome124", "chrome120", "chrome")
DEEPSEEK_ORIGIN = "https://chat.deepseek.com"
DEEPSEEK_API_BASE = f"{DEEPSEEK_ORIGIN}/api/v0"
DEFAULT_WASM_URL = "https://fe-static.deepseek.com/chat/static/sha3_wasm_bg.7b9ca65ddd.wasm"
WASM_CACHE_PATH = Path("/tmp/sha3_wasm_bg.wasm")

QUOTA_COOLDOWN_SEC = 1800   # 30 minutes on daily quota / rate limit
AUTH_COOLDOWN_SEC = 900     # 15 minutes on auth/WAF error


class DeepSeekError(Exception):
    def __init__(
        self,
        message: str,
        code: Optional[int] = None,
        auth_expired: bool = False,
        quota_hit: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.auth_expired = auth_expired
        self.quota_hit = quota_hit


@dataclass
class StreamDelta:
    kind: str  # "thinking" | "content" | "search" | "meta" | "failover" | "done"
    text: str = ""
    message_id: Optional[int] = None
    session_id: Optional[str] = None
    account_id: Optional[int] = None
    account_label: str = ""
    extra_meta: Dict[str, Any] = field(default_factory=dict)
    search_results: List[Dict[str, str]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Universal Credential Parsers (Hosting /c/<token>, Netscape, J2TEAM, LS, JS)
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

    # JS localStorage.setItem("userToken", "...") snippet
    if "setItem" in raw:
        m_js = re.search(r'setItem\(\s*["\']userToken["\']\s*,\s*["\']((?:\\.|[^"\'\\])+)["\']', raw)
        if m_js:
            try:
                unescaped = json.loads(f'"{m_js.group(1)}"')
                return parse_user_token(unescaped)
            except Exception:
                return parse_user_token(m_js.group(1))

    # .env KEY=VALUE format
    if "userToken=" in raw or "USER_TOKEN=" in raw:
        for line in raw.splitlines():
            if line.strip().startswith(("userToken=", "USER_TOKEN=")):
                _, val = line.strip().split("=", 1)
                return parse_user_token(val)

    # JSON object / localStorage dump / Playwright storageState
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                # Hosting ?format=json wrapper
                if parsed.get("ok") and parsed.get("payload"):
                    return parse_user_token(str(parsed["payload"]))
                # Playwright storageState.json
                if isinstance(parsed.get("origins"), list):
                    for org in parsed["origins"]:
                        for item in org.get("localStorage") or []:
                            if item.get("name") in ("userToken", "user_token", "token"):
                                return parse_user_token(str(item.get("value", "")))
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
            raw = raw.strip('"' + "'")

    if raw.startswith("{") or raw.startswith("[") or len(raw) > 2048:
        return ""
    return raw


def parse_cookies(raw: str) -> Dict[str, str]:
    """
    Supports:
      - Hosting ?format=json wrapper
      - J2TEAM Cookies JSON: {"url": "...", "cookies": [{...}, ...]}
      - Cookie-Editor JSON array: [{...}, ...]
      - Playwright storageState.json: {"cookies": [...], "origins": [...]}
      - Netscape cookies.txt (tab-separated 7 columns)
      - Flat JSON object: {"name": "value", ...}
      - Raw Cookie header string: "k1=v1; k2=v2"
    """
    raw = (raw or "").strip()
    if not raw:
        return {}

    if raw.startswith("[") or raw.startswith("{"):
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                if data.get("ok") and (data.get("cookie") or data.get("payload")):
                    return parse_cookies(str(data.get("cookie") or data.get("payload")))
                if isinstance(data.get("cookies"), list):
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

    # Netscape cookies.txt detection
    if "\t" in raw and ("\n" in raw or raw.startswith("#")):
        netscape_out: Dict[str, str] = {}
        for line in raw.splitlines():
            line = line.strip()
            if not line or (line.startswith("#") and not line.startswith("#HttpOnly_")):
                continue
            parts = line.split("\t")
            if len(parts) >= 7:
                name, val = parts[5].strip(), parts[6].strip()
                if name:
                    netscape_out[name] = val
        if netscape_out:
            return netscape_out

    # Raw Cookie header
    if raw.lower().startswith("cookie:"):
        raw = raw[7:].strip()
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
# Hosting /c/<token> Domain-Locked Fetcher (v20.5 Integration)
# ---------------------------------------------------------------------------


async def fetch_hosting_login_file(url: str, app_origin: str) -> str:
    """
    Fetches a Domain-Locked Login File from Hosting (/c/<token>) by sending
    the exact Origin, Referer, and X-App-Domain headers required by v20.5.
    """
    clean_url = (url or "").strip()
    if not clean_url:
        return ""
    parsed_origin = urlparse(app_origin)
    domain_host = parsed_origin.netloc or app_origin.replace("https://", "").replace("http://", "").split("/")[0]
    headers = {
        "Origin": app_origin.rstrip("/"),
        "Referer": app_origin.rstrip("/") + "/",
        "X-App-Domain": domain_host,
        "Accept": "text/plain, application/json, */*",
    }
    async with AsyncSession(impersonate="chrome131", timeout=25) as session:
        resp = await session.get(clean_url, headers=headers)
        if resp.status_code == 404:
            raise DeepSeekError(
                f"Hosting Login File returned 404 (domain '{domain_host}' not allowed, paused, or revoked).",
                code=404,
                auth_expired=True,
            )
        if resp.status_code == 429:
            raise DeepSeekError("Hosting Login File rate limit exceeded (HTTP 429).", code=429)
        if resp.status_code != 200:
            raise DeepSeekError(f"Hosting Login File fetch failed (HTTP {resp.status_code}).", code=resp.status_code)
        text = (resp.text or "").strip()
        if not text:
            raise DeepSeekError("Hosting Login File returned empty payload.", code=404, auth_expired=True)
        return text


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


# Shared singleton PoW solver so WASM is cached once across all accounts
SHARED_POW_SOLVER = DeepSeekPoWSolver()


# ---------------------------------------------------------------------------
# Single Account DeepSeek Stealth Client
# ---------------------------------------------------------------------------


class DeepSeekClient:
    def __init__(self, user_token: str, cookies_raw: str, device_id: str = "", label: str = "") -> None:
        self.label = label or "DeepSeek"
        self.user_token: str = parse_user_token(user_token)
        self.cookies: Dict[str, str] = parse_cookies(cookies_raw)
        self.device_id: str = device_id or extract_device_id(user_token) or str(uuid.uuid4())
        self._session: Optional[AsyncSession] = None
        self._impersonate: str = IMPERSONATE_PROFILES[0]
        self.last_pow_ms: int = 0
        self.last_pow_engine: str = "idle"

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
        low = text.lower()
        if code in (401, 403):
            if "cloudflare" in low or "waf" in low:
                raise DeepSeekError("WAF/Cloudflare challenge triggered.", code=code, auth_expired=True)
            raise DeepSeekError("Auth expired/invalid (401/403).", code=code, auth_expired=True)
        if code == 202:
            raise DeepSeekError("AWS WAF 202 challenge.", code=202, auth_expired=True)
        if code == 429:
            raise DeepSeekError("Rate/Quota limit reached (HTTP 429).", code=429, quota_hit=True)
        if code >= 500:
            raise DeepSeekError(f"DeepSeek server busy (HTTP {code}).", code=code, quota_hit=("busy" in low))

    @staticmethod
    def _classify_api_error(code: Any, msg: str) -> Tuple[bool, bool]:
        low = (msg or "").lower()
        is_auth = code in (40001, 40002, 40003, 10001) or "token" in low or "unauthorized" in low or "login" in low
        is_quota = (
            code in (40004, 40005, 429, 10002)
            or "busy" in low
            or "limit" in low
            or "quota" in low
            or "too many" in low
            or "frequently" in low
        )
        return is_auth, is_quota

    async def _post_json(self, path: str, payload: Dict[str, Any], extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        if not self.user_token:
            raise DeepSeekError("USER_TOKEN missing.", code=40003, auth_expired=True)
        session = await self._get_session()
        url = f"{DEEPSEEK_API_BASE}{path}"
        headers = self._headers({"Content-Type": "application/json", **(extra_headers or {})})
        resp = await session.post(url, headers=headers, json=payload, timeout=45)
        self._absorb_cookies(resp)
        self._check_http(resp.status_code, resp.text)
        data = resp.json()
        code = data.get("code")
        if code not in (0, None):
            msg = data.get("msg") or f"API error {code}"
            is_auth, is_quota = self._classify_api_error(code, msg)
            raise DeepSeekError(f"DeepSeek error ({code}): {msg}", code=code, auth_expired=is_auth, quota_hit=is_quota)
        inner = data.get("data") or {}
        biz_code = inner.get("biz_code") if isinstance(inner, dict) else None
        if biz_code not in (0, None):
            biz_msg = inner.get("biz_msg") or f"biz_code {biz_code}"
            is_auth, is_quota = self._classify_api_error(biz_code, biz_msg)
            raise DeepSeekError(f"DeepSeek error ({biz_code}): {biz_msg}", code=biz_code, auth_expired=is_auth, quota_hit=is_quota)
        return data

    async def verify_auth(self) -> Dict[str, Any]:
        t0 = time.perf_counter()
        if not self.user_token:
            raise DeepSeekError("USER_TOKEN missing or could not be parsed.", code=40003, auth_expired=True)
        session = await self._get_session()
        resp = await session.get(f"{DEEPSEEK_API_BASE}/users/current", headers=self._headers(), timeout=20)
        self._absorb_cookies(resp)
        self._check_http(resp.status_code, resp.text)
        data = resp.json()
        if data.get("code") not in (0, None):
            raise DeepSeekError(data.get("msg", "Auth failed"), code=data.get("code"), auth_expired=True)
        biz = (data.get("data") or {}).get("biz_data") or data.get("data") or {}
        if isinstance(biz, dict) and biz.get("biz_code") not in (0, None):
            raise DeepSeekError(str(biz.get("biz_msg", "Invalid session")), code=biz.get("biz_code"), auth_expired=True)
        account = biz.get("email") or biz.get("mobile_number") or "Verified Account"
        latency_ms = int((time.perf_counter() - t0) * 1000)
        return {
            "ok": True,
            "account": str(account),
            "latency_ms": latency_ms,
            "impersonate": self._impersonate,
            "cookies_count": len(self.cookies),
            "token_preview": f"{self.user_token[:6]}...{self.user_token[-4:]}" if len(self.user_token) > 12 else "***",
            "has_ds_session": "ds_session_id" in self.cookies,
            "has_waf": "aws-waf-token" in self.cookies or "cf_clearance" in self.cookies,
        }

    async def create_session(self) -> str:
        data = await self._post_json("/chat_session/create", {"character_id": None})
        biz = (data.get("data") or {}).get("biz_data") or data.get("data") or {}
        chat_sess = biz.get("chat_session") if isinstance(biz.get("chat_session"), dict) else {}
        sid = chat_sess.get("id") or chat_sess.get("chat_session_id") or biz.get("id") or biz.get("chat_session_id")
        if not sid:
            raise DeepSeekError(f"Could not extract chat_session_id: {data}")
        return str(sid)

    async def delete_session(self, session_id: str) -> None:
        try:
            await self._post_json("/chat_session/delete", {"chat_session_id": session_id})
        except Exception:
            pass

    async def stop_stream(self, session_id: str, message_id: Optional[int] = None) -> None:
        try:
            payload: Dict[str, Any] = {"chat_session_id": session_id}
            if message_id is not None:
                payload["message_id"] = message_id
            await self._post_json("/chat/stop_stream", payload)
        except Exception:
            pass

    async def _build_pow_header(self, target_path: str) -> str:
        data = await self._post_json("/chat/create_pow_challenge", {"target_path": target_path})
        biz = (data.get("data") or {}).get("biz_data") or data.get("data") or {}
        ch = biz.get("challenge") or biz
        if not isinstance(ch, dict) or "challenge" not in ch:
            raise DeepSeekError(f"Unexpected PoW challenge: {data}")
        session = await self._get_session()
        t0 = time.perf_counter()
        ans, eng = await SHARED_POW_SOLVER.solve(session, ch)
        self.last_pow_ms = int((time.perf_counter() - t0) * 1000)
        self.last_pow_engine = eng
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
            raise DeepSeekError(f"File upload failed: {data.get('msg', data)}")

        for _ in range(15):
            sr = await session.get(
                f"{DEEPSEEK_API_BASE}/file/fetch_files",
                params={"file_ids": str(file_id)},
                headers=self._headers(),
                timeout=20,
            )
            if sr.status_code == 200:
                files_list = ((sr.json().get("data") or {}).get("biz_data") or {}).get("files") or []
                if files_list:
                    st = str(files_list[0].get("status", "")).upper()
                    if st in ("SUCCESS", "PARSED", "DONE"):
                        return str(file_id)
                    if st in ("FAILED", "ERROR"):
                        raise DeepSeekError(f"DeepSeek failed to parse '{filename}'.")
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
        headers = self._headers({
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            "x-ds-pow-response": pow_header,
        })
        session = await self._get_session()
        resp = await session.post(f"{DEEPSEEK_API_BASE}/chat/completion", headers=headers, json=payload, stream=True, timeout=180)
        try:
            self._absorb_cookies(resp)
            if resp.status_code != 200:
                body = (await resp.acontent()).decode("utf-8", errors="ignore")
                self._check_http(resp.status_code, body)
                raise DeepSeekError(f"DeepSeek HTTP {resp.status_code}: {body[:250]}", code=resp.status_code)

            active_ftype = "RESPONSE"
            current_msg_id: Optional[int] = None
            buf = ""

            async for chunk in resp.aiter_content():
                if cancel_event and cancel_event.is_set():
                    await self.stop_stream(chat_session_id, current_msg_id)
                    yield StreamDelta(kind="done", message_id=current_msg_id, session_id=chat_session_id)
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
                            yield StreamDelta(kind="done", message_id=current_msg_id, session_id=chat_session_id)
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

                    # Inline quota/server busy JSON error
                    if isinstance(evt, dict) and evt.get("code") not in (0, None):
                        msg = str(evt.get("msg") or evt)
                        is_auth, is_quota = self._classify_api_error(evt.get("code"), msg)
                        raise DeepSeekError(msg, code=evt.get("code"), auth_expired=is_auth, quota_hit=is_quota)

                    if "response_message_id" in evt:
                        current_msg_id = evt["response_message_id"]
                        yield StreamDelta(kind="meta", message_id=current_msg_id, session_id=chat_session_id)

                    for p_str, _, val in self._extract_ops(evt):
                        if p_str == "response" and isinstance(val, dict):
                            if val.get("message_id") is not None:
                                current_msg_id = int(val["message_id"])
                                yield StreamDelta(kind="meta", message_id=current_msg_id, session_id=chat_session_id)
                            for frag in val.get("fragments") or []:
                                ft = str(frag.get("type", "")).upper()
                                if ft:
                                    active_ftype = ft
                                if frag.get("content"):
                                    txt = str(frag["content"])
                                    if "server is busy" in txt.lower() and len(txt) < 120:
                                        raise DeepSeekError(txt, quota_hit=True)
                                    yield StreamDelta(kind="thinking" if ft == "THINK" else "content", text=txt)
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
                            yield StreamDelta(kind="done", message_id=current_msg_id, session_id=chat_session_id)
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

            yield StreamDelta(kind="done", message_id=current_msg_id, session_id=chat_session_id)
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
                out.append({
                    "title": str(item.get("title") or item.get("site_name") or item["url"])[:90],
                    "url": str(item["url"]),
                    "site": str(item.get("site_name") or "")[:40],
                })
        return out


# ---------------------------------------------------------------------------
# Unlimited Multi-Account Pool Manager with Automatic Failover
# ---------------------------------------------------------------------------


class DeepSeekPoolManager:
    def __init__(self, db: DBStore, app_origin: str) -> None:
        self.db = db
        self.app_origin = app_origin.rstrip("/")
        self._clients: Dict[int, DeepSeekClient] = {}
        self._session_owner: Dict[str, int] = {}  # chat_session_id -> account_id
        self.total_failovers: int = 0

    async def close_all(self) -> None:
        for cli in list(self._clients.values()):
            await cli.close()
        self._clients.clear()

    def invalidate_client(self, account_id: int) -> None:
        cli = self._clients.pop(account_id, None)
        if cli:
            asyncio.create_task(cli.close())

    async def _resolve_credentials(
        self,
        source_type: str,
        cookies_url: str,
        token_url: str,
        cookies_raw: str,
        token_raw: str,
    ) -> Tuple[str, str]:
        c_raw = cookies_raw or ""
        t_raw = token_raw or ""
        if source_type == "hosting" or cookies_url.strip() or token_url.strip():
            if cookies_url.strip():
                c_raw = await fetch_hosting_login_file(cookies_url.strip(), self.app_origin)
            if token_url.strip():
                t_raw = await fetch_hosting_login_file(token_url.strip(), self.app_origin)
        return c_raw, t_raw

    async def verify_candidate(
        self,
        source_type: str = "hosting",
        cookies_url: str = "",
        token_url: str = "",
        cookies_raw: str = "",
        token_raw: str = "",
        label: str = "Test",
    ) -> Dict[str, Any]:
        """
        Fetches from Hosting /c/<token> (if URL provided) and verifies LIVE
        against chat.deepseek.com/api/v0/users/current before saving!
        """
        c_raw, t_raw = await self._resolve_credentials(source_type, cookies_url, token_url, cookies_raw, token_raw)
        cli = DeepSeekClient(user_token=t_raw, cookies_raw=c_raw, label=label)
        try:
            info = await cli.verify_auth()
            return {
                **info,
                "cookies_raw": c_raw,
                "token_raw": t_raw,
                "device_id": cli.device_id,
            }
        finally:
            await cli.close()

    async def add_account_verified(
        self,
        label: str,
        source_type: str = "hosting",
        cookies_url: str = "",
        token_url: str = "",
        cookies_raw: str = "",
        token_raw: str = "",
        priority: int = 100,
    ) -> Dict[str, Any]:
        """Verifies live on DeepSeek FIRST; only saves if verified working!"""
        v = await self.verify_candidate(
            source_type=source_type,
            cookies_url=cookies_url,
            token_url=token_url,
            cookies_raw=cookies_raw,
            token_raw=token_raw,
            label=label,
        )
        acc_id = await self.db.create_account(
            label=label,
            source_type="hosting" if (cookies_url.strip() or token_url.strip()) else "direct",
            cookies_url=cookies_url,
            token_url=token_url,
            cookies_raw=v["cookies_raw"],
            token_raw=v["token_raw"],
            device_id=v["device_id"],
            account_email=v["account"],
            priority=priority,
            status="healthy",
        )
        await self.db.add_log(
            "POOL",
            "INFO",
            f"Added & live-verified DeepSeek account '{label}' ({v['account']}) in {v['latency_ms']}ms.",
            {"account_id": acc_id, "source_type": source_type, "cookies": v["cookies_count"]},
        )
        return {"id": acc_id, "label": label, "account": v["account"], "latency_ms": v["latency_ms"], "cookies_count": v["cookies_count"]}

    async def sync_and_verify_account(self, account_id: int) -> Dict[str, Any]:
        acc = await self.db.get_account(account_id)
        if not acc:
            raise DeepSeekError("Account not found.", code=404)
        try:
            c_raw, t_raw = await self._resolve_credentials(
                acc["source_type"], acc.get("cookies_url", ""), acc.get("token_url", ""),
                acc.get("cookies_raw", ""), acc.get("token_raw", ""),
            )
            cli = DeepSeekClient(user_token=t_raw, cookies_raw=c_raw, device_id=acc.get("device_id", ""), label=acc["label"])
            try:
                info = await cli.verify_auth()
            finally:
                await cli.close()

            await self.db.update_account(account_id, {
                "cookies_raw": c_raw,
                "token_raw": t_raw,
                "device_id": cli.device_id,
                "account_email": info["account"],
                "status": "healthy",
                "last_error": "",
                "cooldown_until": 0,
                "last_verified_at": time.time(),
            })
            self.invalidate_client(account_id)
            await self.db.add_log("POOL", "INFO", f"Verified/Synced account '{acc['label']}' ({info['account']}) — {info['latency_ms']}ms.")
            return {"ok": True, "id": account_id, "label": acc["label"], **info}
        except Exception as exc:
            await self.db.update_account(account_id, {"status": "error", "last_error": str(exc)})
            await self.db.add_log("POOL", "WARN", f"Verification failed for '{acc['label']}': {exc}")
            return {"ok": False, "id": account_id, "label": acc["label"], "error": str(exc)}

    async def verify_all_accounts(self) -> List[Dict[str, Any]]:
        accounts = await self.db.list_accounts(include_secrets=False)
        results = []
        for a in accounts:
            results.append(await self.sync_and_verify_account(a["id"]))
        return results

    async def _get_client(self, acc: Dict[str, Any]) -> DeepSeekClient:
        aid = acc["id"]
        cli = self._clients.get(aid)
        if cli is not None:
            return cli
        cli = DeepSeekClient(
            user_token=acc.get("token_raw", ""),
            cookies_raw=acc.get("cookies_raw", ""),
            device_id=acc.get("device_id", ""),
            label=acc["label"],
        )
        self._clients[aid] = cli
        return cli

    async def _ordered_candidates(self, exclude_ids: Optional[Set[int]] = None, preferred_id: Optional[int] = None) -> List[Dict[str, Any]]:
        exclude = exclude_ids or set()
        now = time.time()
        all_accs = await self.db.list_accounts(include_secrets=True)
        ready = []
        fallback_cd = []
        for a in all_accs:
            if not a["enabled"] or a["id"] in exclude:
                continue
            if a["cooldown_until"] > now:
                fallback_cd.append(a)
            else:
                ready.append(a)

        # Priority ASC, then least-recently-used for balanced rotation
        ready.sort(key=lambda x: (x["priority"], x["last_used_at"], x["id"]))
        fallback_cd.sort(key=lambda x: (x["cooldown_until"], x["priority"]))

        ordered = ready + fallback_cd
        if preferred_id is not None:
            pref = [x for x in ordered if x["id"] == preferred_id]
            rest = [x for x in ordered if x["id"] != preferred_id]
            ordered = pref + rest
        return ordered

    async def _handle_failure(self, acc: Dict[str, Any], exc: Exception) -> None:
        aid = acc["id"]
        is_quota = isinstance(exc, DeepSeekError) and exc.quota_hit
        is_auth = isinstance(exc, DeepSeekError) and exc.auth_expired
        cd = QUOTA_COOLDOWN_SEC if is_quota else (AUTH_COOLDOWN_SEC if is_auth else 120)
        await self.db.bump_account_usage(aid, ok=False, error_msg=str(exc), cooldown_sec=cd)
        self.invalidate_client(aid)
        # If hosting-backed and auth expired, try background refresh once on next sync
        await self.db.add_log(
            "POOL",
            "WARN",
            f"Account '{acc['label']}' failed ({'QUOTA' if is_quota else 'AUTH' if is_auth else 'ERR'}): {exc} -> Cooldown {cd//60}m",
            {"account_id": aid},
        )

    async def create_session(self, preferred_account_id: Optional[int] = None) -> Tuple[str, int, str]:
        candidates = await self._ordered_candidates(preferred_id=preferred_account_id)
        if not candidates:
            raise DeepSeekError("No enabled DeepSeek accounts in pool! Add one via /admin dashboard.", auth_expired=True)
        last_err: Optional[Exception] = None
        for idx, acc in enumerate(candidates):
            try:
                cli = await self._get_client(acc)
                sid = await cli.create_session()
                self._session_owner[sid] = acc["id"]
                if idx > 0:
                    self.total_failovers += 1
                    await self.db.add_log("POOL", "INFO", f"Seamless failover to account '{acc['label']}' for new session.")
                return sid, acc["id"], acc["label"]
            except Exception as exc:
                last_err = exc
                # If hosting URL-backed and auth failed, try 1 live re-sync from Hosting before failing over!
                if isinstance(exc, DeepSeekError) and exc.auth_expired and (acc.get("cookies_url") or acc.get("token_url")):
                    res = await self.sync_and_verify_account(acc["id"])
                    if res.get("ok"):
                        try:
                            refreshed_acc = await self.db.get_account(acc["id"])
                            if refreshed_acc:
                                cli2 = await self._get_client(refreshed_acc)
                                sid = await cli2.create_session()
                                self._session_owner[sid] = acc["id"]
                                return sid, acc["id"], acc["label"]
                        except Exception as exc2:
                            last_err = exc2
                await self._handle_failure(acc, last_err)
        raise DeepSeekError(f"All {len(candidates)} DeepSeek accounts failed. Last error: {last_err}")

    async def delete_session(self, session_id: str) -> None:
        aid = self._session_owner.pop(session_id, None)
        if aid and aid in self._clients:
            await self._clients[aid].delete_session(session_id)

    async def stop_stream(self, session_id: str, message_id: Optional[int] = None) -> None:
        aid = self._session_owner.get(session_id)
        if aid and aid in self._clients:
            await self._clients[aid].stop_stream(session_id, message_id)

    async def upload_file(self, filename: str, file_bytes: bytes, mime_type: str = "application/octet-stream", session_id: Optional[str] = None) -> Tuple[str, int]:
        pref_id = self._session_owner.get(session_id) if session_id else None
        candidates = await self._ordered_candidates(preferred_id=pref_id)
        if not candidates:
            raise DeepSeekError("No enabled DeepSeek accounts available for file upload.")
        last_err: Optional[Exception] = None
        for acc in candidates:
            try:
                cli = await self._get_client(acc)
                fid = await cli.upload_file(filename, file_bytes, mime_type)
                return fid, acc["id"]
            except Exception as exc:
                last_err = exc
                await self._handle_failure(acc, exc)
        raise DeepSeekError(f"File upload failed across all accounts: {last_err}")

    async def stream_chat(
        self,
        prompt: str,
        session_id: Optional[str] = None,
        parent_message_id: Optional[int] = None,
        thinking_enabled: bool = True,
        search_enabled: bool = False,
        ref_file_ids: Optional[List[str]] = None,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> AsyncGenerator[StreamDelta, None]:
        """
        Streams DeepSeek response with automatic multi-account quota/auth failover!
        If the current account hits daily limit or auth error before emitting content,
        automatically shifts to the next healthy account in the pool.
        """
        tried: Set[int] = set()
        current_sid = session_id
        current_parent = parent_message_id
        pref_aid = self._session_owner.get(current_sid) if current_sid else None

        candidates = await self._ordered_candidates(preferred_id=pref_aid)
        if not candidates:
            raise DeepSeekError("No enabled DeepSeek accounts in pool! Add accounts via /admin dashboard.", auth_expired=True)

        last_err: Optional[Exception] = None
        for attempt_idx, acc in enumerate(candidates):
            aid = acc["id"]
            if aid in tried:
                continue
            tried.add(aid)
            emitted_any_text = False
            try:
                cli = await self._get_client(acc)
                # Ensure session belongs to this account
                if not current_sid or self._session_owner.get(current_sid) != aid:
                    current_sid = await cli.create_session()
                    self._session_owner[current_sid] = aid
                    current_parent = None
                    if attempt_idx > 0:
                        self.total_failovers += 1
                        yield StreamDelta(
                            kind="failover",
                            session_id=current_sid,
                            account_id=aid,
                            account_label=acc["label"],
                            text=f"Quota/error on previous account -> seamlessly shifted to {acc['label']}",
                        )

                async for delta in cli.stream_chat(
                    prompt=prompt,
                    chat_session_id=current_sid,
                    parent_message_id=current_parent,
                    thinking_enabled=thinking_enabled,
                    search_enabled=search_enabled,
                    ref_file_ids=ref_file_ids,
                    cancel_event=cancel_event,
                ):
                    delta.account_id = aid
                    delta.account_label = acc["label"]
                    delta.session_id = current_sid
                    if delta.kind in ("thinking", "content") and delta.text:
                        emitted_any_text = True
                    yield delta

                await self.db.bump_account_usage(aid, ok=True)
                return
            except Exception as exc:
                last_err = exc
                await self._handle_failure(acc, exc)
                if emitted_any_text:
                    raise
                # Reset session so next account creates its own fresh session
                current_sid = None
                current_parent = None
                continue

        raise DeepSeekError(f"All {len(tried)} DeepSeek account(s) exhausted or failed. Last error: {last_err}")

    async def pool_summary(self) -> Dict[str, Any]:
        accs = await self.db.list_accounts(include_secrets=False)
        now = time.time()
        healthy = sum(1 for a in accs if a["enabled"] and a["status"] == "healthy" and a["cooldown_until"] <= now)
        cooldown = sum(1 for a in accs if a["enabled"] and a["cooldown_until"] > now)
        disabled = sum(1 for a in accs if not a["enabled"])
        errors = sum(1 for a in accs if a["enabled"] and a["status"] == "error" and a["cooldown_until"] <= now)
        total_reqs = sum(a["total_requests"] for a in accs)
        return {
            "total": len(accs),
            "healthy": healthy,
            "cooldown": cooldown,
            "errors": errors,
            "disabled": disabled,
            "total_requests": total_reqs,
            "total_failovers": self.total_failovers,
            "accounts": accs,
        }
