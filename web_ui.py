"""
Self-Contained Enterprise Web UI Templates for DeepSeek Platform
- Ephemeral IP-Locked Admin Dashboard (/panel/{token}, 60m)
- Ephemeral IP-Locked REST API Docs (/Rest-api/{token}, 10m)
- Ephemeral IP-Locked MCP OAuth 2.0 Docs (/mcp-docs/{token}, 10m)
- Ephemeral IP-Locked Deep Audit Logs (/logs/{token}, 2m)
Universal App Standards:
- Global Anti-Text-Selection (allowed only in input/textarea) + Native Copy Buttons everywhere
- Notesnook-style Circular-Reveal Light/Dark Theme Switch (View Transitions + radial clip-path fallback)
- Zero-FOUC pre-paint theme script + dynamic theme-color meta + noindex/nofollow robots meta
- Responsive across Desktop, Tablet, Mobile & Kiwi/Opera/1DM/Chrome/Safari/Firefox
"""

from __future__ import annotations

import html

DEFAULT_LOGO_SVG = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E"
    "%3Crect width='64' height='64' rx='16' fill='%230b1220'/%3E"
    "%3Ccircle cx='32' cy='32' r='18' fill='none' stroke='%2338bdf8' stroke-width='4'/%3E"
    "%3Cpath d='M24 32h16M32 24v16' stroke='%23ffffff' stroke-width='3.5' stroke-linecap='round'/%3E"
    "%3C/svg%3E"
)

SHARED_HEAD_CSS_JS = """
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1"/>
<meta name="robots" content="noindex, nofollow, noarchive, nosnippet"/>
<meta name="theme-color" id="metaThemeColor" content="#0b1120"/>
<script>
(function(){
  var t = 'dark';
  try { t = localStorage.getItem('ds_theme') || (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'); } catch(e) {}
  document.documentElement.setAttribute('data-theme', t);
  var m = document.getElementById('metaThemeColor');
  if (m) m.setAttribute('content', t === 'light' ? '#f8fafc' : '#0b1120');
})();
</script>
<style>
:root {
  --bg: #0b1120; --surface: #111a2e; --surface2: #18233c; --border: #253454;
  --text: #f1f5f9; --muted: #94a3b8; --accent: #38bdf8; --accent2: #6366f1;
  --ok: #22c55e; --warn: #f59e0b; --err: #ef4444; --radius: 14px;
}
[data-theme="light"] {
  --bg: #f8fafc; --surface: #ffffff; --surface2: #f1f5f9; --border: #dbe3ef;
  --text: #0f172a; --muted: #475569; --accent: #0284c7; --accent2: #4f46e5;
  --ok: #16a34a; --warn: #d97706; --err: #dc2626;
}
*, *::before, *::after {
  box-sizing: border-box;
  user-select: none; -webkit-user-select: none; -moz-user-select: none;
  -ms-user-select: none; -webkit-touch-callout: none;
}
input, textarea, select {
  user-select: text !important; -webkit-user-select: text !important;
  -moz-user-select: text !important; -ms-user-select: text !important;
}
::view-transition-old(root), ::view-transition-new(root) { animation: none; mix-blend-mode: normal; }
::view-transition-new(root) { z-index: 9999; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; min-height: 100vh; }
.wrap { max-width: 1180px; margin: 0 auto; padding: 18px 16px 48px; }
.topbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 14px 18px; margin-bottom: 18px; }
.brand { display: flex; align-items: center; gap: 12px; }
.brand img { width: 40px; height: 40px; border-radius: 12px; object-fit: cover; border: 1px solid var(--border); }
.brand h1 { margin: 0; font-size: 1.08rem; font-weight: 700; }
.brand small { display: block; color: var(--muted); font-size: 0.78rem; }
.top-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.badge { display: inline-flex; align-items: center; gap: 5px; padding: 4px 10px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; background: var(--surface2); border: 1px solid var(--border); color: var(--text); }
.badge.ok { color: var(--ok); border-color: rgba(34,197,94,.35); }
.badge.warn { color: var(--warn); border-color: rgba(245,158,11,.35); }
.badge.err { color: var(--err); border-color: rgba(239,68,68,.35); }
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 8px 14px; border-radius: 10px; border: 1px solid var(--border); background: var(--surface2); color: var(--text); font-size: 0.84rem; font-weight: 600; cursor: pointer; transition: opacity .15s, transform .1s; }
.btn:hover { opacity: .9; }
.btn:active { transform: scale(.98); }
.btn.primary { background: linear-gradient(135deg, var(--accent), var(--accent2)); color: #fff; border-color: transparent; }
.btn.danger { background: rgba(239,68,68,.14); color: var(--err); border-color: rgba(239,68,68,.35); }
.btn.sm { padding: 5px 10px; font-size: 0.76rem; border-radius: 8px; }
.tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
.tab { padding: 9px 14px; border-radius: 10px; border: 1px solid var(--border); background: var(--surface); color: var(--muted); font-weight: 600; font-size: 0.84rem; cursor: pointer; }
.tab.active { background: var(--accent); color: #fff; border-color: transparent; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 18px; margin-bottom: 16px; }
.card h2, .card h3 { margin: 0 0 12px; font-size: 1rem; }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
.grid4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 16px; }
.stat { background: var(--surface2); border: 1px solid var(--border); border-radius: 12px; padding: 12px 14px; }
.stat .k { font-size: 0.74rem; color: var(--muted); }
.stat .v { font-size: 1.35rem; font-weight: 800; margin-top: 2px; }
label { display: block; font-size: 0.78rem; color: var(--muted); margin: 0 0 5px; font-weight: 600; }
input, textarea, select { width: 100%; padding: 9px 11px; border-radius: 9px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font-size: 0.85rem; font-family: inherit; }
textarea { min-height: 78px; resize: vertical; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; }
.copy-box { display: flex; align-items: center; justify-content: space-between; gap: 8px; background: var(--bg); border: 1px solid var(--border); border-radius: 9px; padding: 8px 10px; margin-bottom: 8px; }
.copy-box code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; word-break: break-all; color: var(--accent); }
pre.code { background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 12px; overflow-x: auto; font-size: 0.79rem; line-height: 1.5; margin: 8px 0; position: relative; }
.list-item { background: var(--surface2); border: 1px solid var(--border); border-radius: 12px; padding: 13px 14px; margin-bottom: 10px; display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.muted { color: var(--muted); font-size: 0.8rem; }
.chips { display: flex; gap: 6px; flex-wrap: wrap; margin: 8px 0; }
.chip { padding: 5px 10px; border-radius: 999px; border: 1px solid var(--border); background: var(--bg); color: var(--muted); font-size: 0.75rem; font-weight: 600; cursor: pointer; }
.chip.active { background: var(--accent); color: #fff; border-color: transparent; }
.toast { position: fixed; bottom: 20px; right: 20px; background: var(--surface); border: 1px solid var(--accent); color: var(--text); padding: 10px 16px; border-radius: 10px; font-size: 0.84rem; font-weight: 600; box-shadow: 0 10px 30px rgba(0,0,0,.35); z-index: 10000; opacity: 0; pointer-events: none; transition: opacity .2s; }
.toast.show { opacity: 1; }
.hidden { display: none !important; }
</style>
<script>
function showToast(msg, isErr) {
  var el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.style.borderColor = isErr ? 'var(--err)' : 'var(--accent)';
  el.classList.add('show');
  clearTimeout(window.__toastT);
  window.__toastT = setTimeout(function(){ el.classList.remove('show'); }, 2800);
}
function copyText(txt, btn) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(function(){
      if (btn) { var old = btn.textContent; btn.textContent = 'Copied!'; setTimeout(function(){ btn.textContent = old; }, 1200); }
      showToast('Copied to clipboard');
    });
  } else {
    var ta = document.createElement('textarea'); ta.value = txt; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
    showToast('Copied to clipboard');
  }
}
function toggleThemeCircular(btn) {
  var cur = document.documentElement.getAttribute('data-theme') || 'dark';
  var next = cur === 'dark' ? 'light' : 'dark';
  var apply = function() {
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('ds_theme', next); } catch(e) {}
    var m = document.getElementById('metaThemeColor');
    if (m) m.setAttribute('content', next === 'light' ? '#f8fafc' : '#0b1120');
  };
  if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) { apply(); return; }
  var rect = btn.getBoundingClientRect();
  var x = rect.left + rect.width / 2;
  var y = rect.top + rect.height / 2;
  var r = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
  if (typeof document.startViewTransition === 'function') {
    try {
      var vt = document.startViewTransition(apply);
      vt.ready.then(function(){
        document.documentElement.animate(
          { clipPath: ['circle(0px at '+x+'px '+y+'px)', 'circle('+r+'px at '+x+'px '+y+'px)'] },
          { duration: 420, easing: 'cubic-bezier(0.22, 1, 0.36, 1)', pseudoElement: '::view-transition-new(root)' }
        );
      }).catch(function(){});
      return;
    } catch(e) { apply(); return; }
  }
  {
    var ov = document.createElement('div');
    ov.style.cssText = 'position:fixed;inset:0;z-index:99999;pointer-events:none;background:'+(next==='light'?'#f8fafc':'#0b1120')+';clip-path:circle(0px at '+x+'px '+y+'px);-webkit-clip-path:circle(0px at '+x+'px '+y+'px);transition:clip-path .38s ease,-webkit-clip-path .38s ease;';
    document.body.appendChild(ov);
    requestAnimationFrame(function(){
      ov.style.clipPath = 'circle('+r+'px at '+x+'px '+y+'px)';
      ov.style.webkitClipPath = 'circle('+r+'px at '+x+'px '+y+'px)';
    });
    setTimeout(function(){ apply(); ov.remove(); }, 360);
  }
}
function escHtml(s){ return String(s||'').replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
window.onerror = function(msg){ showToast('JS Error: ' + msg, true); };
</script>
"""


def render_admin_panel_html(token: str, origin: str, logo_url: str, expires_in_sec: int, locked_ip: str) -> str:
    safe_logo = html.escape(logo_url or DEFAULT_LOGO_SVG)
    safe_origin = html.escape(origin)
    safe_token = html.escape(token)
    safe_ip = html.escape(locked_ip)
    return ("""<!DOCTYPE html>
<html lang="en">
<head>
<title>DeepSeek Enterprise — Admin Dashboard</title>
<link rel="icon" href="{safe_logo}"/>
{SHARED_HEAD_CSS_JS}
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      <img id="appLogo" src="{safe_logo}" alt="Logo"/>
      <div>
        <h1>DeepSeek Enterprise Control</h1>
        <small>IP-Locked Session: {safe_ip} • Auto-Failover Pool • REST API + MCP OAuth 2.0</small>
      </div>
    </div>
    <div class="top-actions">
      <span class="badge ok" id="jsReadyBadge">v2.1 • JS...</span>
      <span class="badge ok" id="ttlBadge">⏱ {max(1, expires_in_sec // 60)}m left</span>
      <button class="btn sm" onclick="toggleThemeCircular(this)">🌓 Theme</button>
      <button class="btn sm danger" onclick="revokePanel()">🔒 Lock & Revoke</button>
    </div>
  </div>

  <div class="grid4" id="poolStats">
    <div class="stat"><div class="k">Healthy Accounts</div><div class="v" id="stHealthy">-</div></div>
    <div class="stat"><div class="k">Cooldown / Errors</div><div class="v" id="stCool">-</div></div>
    <div class="stat"><div class="k">Total Requests</div><div class="v" id="stReqs">-</div></div>
    <div class="stat"><div class="k">Auto-Failovers</div><div class="v" id="stFail">-</div></div>
  </div>

  <div class="tabs">
    <button class="tab active" onclick="openTab('accounts', this)">⚡ Accounts Pool</button>
    <button class="tab" onclick="openTab('keys', this)">🔑 API Keys</button>
    <button class="tab" onclick="openTab('mcp', this)">🧩 MCP OAuth 2.0</button>
    <button class="tab" onclick="openTab('logs', this)">📜 Deep Logs</button>
    <button class="tab" onclick="openTab('backup', this)">🔐 Backup & Logo</button>
    <button class="tab" onclick="openTab('play', this)">🧪 Playground</button>
  </div>

  <!-- TAB 1: ACCOUNTS POOL -->
  <div id="tab-accounts" class="tab-pane">
    <div class="card">
      <h2>➕ Add Unlimited DeepSeek Account (Live-Verified on DeepSeek before Saving)</h2>
      <div class="chips">
        <button class="chip active" id="modeHosting" onclick="setAddMode('hosting')">🔗 Hosting /c/&lt;token&gt; URLs (Recommended)</button>
        <button class="chip" id="modeDirect" onclick="setAddMode('direct')">📋 Direct Paste (Cookies + Token)</button>
      </div>
      <div class="grid2" style="margin-top:10px;">
        <div><label>Account Label</label><input id="accLabel" placeholder="e.g. DS-Main-1"/></div>
        <div><label>Priority (lower = used first)</label><input id="accPrio" type="number" value="100"/></div>
      </div>
      <div id="hostingFields" class="grid2" style="margin-top:10px;">
        <div><label>Cookies Hosting URL (/c/&lt;token&gt;)</label><input id="accCookiesUrl" placeholder="https://host.shortz.workers.dev/c/..."/></div>
        <div><label>User Token / LocalStorage Hosting URL (/c/&lt;token&gt;)</label><input id="accTokenUrl" placeholder="https://host.shortz.workers.dev/c/..."/></div>
      </div>
      <div id="directFields" class="grid2 hidden" style="margin-top:10px;">
        <div><label>DeepSeek Cookies (J2TEAM JSON / Netscape / Cookie header)</label><textarea id="accCookiesRaw" placeholder="Paste cookies JSON or header..."></textarea></div>
        <div><label>DeepSeek USER_TOKEN (Raw token or localStorage JSON)</label><textarea id="accTokenRaw" placeholder="Paste userToken or localStorage dump..."></textarea></div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px;">
        <button class="btn" onclick="verifyAccountDraft()">🔍 Test Live on DeepSeek</button>
        <button class="btn primary" onclick="addAccount()">✅ Verify & Add to Pool</button>
        <button class="btn" onclick="verifyAllPool()">🔄 Sync & Verify All Pool</button>
      </div>
      <div id="verifyOutput" class="muted" style="margin-top:10px;"></div>
    </div>

    <div class="card">
      <h2>⚡ Active DeepSeek Pool</h2>
      <div id="accountsList" class="muted">Loading accounts...</div>
    </div>
  </div>

  <!-- TAB 2: API KEYS -->
  <div id="tab-keys" class="tab-pane hidden">
    <div class="card">
      <h2>🔑 Create Scoped Rate-Limited API Key (32-char ds_...)</h2>
      <div class="grid2">
        <div><label>Label</label><input id="keyLabel" placeholder="e.g. My App / Mobile Client"/></div>
        <div><label>Scopes (comma-separated)</label><input id="keyScopes" value="chat,search,reason,files,sessions,pool"/></div>
        <div><label>RPM Rate Limit (0 = Unlimited)</label><input id="keyRpm" type="number" value="0"/></div>
        <div><label>Expires in Days (0 = Never)</label><input id="keyDays" type="number" value="0"/></div>
      </div>
      <button class="btn primary" style="margin-top:12px;" onclick="createApiKey()">➕ Generate API Key</button>
      <div id="newKeyBox" class="hidden" style="margin-top:12px;"></div>
    </div>
    <div class="card">
      <h2>📋 Existing API Keys (Master API_TOKEN is always Unlimited)</h2>
      <div id="keysList" class="muted">Loading keys...</div>
    </div>
  </div>

  <!-- TAB 3: MCP OAUTH 2.0 -->
  <div id="tab-mcp" class="tab-pane hidden">
    <div class="card">
      <h2>🧩 MCP Streamable HTTP + OAuth 2.0 Endpoints</h2>
      <div class="copy-box"><code>{safe_origin}/mcp</code><button class="btn sm" onclick="copyText('{safe_origin}/mcp', this)">Copy</button></div>
      <div class="copy-box"><code>{safe_origin}/.well-known/oauth-authorization-server</code><button class="btn sm" onclick="copyText('{safe_origin}/.well-known/oauth-authorization-server', this)">Copy</button></div>
      <div class="copy-box"><code>{safe_origin}/oauth/token</code><button class="btn sm" onclick="copyText('{safe_origin}/oauth/token', this)">Copy</button></div>
    </div>
    <div class="card">
      <h2>➕ Create MCP OAuth 2.0 Client</h2>
      <div class="grid2">
        <div><label>Client Name</label><input id="mcpName" placeholder="e.g. Claude / Cursor / Custom Agent"/></div>
        <div><label>Scopes</label><input id="mcpScopes" value="mcp,chat,search,reason,sessions,pool"/></div>
        <div><label>RPM Rate Limit (0 = Unlimited)</label><input id="mcpRpm" type="number" value="0"/></div>
      </div>
      <button class="btn primary" style="margin-top:12px;" onclick="createMcpClient()">➕ Create OAuth Client</button>
      <div id="newMcpBox" class="hidden" style="margin-top:12px;"></div>
    </div>
    <div class="card">
      <h2>📋 Registered OAuth 2.0 Clients</h2>
      <div id="mcpList" class="muted">Loading clients...</div>
    </div>
  </div>

  <!-- TAB 4: DEEP LOGS -->
  <div id="tab-logs" class="tab-pane hidden">
    <div class="card">
      <h2>📜 Advanced Deep Audit Logs (<span id="logCount">0</span>)</h2>
      <div class="chips" id="timePresets">
        <button class="chip active" onclick="setLogTime(0, this)">All Time</button>
        <button class="chip" onclick="setLogTime(900, this)">15m</button>
        <button class="chip" onclick="setLogTime(3600, this)">1h</button>
        <button class="chip" onclick="setLogTime(21600, this)">6h</button>
        <button class="chip" onclick="setLogTime(86400, this)">24h</button>
        <button class="chip" onclick="setLogTime(604800, this)">7d</button>
      </div>
      <div class="chips" id="catChips">
        <button class="chip active" onclick="setLogCat('ALL', this)">ALL</button>
        <button class="chip" onclick="setLogCat('POOL', this)">POOL</button>
        <button class="chip" onclick="setLogCat('CHAT', this)">CHAT</button>
        <button class="chip" onclick="setLogCat('API', this)">API</button>
        <button class="chip" onclick="setLogCat('MCP', this)">MCP</button>
        <button class="chip" onclick="setLogCat('AUTH', this)">AUTH</button>
        <button class="chip" onclick="setLogCat('SECURITY', this)">SECURITY</button>
        <button class="chip" onclick="setLogCat('SYSTEM', this)">SYSTEM</button>
      </div>
      <div class="grid2" style="margin-top:8px;">
        <div><label>Search</label><input id="logSearch" placeholder="Filter message or metadata..." oninput="debouncedLoadLogs()"/></div>
        <div><label>Severity</label><select id="logSev" onchange="loadLogs()"><option>ALL</option><option>INFO</option><option>WARN</option><option>ERROR</option><option>CRITICAL</option></select></div>
        <div><label>From (optional)</label><input id="logFrom" type="datetime-local" onchange="loadLogs()"/></div>
        <div><label>To (optional)</label><input id="logTo" type="datetime-local" onchange="loadLogs()"/></div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;">
        <button class="btn sm" onclick="loadLogs()">🔄 Refresh</button>
        <button class="btn sm" id="autoRefBtn" onclick="toggleAutoLogs()">⏱ Auto-Refresh: OFF</button>
        <button class="btn sm" onclick="copyFilteredLogs(this)">📋 Copy Filtered</button>
        <button class="btn sm" onclick="downloadFilteredLogs('txt')">⬇ .txt</button>
        <button class="btn sm" onclick="downloadFilteredLogs('json')">⬇ .json</button>
        <button class="btn sm danger" onclick="clearLogs()">🗑 Clear</button>
      </div>
      <div id="logsContainer" style="margin-top:12px;max-height:480px;overflow-y:auto;"></div>
    </div>
  </div>

  <!-- TAB 5: BACKUP & SETTINGS -->
  <div id="tab-backup" class="tab-pane hidden">
    <div class="card">
      <h2>🎨 Custom App Logo URL</h2>
      <div class="grid2">
        <div><label>Direct Image URL (updates Dashboard, Favicon & MCP serverInfo.icons)</label><input id="logoUrlInput" value="{safe_logo}"/></div>
      </div>
      <button class="btn primary" style="margin-top:10px;" onclick="saveLogo()">💾 Save Logo</button>
    </div>
    <div class="grid2">
      <div class="card">
        <h2>⬇ Export AES-256-GCM Encrypted DB</h2>
        <label>Encryption Password (min 6 chars)</label>
        <input id="expPwd" type="password" placeholder="Enter backup password..."/>
        <button class="btn primary" style="margin-top:10px;" onclick="exportDb()">🔐 Download Encrypted Backup</button>
      </div>
      <div class="card">
        <h2>⬆ Import AES-256-GCM Encrypted DB</h2>
        <label>Backup File (.enc.json)</label>
        <input id="impFile" type="file" accept=".json"/>
        <label style="margin-top:8px;">Original Export Password</label>
        <input id="impPwd" type="password" placeholder="Enter original password..."/>
        <button class="btn primary" style="margin-top:10px;" onclick="importDb()">♻️ Atomic Restore DB</button>
      </div>
    </div>
  </div>

  <!-- TAB 6: PLAYGROUND -->
  <div id="tab-play" class="tab-pane hidden">
    <div class="card">
      <h2>🧪 Live DeepSeek Pool Playground</h2>
      <label>Prompt</label>
      <textarea id="pgPrompt" placeholder="Ask DeepSeek anything..."></textarea>
      <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-top:10px;">
        <label style="display:inline-flex;align-items:center;gap:6px;margin:0;"><input id="pgThink" type="checkbox" checked style="width:auto;"/> 🧠 DeepThink R1</label>
        <label style="display:inline-flex;align-items:center;gap:6px;margin:0;"><input id="pgSearch" type="checkbox" style="width:auto;"/> 🌐 Web Search</label>
        <button class="btn primary" onclick="runPlayground()">⚡ Send Prompt</button>
      </div>
      <div id="pgOut" style="margin-top:12px;"></div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>

<script>
const PANEL_TOKEN = "{safe_token}";
const API_BASE = "/panel-api/" + PANEL_TOKEN;
let addMode = "hosting";
let logTimeSec = 0;
let logCat = "ALL";
let currentLogs = [];
let autoLogTimer = null;
let searchTimer = null;

async function api(path, opts) {
  const res = await fetch(API_BASE + path, Object.assign({headers: {"Content-Type": "application/json"}}, opts || {}));
  const txt = await res.text();
  let data = {};
  try { data = JSON.parse(txt); } catch(_) { data = {error: txt}; }
  if (!res.ok) throw new Error(data.detail || data.error || ("HTTP " + res.status));
  return data;
}

function openTab(name, btn) {
  document.querySelectorAll('.tab-pane').forEach(p => p.classList.add('hidden'));
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + name).classList.remove('hidden');
  if (btn) btn.classList.add('active');
  if (name === 'accounts') loadAccounts();
  if (name === 'keys') loadKeys();
  if (name === 'mcp') loadMcp();
  if (name === 'logs') loadLogs();
}

function setAddMode(m) {
  addMode = m;
  document.getElementById('modeHosting').classList.toggle('active', m === 'hosting');
  document.getElementById('modeDirect').classList.toggle('active', m === 'direct');
  document.getElementById('hostingFields').classList.toggle('hidden', m !== 'hosting');
  document.getElementById('directFields').classList.toggle('hidden', m !== 'direct');
}

function collectAccountForm() {
  return {
    label: document.getElementById('accLabel').value.trim() || ('DS-' + Math.floor(Date.now()/1000)%10000),
    priority: parseInt(document.getElementById('accPrio').value || '100', 10),
    source_type: addMode,
    cookies_url: document.getElementById('accCookiesUrl').value.trim(),
    token_url: document.getElementById('accTokenUrl').value.trim(),
    cookies_raw: document.getElementById('accCookiesRaw').value.trim(),
    token_raw: document.getElementById('accTokenRaw').value.trim(),
  };
}

async function verifyAccountDraft() {
  const out = document.getElementById('verifyOutput');
  out.innerHTML = '🔍 Testing live against chat.deepseek.com...';
  try {
    const r = await api('/accounts/verify', {method: 'POST', body: JSON.stringify(collectAccountForm())});
    out.innerHTML = `<span class="badge ok">✅ VALID: ${escHtml(r.account)} • ${r.latency_ms}ms • Cookies: ${r.cookies_count}</span>`;
    showToast('Live verification passed!');
  } catch(e) {
    out.innerHTML = `<span class="badge err">❌ FAILED: ${escHtml(e.message)}</span>`;
    showToast(e.message, true);
  }
}

async function addAccount() {
  const out = document.getElementById('verifyOutput');
  out.innerHTML = '🔍 Verifying live & saving encrypted...';
  try {
    const r = await api('/accounts', {method: 'POST', body: JSON.stringify(collectAccountForm())});
    out.innerHTML = `<span class="badge ok">✅ Added & Verified: ${escHtml(r.label)} (${escHtml(r.account)}) in ${r.latency_ms}ms</span>`;
    document.getElementById('accLabel').value = '';
    document.getElementById('accCookiesUrl').value = '';
    document.getElementById('accTokenUrl').value = '';
    document.getElementById('accCookiesRaw').value = '';
    document.getElementById('accTokenRaw').value = '';
    showToast('Account verified & added!');
    loadAccounts();
  } catch(e) {
    out.innerHTML = `<span class="badge err">❌ Rejected: ${escHtml(e.message)}</span>`;
    showToast(e.message, true);
  }
}

async function verifyAllPool() {
  showToast('Verifying entire pool...');
  try {
    await api('/accounts/verify-all', {method: 'POST'});
    showToast('Pool verification complete!');
    loadAccounts();
  } catch(e) { showToast(e.message, true); }
}

async function loadAccounts() {
  try {
    const s = await api('/accounts');
    document.getElementById('stHealthy').textContent = s.healthy + ' / ' + s.total;
    document.getElementById('stCool').textContent = s.cooldown + ' / ' + s.errors;
    document.getElementById('stReqs').textContent = s.total_requests;
    document.getElementById('stFail').textContent = s.total_failovers;
    const box = document.getElementById('accountsList');
    if (!s.accounts.length) { box.innerHTML = '<div class="muted">No accounts in pool yet. Add one above!</div>'; return; }
    const now = Date.now() / 1000;
    box.innerHTML = s.accounts.map(a => {
      const inCd = a.cooldown_until > now;
      const bCls = !a.enabled ? '' : (inCd ? 'warn' : (a.status === 'healthy' ? 'ok' : 'err'));
      const bTxt = !a.enabled ? 'DISABLED' : (inCd ? ('COOLDOWN ' + Math.ceil((a.cooldown_until-now)/60) + 'm') : a.status.toUpperCase());
      return `<div class="list-item">
        <div>
          <strong>${escHtml(a.label)}</strong> <span class="badge ${bCls}">${bTxt}</span>
          <span class="badge">${a.source_type === 'hosting' ? '🔗 Hosting URL' : '📋 Direct'}</span>
          <div class="muted" style="margin-top:4px;">Account: <code>${escHtml(a.account_email || 'unverified')}</code> • Priority: ${a.priority} • Reqs: ${a.total_requests} • Errs: ${a.total_errors}</div>
          ${a.last_error ? `<div class="muted" style="color:var(--err);margin-top:3px;">Last error: ${escHtml(a.last_error)}</div>` : ''}
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <button class="btn sm" onclick="syncAccount(${a.id})">🔄 Verify/Sync</button>
          <button class="btn sm" onclick="toggleAccount(${a.id}, ${!a.enabled})">${a.enabled ? '⏸ Disable' : '▶ Enable'}</button>
          <button class="btn sm danger" onclick="deleteAccount(${a.id})">🗑 Delete</button>
        </div>
      </div>`;
    }).join('');
  } catch(e) { showToast(e.message, true); }
}

async function syncAccount(id) { showToast('Syncing & verifying...'); try { const r = await api('/accounts/'+id+'/sync', {method:'POST'}); showToast(r.ok ? 'Verified healthy!' : ('Failed: '+r.error), !r.ok); loadAccounts(); } catch(e){ showToast(e.message, true); } }
async function toggleAccount(id, en) { try { await api('/accounts/'+id, {method:'PATCH', body: JSON.stringify({enabled: en, cooldown_until: 0})}); loadAccounts(); } catch(e){ showToast(e.message, true); } }
async function deleteAccount(id) { if (!confirm('Delete this DeepSeek account?')) return; try { await api('/accounts/'+id, {method:'DELETE'}); loadAccounts(); showToast('Deleted'); } catch(e){ showToast(e.message, true); } }

// API KEYS
async function createApiKey() {
  try {
    const r = await api('/keys', {method:'POST', body: JSON.stringify({
      label: document.getElementById('keyLabel').value.trim() || 'API Key',
      scopes: document.getElementById('keyScopes').value.trim(),
      rpm_limit: parseInt(document.getElementById('keyRpm').value||'0', 10),
      expires_days: parseInt(document.getElementById('keyDays').value||'0', 10),
    })});
    const b = document.getElementById('newKeyBox');
    b.classList.remove('hidden');
    b.innerHTML = `<div class="copy-box"><code>${escHtml(r.api_key)}</code><button class="btn sm primary" onclick="copyText('${escHtml(r.api_key)}', this)">Copy Key</button></div><div class="muted">Save this key now — only its prefix is shown later.</div>`;
    loadKeys();
  } catch(e){ showToast(e.message, true); }
}

async function loadKeys() {
  try {
    const rows = await api('/keys');
    const box = document.getElementById('keysList');
    if (!rows.length) { box.innerHTML = '<div class="muted">No scoped API keys created yet.</div>'; return; }
    box.innerHTML = rows.map(k => `<div class="list-item">
      <div>
        <strong>${escHtml(k.label)}</strong> <span class="badge ${k.enabled?'ok':'err'}">${k.enabled?'ACTIVE':'DISABLED'}</span>
        <div class="muted" style="margin-top:4px;">Prefix: <code>${escHtml(k.key_prefix)}</code> • RPM: ${k.rpm_limit || 'Unlimited'} • Reqs: ${k.request_count} • Scopes: ${escHtml(k.scopes)}</div>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">
        <button class="btn sm" onclick="editKey(${k.id}, '${escHtml(k.label)}', '${escHtml(k.scopes)}', ${k.rpm_limit})">✏️ Edit</button>
        <button class="btn sm" onclick="toggleKey(${k.id}, ${!k.enabled})">${k.enabled?'Disable':'Enable'}</button>
        <button class="btn sm danger" onclick="deleteKey(${k.id})">Revoke</button>
      </div>
    </div>`).join('');
  } catch(e){ showToast(e.message, true); }
}
async function editKey(id, lbl, sc, rpm) {
  const nl = prompt('Label:', lbl); if (nl === null) return;
  const ns = prompt('Scopes:', sc); if (ns === null) return;
  const nr = prompt('RPM Limit (0 = Unlimited):', String(rpm)); if (nr === null) return;
  try { await api('/keys/'+id, {method:'PATCH', body: JSON.stringify({label:nl, scopes:ns, rpm_limit:parseInt(nr||'0',10)})}); loadKeys(); showToast('Key updated'); } catch(e){ showToast(e.message, true); }
}
async function toggleKey(id, en) { try { await api('/keys/'+id, {method:'PATCH', body: JSON.stringify({enabled:en})}); loadKeys(); } catch(e){ showToast(e.message, true); } }
async function deleteKey(id) { if (!confirm('Revoke API key?')) return; try { await api('/keys/'+id, {method:'DELETE'}); loadKeys(); } catch(e){ showToast(e.message, true); } }

// MCP OAUTH
async function createMcpClient() {
  try {
    const r = await api('/mcp-clients', {method:'POST', body: JSON.stringify({
      name: document.getElementById('mcpName').value.trim() || 'MCP Client',
      scopes: document.getElementById('mcpScopes').value.trim(),
      rpm_limit: parseInt(document.getElementById('mcpRpm').value||'0', 10),
    })});
    const b = document.getElementById('newMcpBox');
    b.classList.remove('hidden');
    b.innerHTML = `<div class="copy-box"><code>Client ID: ${escHtml(r.client_id)}</code><button class="btn sm" onclick="copyText('${escHtml(r.client_id)}', this)">Copy ID</button></div>
      <div class="copy-box"><code>Client Secret: ${escHtml(r.client_secret)}</code><button class="btn sm primary" onclick="copyText('${escHtml(r.client_secret)}', this)">Copy Secret</button></div>`;
    loadMcp();
  } catch(e){ showToast(e.message, true); }
}
async function loadMcp() {
  try {
    const rows = await api('/mcp-clients');
    const box = document.getElementById('mcpList');
    if (!rows.length) { box.innerHTML = '<div class="muted">No OAuth clients yet.</div>'; return; }
    box.innerHTML = rows.map(c => `<div class="list-item">
      <div>
        <strong>${escHtml(c.name)}</strong> <span class="badge ${c.enabled?'ok':'err'}">${c.enabled?'ACTIVE':'DISABLED'}</span>
        <div class="muted" style="margin-top:4px;">Client ID: <code>${escHtml(c.client_id)}</code> • RPM: ${c.rpm_limit||'Unlimited'} • Reqs: ${c.request_count}</div>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">
        <button class="btn sm" onclick="copyText('${escHtml(c.client_id)}', this)">Copy ID</button>
        <button class="btn sm" onclick="editMcp(${c.id}, '${escHtml(c.name)}', '${escHtml(c.scopes)}', ${c.rpm_limit})">✏️ Edit</button>
        <button class="btn sm" onclick="toggleMcp(${c.id}, ${!c.enabled})">${c.enabled?'Disable':'Enable'}</button>
        <button class="btn sm danger" onclick="deleteMcp(${c.id})">Revoke</button>
      </div>
    </div>`).join('');
  } catch(e){ showToast(e.message, true); }
}
async function editMcp(id, n, sc, rpm) {
  const nn = prompt('Name:', n); if (nn === null) return;
  const ns = prompt('Scopes:', sc); if (ns === null) return;
  const nr = prompt('RPM (0=Unlimited):', String(rpm)); if (nr === null) return;
  try { await api('/mcp-clients/'+id, {method:'PATCH', body: JSON.stringify({name:nn, scopes:ns, rpm_limit:parseInt(nr||'0',10)})}); loadMcp(); showToast('Updated'); } catch(e){ showToast(e.message, true); }
}
async function toggleMcp(id, en) { try { await api('/mcp-clients/'+id, {method:'PATCH', body: JSON.stringify({enabled:en})}); loadMcp(); } catch(e){ showToast(e.message, true); } }
async function deleteMcp(id) { if (!confirm('Revoke OAuth client?')) return; try { await api('/mcp-clients/'+id, {method:'DELETE'}); loadMcp(); } catch(e){ showToast(e.message, true); } }

// DEEP LOGS
function setLogTime(sec, btn) {
  logTimeSec = sec;
  document.querySelectorAll('#timePresets .chip').forEach(c => c.classList.remove('active'));
  if (btn) btn.classList.add('active');
  loadLogs();
}
function setLogCat(cat, btn) {
  logCat = cat;
  document.querySelectorAll('#catChips .chip').forEach(c => c.classList.remove('active'));
  if (btn) btn.classList.add('active');
  loadLogs();
}
function debouncedLoadLogs() { clearTimeout(searchTimer); searchTimer = setTimeout(loadLogs, 300); }
async function loadLogs() {
  const qs = new URLSearchParams();
  const fromVal = document.getElementById('logFrom').value;
  const toVal = document.getElementById('logTo').value;
  if (fromVal) qs.set('since_ts', String(new Date(fromVal).getTime()/1000));
  else if (logTimeSec > 0) qs.set('since_ts', String(Date.now()/1000 - logTimeSec));
  if (toVal) qs.set('until_ts', String(new Date(toVal).getTime()/1000));
  if (logCat !== 'ALL') qs.set('category', logCat);
  const sev = document.getElementById('logSev').value;
  if (sev !== 'ALL') qs.set('severity', sev);
  const q = document.getElementById('logSearch').value.trim();
  if (q) qs.set('search', q);
  try {
    currentLogs = await api('/logs?' + qs.toString());
    document.getElementById('logCount').textContent = currentLogs.length;
    const box = document.getElementById('logsContainer');
    if (!currentLogs.length) { box.innerHTML = '<div class="muted">No matching logs.</div>'; return; }
    box.innerHTML = currentLogs.map(l => {
      const dt = new Date(l.ts * 1000).toLocaleString();
      const sCls = l.severity === 'ERROR' || l.severity === 'CRITICAL' ? 'err' : (l.severity === 'WARN' ? 'warn' : 'ok');
      const lineTxt = `[${dt}] [${l.category}] [${l.severity}] ${l.message}`;
      return `<div class="list-item" style="padding:9px 12px;">
        <div style="flex:1;min-width:220px;">
          <span class="badge">${escHtml(l.category)}</span> <span class="badge ${sCls}">${escHtml(l.severity)}</span>
          <span class="muted" style="margin-left:6px;">${escHtml(dt)}</span>
          <div style="margin-top:4px;font-size:0.83rem;word-break:break-word;">${escHtml(l.message)}</div>
        </div>
        <button class="btn sm" onclick='copyText(${JSON.stringify(lineTxt)}, this)'>Copy</button>
      </div>`;
    }).join('');
  } catch(e){ showToast(e.message, true); }
}
function toggleAutoLogs() {
  const btn = document.getElementById('autoRefBtn');
  if (autoLogTimer) { clearInterval(autoLogTimer); autoLogTimer = null; btn.textContent = '⏱ Auto-Refresh: OFF'; }
  else { autoLogTimer = setInterval(loadLogs, 5000); btn.textContent = '⏱ Auto-Refresh: ON (5s)'; loadLogs(); }
}
function copyFilteredLogs(btn) {
  const txt = currentLogs.map(l => `[${new Date(l.ts*1000).toISOString()}] [${l.category}] [${l.severity}] ${l.message}`).join('\\n');
  copyText(txt, btn);
}
function downloadFilteredLogs(fmt) {
  const data = fmt === 'json'
    ? JSON.stringify(currentLogs, null, 2)
    : currentLogs.map(l => `[${new Date(l.ts*1000).toISOString()}] [${l.category}] [${l.severity}] ${l.message} ${l.meta_json||''}`).join('\\n');
  const blob = new Blob([data], {type: fmt === 'json' ? 'application/json' : 'text/plain'});
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'deepseek_logs.' + fmt; a.click();
}
async function clearLogs() { if (!confirm('Clear all audit logs?')) return; await api('/logs', {method:'DELETE'}); loadLogs(); showToast('Logs cleared'); }

// BACKUP & LOGO
async function saveLogo() {
  const u = document.getElementById('logoUrlInput').value.trim();
  await api('/settings/logo', {method:'POST', body: JSON.stringify({logo_url: u})});
  if (u) document.getElementById('appLogo').src = u;
  showToast('Logo updated!');
}
async function exportDb() {
  const pwd = document.getElementById('expPwd').value;
  if (pwd.length < 6) return showToast('Password must be at least 6 chars', true);
  try {
    const env = await api('/backup/export', {method:'POST', body: JSON.stringify({password: pwd})});
    const blob = new Blob([JSON.stringify(env, null, 2)], {type: 'application/json'});
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'deepseek_backup.enc.json'; a.click();
    showToast('Encrypted backup downloaded!');
  } catch(e){ showToast(e.message, true); }
}
async function importDb() {
  const f = document.getElementById('impFile').files[0];
  const pwd = document.getElementById('impPwd').value;
  if (!f || !pwd) return showToast('Select backup file and enter password', true);
  try {
    const env = JSON.parse(await f.text());
    const r = await api('/backup/import', {method:'POST', body: JSON.stringify({password: pwd, envelope: env})});
    showToast('Restored! Accounts: ' + r.accounts + ', Keys: ' + r.api_keys);
    loadAccounts();
  } catch(e){ showToast('Import failed: ' + e.message, true); }
}

// PLAYGROUND
async function runPlayground() {
  const prompt = document.getElementById('pgPrompt').value.trim();
  if (!prompt) return;
  const out = document.getElementById('pgOut');
  out.innerHTML = '⚡ Generating with DeepSeek pool...';
  try {
    const r = await api('/playground', {method:'POST', body: JSON.stringify({
      prompt,
      thinking_enabled: document.getElementById('pgThink').checked,
      search_enabled: document.getElementById('pgSearch').checked,
    })});
    let htmlStr = `<div class="badge ok">⚡ Account: ${escHtml(r.account_used)} • Session: ${escHtml(r.session_id)}</div>`;
    if (r.thinking) htmlStr += `<details style="margin-top:8px;"><summary class="muted" style="cursor:pointer;">🧠 DeepThink Trace</summary><pre class="code">${escHtml(r.thinking)}</pre></details>`;
    htmlStr += `<pre class="code">${escHtml(r.content)}</pre>`;
    htmlStr += `<button class="btn sm" onclick='copyText(${JSON.stringify(r.content)}, this)'>📋 Copy Response</button>`;
    out.innerHTML = htmlStr;
  } catch(e){ out.innerHTML = `<span class="badge err">❌ ${escHtml(e.message)}</span>`; }
}

async function revokePanel() {
  if (!confirm('Lock and revoke this Admin Panel link immediately?')) return;
  await api('/revoke', {method:'POST'});
  document.body.innerHTML = '<div style="padding:40px;text-align:center;font-family:sans-serif;">🔒 Panel link revoked. Run /admin in Telegram for a new 60m link.</div>';
}

var jb = document.getElementById('jsReadyBadge'); if (jb) jb.textContent = 'v2.1 • Ready';
loadAccounts();
</script>
</body>
</html>""".replace("{safe_logo}", safe_logo).replace("{safe_origin}", safe_origin).replace("{safe_token}", safe_token).replace("{safe_ip}", safe_ip).replace("{SHARED_HEAD_CSS_JS}", SHARED_HEAD_CSS_JS).replace("{max(1, expires_in_sec // 60)}", str(max(1, expires_in_sec // 60))))


def render_api_docs_html(origin: str, logo_url: str, expires_in_sec: int) -> str:
    o = html.escape(origin)
    safe_logo = html.escape(logo_url or DEFAULT_LOGO_SVG)
    curl_openai = (
        f'curl -X POST "{origin}/v1/chat/completions" \\\n'
        '  -H "Authorization: Bearer YOUR_API_TOKEN_OR_DS_KEY" \\\n'
        '  -H "Content-Type: application/json" \\\n'
        '  -d \'{"model":"deepseek-reasoner-search","messages":[{"role":"user","content":"Latest AI news?"}],"stream":false}\''
    )
    curl_native = (
        f'curl -X POST "{origin}/api/v1/chat" \\\n'
        '  -H "Authorization: Bearer YOUR_API_TOKEN_OR_DS_KEY" \\\n'
        '  -H "Content-Type: application/json" \\\n'
        '  -d \'{"prompt":"Explain quantum tunneling","thinking_enabled":true,"search_enabled":true,"stream":false}\''
    )
    return ("""<!DOCTYPE html>
<html lang="en"><head><title>DeepSeek Enterprise — REST API Docs</title><link rel="icon" href="{safe_logo}"/>{SHARED_HEAD_CSS_JS}</head>
<body><div class="wrap">
  <div class="topbar">
    <div class="brand"><img src="{safe_logo}"/><div><h1>DeepSeek Enterprise REST API</h1><small>IP-Locked Ephemeral Docs • Expires in {max(1, expires_in_sec//60)}m</small></div></div>
    <button class="btn sm" onclick="toggleThemeCircular(this)">🌓 Theme</button>
  </div>
  <div class="card">
    <h2>OpenAI-Compatible Endpoints</h2>
    <div class="copy-box"><code>GET {o}/v1/models</code><button class="btn sm" onclick="copyText('{o}/v1/models', this)">Copy</button></div>
    <div class="copy-box"><code>POST {o}/v1/chat/completions</code><button class="btn sm" onclick="copyText('{o}/v1/chat/completions', this)">Copy</button></div>
    <div class="muted">Models: <code>deepseek-chat</code>, <code>deepseek-reasoner</code> (R1), <code>deepseek-chat-search</code>, <code>deepseek-reasoner-search</code> (R1 + Web Search). Supports SSE <code>stream: true</code> &amp; multi-turn <code>session_id</code>.</div>
    <pre class="code">{html.escape(curl_openai)}</pre>
    <button class="btn sm" onclick='copyText({curl_openai!r}, this)'>Copy cURL</button>
  </div>
  <div class="card">
    <h2>Native Advanced DeepSeek Endpoints (/api/v1/*)</h2>
    <div class="copy-box"><code>POST {o}/api/v1/chat</code><button class="btn sm" onclick="copyText('{o}/api/v1/chat', this)">Copy</button></div>
    <div class="copy-box"><code>POST {o}/api/v1/sessions</code><button class="btn sm" onclick="copyText('{o}/api/v1/sessions', this)">Copy</button></div>
    <div class="copy-box"><code>DELETE {o}/api/v1/sessions/{session_id}</code><button class="btn sm" onclick="copyText('{o}/api/v1/sessions/', this)">Copy</button></div>
    <div class="copy-box"><code>POST {o}/api/v1/stop</code><button class="btn sm" onclick="copyText('{o}/api/v1/stop', this)">Copy</button></div>
    <div class="copy-box"><code>POST {o}/api/v1/files/upload</code><button class="btn sm" onclick="copyText('{o}/api/v1/files/upload', this)">Copy</button></div>
    <div class="copy-box"><code>GET {o}/api/v1/pool/status</code><button class="btn sm" onclick="copyText('{o}/api/v1/pool/status', this)">Copy</button></div>
    <div class="copy-box"><code>POST {o}/api/v1/pool/verify-all</code><button class="btn sm" onclick="copyText('{o}/api/v1/pool/verify-all', this)">Copy</button></div>
    <pre class="code">{html.escape(curl_native)}</pre>
    <button class="btn sm" onclick='copyText({curl_native!r}, this)'>Copy cURL</button>
  </div>
</div><div class="toast" id="toast"></div></body></html>""".replace("{o}", o).replace("{safe_logo}", safe_logo).replace("{SHARED_HEAD_CSS_JS}", SHARED_HEAD_CSS_JS).replace("{max(1, expires_in_sec//60)}", str(max(1, expires_in_sec // 60))).replace("{html.escape(curl_openai)}", html.escape(curl_openai)).replace("{html.escape(curl_native)}", html.escape(curl_native)).replace("{curl_openai!r}", repr(curl_openai)).replace("{curl_native!r}", repr(curl_native)))


def render_mcp_docs_html(origin: str, logo_url: str, expires_in_sec: int) -> str:
    o = html.escape(origin)
    safe_logo = html.escape(logo_url or DEFAULT_LOGO_SVG)
    oauth_curl = (
        f'curl -X POST "{origin}/oauth/token" \\\n'
        '  -H "Content-Type: application/json" \\\n'
        '  -d \'{"grant_type":"client_credentials","client_id":"ds_cid_...","client_secret":"ds_csec_..."}\''
    )
    return ("""<!DOCTYPE html>
<html lang="en"><head><title>DeepSeek Enterprise — MCP OAuth 2.0 Docs</title><link rel="icon" href="{safe_logo}"/>{SHARED_HEAD_CSS_JS}</head>
<body><div class="wrap">
  <div class="topbar">
    <div class="brand"><img src="{safe_logo}"/><div><h1>DeepSeek Enterprise MCP Server</h1><small>Streamable HTTP JSON-RPC 2.0 + OAuth 2.0 • Expires in {max(1, expires_in_sec//60)}m</small></div></div>
    <button class="btn sm" onclick="toggleThemeCircular(this)">🌓 Theme</button>
  </div>
  <div class="card">
    <h2>MCP &amp; OAuth 2.0 Discovery URLs</h2>
    <div class="copy-box"><code>{o}/mcp</code><button class="btn sm" onclick="copyText('{o}/mcp', this)">Copy</button></div>
    <div class="copy-box"><code>{o}/.well-known/oauth-authorization-server</code><button class="btn sm" onclick="copyText('{o}/.well-known/oauth-authorization-server', this)">Copy</button></div>
    <div class="copy-box"><code>{o}/.well-known/oauth-protected-resource</code><button class="btn sm" onclick="copyText('{o}/.well-known/oauth-protected-resource', this)">Copy</button></div>
    <div class="copy-box"><code>{o}/oauth/token</code><button class="btn sm" onclick="copyText('{o}/oauth/token', this)">Copy</button></div>
    <pre class="code">{html.escape(oauth_curl)}</pre>
    <button class="btn sm" onclick='copyText({oauth_curl!r}, this)'>Copy OAuth cURL</button>
  </div>
  <div class="card">
    <h2>Available MCP Tools</h2>
    <div class="list-item"><div><strong>deepseek_chat</strong><div class="muted">Full multi-turn chat with optional DeepThink R1 &amp; Web Search + auto-failover.</div></div></div>
    <div class="list-item"><div><strong>deepseek_search</strong><div class="muted">Live web-search-enabled research query returning answer + structured clickable citations.</div></div></div>
    <div class="list-item"><div><strong>deepseek_reason</strong><div class="muted">DeepSeek R1 deep reasoning returning both thinking trace &amp; final answer.</div></div></div>
    <div class="list-item"><div><strong>deepseek_new_session / deepseek_delete_session</strong><div class="muted">Manage persistent multi-turn DeepSeek chat sessions.</div></div></div>
    <div class="list-item"><div><strong>deepseek_pool_status</strong><div class="muted">Live health, active/cooldown counts, and failover metrics of the DeepSeek account pool.</div></div></div>
  </div>
</div><div class="toast" id="toast"></div></body></html>""".replace("{o}", o).replace("{safe_logo}", safe_logo).replace("{SHARED_HEAD_CSS_JS}", SHARED_HEAD_CSS_JS).replace("{max(1, expires_in_sec//60)}", str(max(1, expires_in_sec // 60))).replace("{html.escape(oauth_curl)}", html.escape(oauth_curl)).replace("{oauth_curl!r}", repr(oauth_curl)))


def render_logs_page_html(token: str, origin: str, logo_url: str, expires_in_sec: int) -> str:
    safe_logo = html.escape(logo_url or DEFAULT_LOGO_SVG)
    safe_token = html.escape(token)
    return ("""<!DOCTYPE html>
<html lang="en"><head><title>DeepSeek Enterprise — Live Deep Logs</title><link rel="icon" href="{safe_logo}"/>{SHARED_HEAD_CSS_JS}</head>
<body><div class="wrap">
  <div class="topbar">
    <div class="brand"><img src="{safe_logo}"/><div><h1>Live Deep Audit Logs</h1><small>2-Minute IP-Locked Stream • Secrets Redacted</small></div></div>
    <div class="top-actions">
      <span class="badge ok">⏱ {max(1, expires_in_sec)}s left</span>
      <button class="btn sm" onclick="toggleThemeCircular(this)">🌓 Theme</button>
    </div>
  </div>
  <div class="card">
    <div class="chips" id="catChips">
      <button class="chip active" onclick="setCat('ALL',this)">ALL</button>
      <button class="chip" onclick="setCat('POOL',this)">POOL</button>
      <button class="chip" onclick="setCat('CHAT',this)">CHAT</button>
      <button class="chip" onclick="setCat('API',this)">API</button>
      <button class="chip" onclick="setCat('MCP',this)">MCP</button>
      <button class="chip" onclick="setCat('AUTH',this)">AUTH</button>
      <button class="chip" onclick="setCat('SECURITY',this)">SECURITY</button>
    </div>
    <div class="grid2">
      <div><label>Search</label><input id="q" oninput="load()" placeholder="Filter logs..."/></div>
      <div><label>Severity</label><select id="sev" onchange="load()"><option>ALL</option><option>INFO</option><option>WARN</option><option>ERROR</option><option>CRITICAL</option></select></div>
    </div>
    <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap;">
      <button class="btn sm" onclick="load()">🔄 Refresh</button>
      <button class="btn sm" onclick="copyAll(this)">📋 Copy Filtered</button>
      <button class="btn sm" onclick="dl('txt')">⬇ .txt</button>
      <button class="btn sm" onclick="dl('json')">⬇ .json</button>
    </div>
    <div id="box" style="margin-top:12px;"></div>
  </div>
</div><div class="toast" id="toast"></div>
<script>
let cat='ALL', rows=[];
function setCat(c,b){ cat=c; document.querySelectorAll('#catChips .chip').forEach(x=>x.classList.remove('active')); b.classList.add('active'); load(); }
async function load(){
  const qs = new URLSearchParams();
  if(cat!=='ALL') qs.set('category', cat);
  const s=document.getElementById('sev').value; if(s!=='ALL') qs.set('severity', s);
  const q=document.getElementById('q').value.trim(); if(q) qs.set('search', q);
  const r = await fetch('/logs-api/{safe_token}?'+qs.toString());
  if(!r.ok){ document.getElementById('box').innerHTML='<div class="badge err">Session expired or locked.</div>'; return; }
  rows = await r.json();
  document.getElementById('box').innerHTML = rows.map(l=>`<div class="list-item" style="padding:8px 12px;"><div><span class="badge">${escHtml(l.category)}</span> <span class="badge">${escHtml(l.severity)}</span> <span class="muted">${new Date(l.ts*1000).toLocaleString()}</span><div style="margin-top:4px;font-size:.83rem;">${escHtml(l.message)}</div></div></div>`).join('') || '<div class="muted">No logs found.</div>';
}
function copyAll(b){ copyText(rows.map(l=>`[${new Date(l.ts*1000).toISOString()}] [${l.category}] [${l.severity}] ${l.message}`).join('\\n'), b); }
function dl(f){ const d=f==='json'?JSON.stringify(rows,null,2):rows.map(l=>`[${new Date(l.ts*1000).toISOString()}] [${l.category}] [${l.severity}] ${l.message}`).join('\\n'); const a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([d])); a.download='logs.'+f; a.click(); }
load(); setInterval(load, 5000);
</script></body></html>""".replace("{safe_logo}", safe_logo).replace("{safe_token}", safe_token).replace("{SHARED_HEAD_CSS_JS}", SHARED_HEAD_CSS_JS).replace("{max(1, expires_in_sec)}", str(max(1, expires_in_sec))))
