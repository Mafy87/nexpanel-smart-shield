#!/usr/bin/env python3
"""
NexPanel Official Module: Smart Anti-Restream Shield (id: smart_shield, v1.0.0)
- Zero external dependencies (Python 3 standard library only)
- Listens strictly on 127.0.0.1:$NP_MODULE_PORT
- Ultra-fast <2ms in-memory /connect hook (never blocks on DB I/O on the hot path)
- Detects:
    1. Restream / bot User-Agents (Lavf, FFmpeg, Flussonic, Astra, XUI, Xtream, O11, curl, python, etc.)
    2. Rapid IP hopping (>= max_ips_10m distinct IPs within 10 min)
    3. Rapid country hopping (> max_countries_10m distinct countries within 10 min)
    4. Rapid channel scanning (>= max_channels_60s distinct channels within 60 s)
- Safe Alert-Only default; granular auto-block toggles in Module Settings; per-line Whitelist.
"""

import json
import os
import threading
import time
import urllib.request
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get("NP_MODULE_PORT", "18098"))
SECRET = os.environ.get("NP_MODULE_SECRET", "")
PANEL_URL = os.environ.get("NP_PANEL_URL", "http://127.0.0.1:25500").rstrip("/")
MOD_ID = os.environ.get("NP_MODULE_ID", "smart_shield")

try:
    SETTINGS = json.loads(os.environ.get("NP_MODULE_SETTINGS", "{}") or "{}")
except Exception:
    SETTINGS = {}

BLOCK_UA = bool(SETTINGS.get("block_restream_ua", False))
BLOCK_IP_HOP = bool(SETTINGS.get("block_ip_hop", False))
BLOCK_SCAN = bool(SETTINGS.get("block_rapid_scan", False))
MAX_IPS_10M = max(2, min(50, int(SETTINGS.get("max_ips_10m") or 4)))
MAX_COUNTRIES_10M = max(1, min(20, int(SETTINGS.get("max_countries_10m") or 2)))
MAX_CHANS_60S = max(5, min(200, int(SETTINGS.get("max_channels_60s") or 20)))
EXTRA_UAS = [x.strip().lower() for x in str(SETTINGS.get("extra_bad_uas") or "").split(",") if x.strip()]
LANG = str(SETTINGS.get("language") or "en").strip().lower()[:2]
if LANG not in ("en", "ro", "es", "de", "fr"):
    LANG = "en"

DEFAULT_BAD_UAS = [
    "lavf/", "ffmpeg", "ffprobe", "flussonic", "flusso", "astra/",
    "xtream", "xui", "o11", "tvheadend", "python-requests", "python-urllib",
    "aiohttp", "curl/", "wget/", "go-http-client", "libcurl", "streamlink", "yt-dlp",
]
BAD_UAS = DEFAULT_BAD_UAS + EXTRA_UAS

_lock = threading.Lock()
_whitelist = set()
_ip_win = defaultdict(deque)       # line_id -> deque[(ts, ip)]
_country_win = defaultdict(deque)  # line_id -> deque[(ts, country)]
_chan_win = defaultdict(deque)     # line_id -> deque[(ts, content_id)]
_alert_dedup = {}                  # (line_id, rule) -> last_ts
_counters = {"checked": 0, "alerts": 0, "blocked": 0}


def sdk_sql(sql, params=None):
    payload = json.dumps({"sql": sql, "params": params or []}).encode("utf-8")
    req = urllib.request.Request(
        f"{PANEL_URL}/api/module_sdk/{MOD_ID}/sql",
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "x-np-module-secret": SECRET,
        },
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode("utf-8"))


def sdk_log(kind, details):
    try:
        payload = json.dumps({"type": kind, "details": details}).encode("utf-8")
        req = urllib.request.Request(
            f"{PANEL_URL}/api/module_sdk/{MOD_ID}/log",
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "x-np-module-secret": SECRET,
            },
        )
        urllib.request.urlopen(req, timeout=5).read()
    except Exception:
        pass


def load_whitelist():
    try:
        res = sdk_sql("SELECT line_id FROM mod_smart_shield.whitelist")
        ids = {int(r["line_id"]) for r in (res.get("rows") or [])}
        with _lock:
            _whitelist.clear()
            _whitelist.update(ids)
    except Exception:
        pass


def record_alert_async(line_id, username, rule, action, ip, country, ua, detail):
    now = time.time()
    with _lock:
        last = _alert_dedup.get((line_id, rule), 0.0)
        if now - last < 30.0:
            return
        _alert_dedup[(line_id, rule)] = now
        _counters["alerts"] += 1
        if action == "blocked":
            _counters["blocked"] += 1

    def _write():
        try:
            sdk_sql(
                """
                INSERT INTO mod_smart_shield.alerts(line_id, username, rule, action, ip, country, user_agent, detail)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                """,
                [int(line_id), str(username)[:120], str(rule)[:40], str(action)[:20],
                 str(ip)[:64], str(country)[:16], str(ua)[:240], str(detail)[:300]],
            )
        except Exception:
            pass

    threading.Thread(target=_write, daemon=True).start()


def prune_deque(dq, cutoff):
    while dq and dq[0][0] < cutoff:
        dq.popleft()


def match_bad_ua(ua):
    low = (ua or "").lower()
    if not low:
        return None
    for tok in BAD_UAS:
        if tok in low:
            return tok
    return None


def inspect_connection(data, is_connect_hook=True):
    """Fast in-memory inspection. Returns (allow: bool, reason: str)."""
    lid = int(data.get("line_id") or 0)
    if lid <= 0:
        return True, ""
    uname = str(data.get("username") or "")
    ip = str(data.get("ip") or "").strip()
    country = str(data.get("country") or "").strip().upper()
    ua = str(data.get("user_agent") or "").strip()
    cid = str(data.get("content_id") or "").strip()
    now = time.time()

    with _lock:
        if is_connect_hook:
            _counters["checked"] += 1
        if lid in _whitelist:
            return True, ""

        # 1. Track sliding windows
        if ip:
            dq = _ip_win[lid]
            dq.append((now, ip))
            prune_deque(dq, now - 600)
            distinct_ips = {v for _, v in dq}
        else:
            distinct_ips = set()

        if country and country not in ("XX", "UNKNOWN"):
            cq = _country_win[lid]
            cq.append((now, country))
            prune_deque(cq, now - 600)
            distinct_countries = {v for _, v in cq}
        else:
            distinct_countries = set()

        if cid:
            chq = _chan_win[lid]
            chq.append((now, cid))
            prune_deque(chq, now - 60)
            distinct_chans = {v for _, v in chq}
        else:
            distinct_chans = set()

    # 2. Check Rule 1: Restream / Bot User-Agent
    bad_tok = match_bad_ua(ua)
    if bad_tok:
        act = "blocked" if (is_connect_hook and BLOCK_UA) else "alert"
        record_alert_async(lid, uname, "restream_ua", act, ip, country, ua, f"Matched UA keyword: {bad_tok}")
        if is_connect_hook and BLOCK_UA:
            return False, f"Blocked by Smart Shield (restream UA: {bad_tok})"

    # 3. Check Rule 2: Rapid Country Hopping
    if len(distinct_countries) > MAX_COUNTRIES_10M:
        act = "blocked" if (is_connect_hook and BLOCK_IP_HOP) else "alert"
        detail = f"{len(distinct_countries)} countries in 10m: {', '.join(sorted(distinct_countries)[:6])}"
        record_alert_async(lid, uname, "country_hop", act, ip, country, ua, detail)
        if is_connect_hook and BLOCK_IP_HOP:
            return False, "Blocked by Smart Shield (country hopping)"

    # 4. Check Rule 3: Rapid IP Hopping
    if len(distinct_ips) >= MAX_IPS_10M:
        act = "blocked" if (is_connect_hook and BLOCK_IP_HOP) else "alert"
        detail = f"{len(distinct_ips)} distinct IPs in 10m"
        record_alert_async(lid, uname, "ip_hop", act, ip, country, ua, detail)
        if is_connect_hook and BLOCK_IP_HOP:
            return False, "Blocked by Smart Shield (IP hopping)"

    # 5. Check Rule 4: Rapid Channel Scanner
    if len(distinct_chans) >= MAX_CHANS_60S:
        act = "blocked" if (is_connect_hook and BLOCK_SCAN) else "alert"
        detail = f"{len(distinct_chans)} distinct channels in 60s"
        record_alert_async(lid, uname, "rapid_scan", act, ip, country, ua, detail)
        if is_connect_hook and BLOCK_SCAN:
            return False, "Blocked by Smart Shield (rapid scanning)"

    return True, ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)

        if u.path == "/status":
            res_cnt = sdk_sql(
                """
                SELECT
                  COUNT(*) FILTER (WHERE created_at >= now() - interval '24 hours') AS total_24h,
                  COUNT(*) FILTER (WHERE created_at >= now() - interval '24 hours' AND action = 'blocked') AS blocked_24h,
                  COUNT(*) FILTER (WHERE created_at >= now() - interval '24 hours' AND rule = 'restream_ua') AS ua_24h,
                  COUNT(*) FILTER (WHERE created_at >= now() - interval '24 hours' AND rule IN ('ip_hop', 'country_hop')) AS hop_24h,
                  COUNT(*) FILTER (WHERE created_at >= now() - interval '24 hours' AND rule = 'rapid_scan') AS scan_24h
                FROM mod_smart_shield.alerts
                """
            )
            cnt = (res_cnt.get("rows") or [{}])[0]
            res_al = sdk_sql(
                """
                SELECT id, line_id, username, rule, action, ip, country, user_agent, detail, created_at
                FROM mod_smart_shield.alerts
                ORDER BY id DESC LIMIT 60
                """
            )
            res_wl = sdk_sql(
                "SELECT line_id, username, note, created_at FROM mod_smart_shield.whitelist ORDER BY created_at DESC LIMIT 100"
            )
            with _lock:
                c_copy = dict(_counters)
            self._send_json({
                "ok": True,
                "language": LANG,
                "mode": {
                    "block_restream_ua": BLOCK_UA,
                    "block_ip_hop": BLOCK_IP_HOP,
                    "block_rapid_scan": BLOCK_SCAN,
                    "max_ips_10m": MAX_IPS_10M,
                    "max_countries_10m": MAX_COUNTRIES_10M,
                    "max_channels_60s": MAX_CHANS_60S,
                },
                "counters": c_copy,
                "stats_24h": {
                    "total": int(cnt.get("total_24h") or 0),
                    "blocked": int(cnt.get("blocked_24h") or 0),
                    "ua": int(cnt.get("ua_24h") or 0),
                    "hop": int(cnt.get("hop_24h") or 0),
                    "scan": int(cnt.get("scan_24h") or 0),
                },
                "alerts": res_al.get("rows") or [],
                "whitelist": res_wl.get("rows") or [],
            })
            return

        if u.path == "/line_info":
            lid = int((qs.get("id") or ["0"])[0] or 0)
            if lid <= 0:
                self._send_json({"ok": False, "error": "Invalid line id"}, 400)
                return
            res_l = sdk_sql("SELECT id, username FROM lines WHERE id = $1 LIMIT 1", [lid])
            lrow = (res_l.get("rows") or [None])[0]
            res_al = sdk_sql(
                """
                SELECT id, rule, action, ip, country, user_agent, detail, created_at
                FROM mod_smart_shield.alerts WHERE line_id = $1
                ORDER BY id DESC LIMIT 25
                """,
                [lid],
            )
            now = time.time()
            with _lock:
                wl = lid in _whitelist
                prune_deque(_ip_win[lid], now - 600)
                recent_ips = sorted({v for _, v in _ip_win[lid]})
                prune_deque(_country_win[lid], now - 600)
                recent_countries = sorted({v for _, v in _country_win[lid]})
            self._send_json({
                "ok": True,
                "language": LANG,
                "line": lrow or {"id": lid, "username": f"#{lid}"},
                "whitelisted": wl,
                "recent_ips": recent_ips,
                "recent_countries": recent_countries,
                "alerts": res_al.get("rows") or [],
            })
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(min(length, 32768)) if length > 0 else b""
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            body = {}

        if u.path == "/connect":
            allow, msg = inspect_connection(body, is_connect_hook=True)
            if allow:
                self._send_json({"allow": True})
            else:
                self._send_json({"allow": False, "message": msg})
            return

        if u.path == "/events":
            ev = body.get("data") if isinstance(body.get("data"), dict) else body
            if ev.get("action") in ("start", None):
                inspect_connection(ev, is_connect_hook=False)
            self._send_json({"ok": True})
            return

        if u.path == "/whitelist/toggle":
            lid = int(body.get("line_id") or 0)
            uname = str(body.get("username") or "").strip()[:120]
            note = str(body.get("note") or "").strip()[:200]
            if lid <= 0:
                self._send_json({"ok": False, "error": "Invalid line_id"}, 400)
                return
            with _lock:
                exists = lid in _whitelist
            if exists:
                sdk_sql("DELETE FROM mod_smart_shield.whitelist WHERE line_id = $1", [lid])
                with _lock:
                    _whitelist.discard(lid)
                sdk_log("whitelist_removed", {"line_id": lid})
                self._send_json({"ok": True, "whitelisted": False})
            else:
                if not uname:
                    res_l = sdk_sql("SELECT username FROM lines WHERE id = $1 LIMIT 1", [lid])
                    if res_l.get("rows"):
                        uname = str(res_l["rows"][0].get("username") or "")
                sdk_sql(
                    """
                    INSERT INTO mod_smart_shield.whitelist(line_id, username, note)
                    VALUES ($1, $2, $3)
                    ON CONFLICT (line_id) DO UPDATE SET username = EXCLUDED.username, note = EXCLUDED.note
                    """,
                    [lid, uname, note],
                )
                with _lock:
                    _whitelist.add(lid)
                sdk_log("whitelist_added", {"line_id": lid, "username": uname})
                self._send_json({"ok": True, "whitelisted": True})
            return

        if u.path == "/alerts/clear":
            sdk_sql("DELETE FROM mod_smart_shield.alerts")
            with _lock:
                _alert_dedup.clear()
            self._send_json({"ok": True})
            return

        self.send_response(404)
        self.end_headers()


if __name__ == "__main__":
    load_whitelist()
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"Smart Anti-Restream Shield v1.0.0 listening on 127.0.0.1:{PORT} (lang={LANG})", flush=True)
    srv.serve_forever()
