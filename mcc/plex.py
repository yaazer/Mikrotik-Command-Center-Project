"""Plex Media Server API client (stdlib only).

/identity needs no token -- it's the plain reachability probe. Everything else (sessions) needs
one, sent as the X-Plex-Token header rather than in the query string, so it never lands in a log.
"""

from __future__ import annotations

import http.client
import json
import ssl
import threading
from typing import Any, Dict, List, Optional

DEFAULT_PORT = 32400


class PlexError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.message = message
        self.status = status

    def __str__(self) -> str:
        return self.message


class Plex:
    def __init__(self, host: str, token: str = "", scheme: str = "http",
                 port: Optional[int] = None, timeout: float = 6.0):
        self.host = host.strip()
        self.scheme = (scheme or "http").lower()
        self.port = int(port or DEFAULT_PORT)
        self.token = token
        self.timeout = timeout
        self.base = "{}://{}:{}".format(self.scheme, self.host, self.port)
        self._lock = threading.Lock()
        self._conn: Optional[http.client.HTTPConnection] = None

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
            self._conn = None

    def _connect(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                self.host, self.port, timeout=self.timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        conn.connect()
        return conn

    def _get(self, path: str) -> Any:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["X-Plex-Token"] = self.token
        with self._lock:
            status, raw = 0, b""
            for attempt in (0, 1):
                try:
                    if self._conn is None:
                        self._conn = self._connect()
                    self._conn.request("GET", path, headers=headers)
                    resp = self._conn.getresponse()
                    raw = resp.read()
                    status = resp.status
                    if resp.getheader("Connection", "").lower() == "close":
                        self._conn.close()
                        self._conn = None
                    break
                except (OSError, http.client.HTTPException) as e:
                    if self._conn is not None:
                        try:
                            self._conn.close()
                        except Exception:
                            pass
                        self._conn = None
                    if attempt:
                        raise PlexError("cannot reach Plex at {}:{}: {}".format(self.host, self.port, e))
        if status == 401:
            raise PlexError("Plex rejected the token", 401)
        if status >= 400:
            raise PlexError("Plex said {} for {}".format(status, path), status)
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            raise PlexError("Plex didn't answer with JSON -- check the address and port", status)

    def identity(self) -> Dict[str, Any]:
        """No token required: the cheap reachability probe."""
        out = self._get("/identity")
        return (out.get("MediaContainer") or {}) if isinstance(out, dict) else {}

    def sessions(self) -> List[Dict[str, Any]]:
        """Needs a token. One entry per active stream."""
        out = self._get("/status/sessions")
        mc = (out.get("MediaContainer") or {}) if isinstance(out, dict) else {}
        return [m for m in (mc.get("Metadata") or []) if isinstance(m, dict)]


LIST_CAP = 50  # more concurrent streams than any home server will really have


def rows(raw: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The fields the console shows: playing streams first (busiest first), then everything else."""
    out = []
    for m in raw:
        player = m.get("Player") or {}
        user = m.get("User") or {}
        media = (m.get("Media") or [{}])[0] or {}
        part = (media.get("Part") or [{}])[0] or {}
        transcode = m.get("TranscodeSession") or {}
        progress = int(m.get("viewOffset") or 0)
        duration = int(m.get("duration") or media.get("duration") or 0)
        video_decision = transcode.get("videoDecision") or part.get("decision") or "directplay"
        out.append({
            "key": str(m.get("sessionKey") or m.get("ratingKey") or ""),
            "title": m.get("title") or "", "show": m.get("grandparentTitle") or m.get("parentTitle") or "",
            "type": m.get("type", ""), "user": user.get("title", ""),
            "player": player.get("title", "") or player.get("product", ""), "platform": player.get("platform", ""),
            "device": player.get("device", ""), "address": player.get("address", ""),
            "local": bool(player.get("local")), "secure": bool(player.get("secure")),
            "state": player.get("state", ""), "progress": progress, "duration": duration,
            "pct": round(progress / duration, 4) if duration else 0.0,
            "video_decision": video_decision, "audio_decision": transcode.get("audioDecision", ""),
            "transcoding": video_decision == "transcode",
            "bitrate": int(media.get("bitrate") or 0), "speed": float(transcode.get("speed") or 0),
            "resolution": media.get("videoResolution", ""),
        })

    def key(r: Dict[str, Any]):
        return (0 if r["state"] == "playing" else 1 if r["state"] else 2, (r["show"] or r["title"]).lower())

    out.sort(key=key)
    return out[:LIST_CAP]
