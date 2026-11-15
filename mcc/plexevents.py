"""Plex connectivity history: what changed and when, kept across restarts.

The router's own memory log overwrites itself within minutes, so a connectivity blip that
cleared before anyone opened MCC leaves no trace there. This is MCC's own record instead --
kept in data/plex_events.json, written only when something actually changes.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

MAX_EVENTS = 500


class PlexEvents:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.path = data_dir / "plex_events.json"
        self.lock = threading.Lock()
        self.items: List[Dict[str, Any]] = []
        self._last: Dict[str, Any] = {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.items = [x for x in data.get("events", []) if isinstance(x, dict)][-MAX_EVENTS:]
            self._last = data.get("last", {}) if isinstance(data.get("last"), dict) else {}
        except (OSError, ValueError, AttributeError):
            pass

    def _save(self) -> None:
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"events": self.items, "last": self._last}, indent=1), encoding="utf-8")
            tmp.replace(self.path)
        except OSError:
            pass

    def note(self, key: str, value: Any, text: str) -> None:
        """Record a change only when `value` differs from what was last recorded for `key` --
        across restarts too, since `_last` is loaded from disk."""
        with self.lock:
            if key in self._last and self._last[key] == value:
                return
            self._last[key] = value
            self.items.append({"ts": time.time(), "key": key, "text": text})
            del self.items[:-MAX_EVENTS]
            self._save()

    def list(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self.lock:
            return list(reversed(self.items[-limit:]))
